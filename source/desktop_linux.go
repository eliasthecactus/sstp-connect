package main

// What the background service needs from the desktop: notifications, sleep, changes of the network,
// starting at login and the proxy.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// runtimeDir is where the sockets of this user are.
func runtimeDir() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	if _, err := os.Stat(dir); err != nil {
		return "", errors.New("this login has no folder in /run/user. Log in directly or with ssh, not with su")
	}
	return dir, nil
}

// sessionBus connects to the bus of the desktop, if there is one. It never starts one.
func sessionBus() (*dbus.Conn, error) {
	addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if addr == "" {
		dir, err := runtimeDir()
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(dir + "/bus"); err != nil {
			return nil, err
		}
		addr = "unix:path=" + dir + "/bus"
	}
	return dbus.Connect(addr)
}

// notifier shows one message at a time.
type notifier struct{ id uint32 }

func (n *notifier) call(method string, args ...any) *dbus.Call {
	bus, err := sessionBus()
	if err != nil {
		return &dbus.Call{Err: err}
	}
	defer bus.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return bus.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications").CallWithContext(ctx, "org.freedesktop.Notifications."+method, 0, args...)
}

func (n *notifier) show(title, text string) {
	n.call("Notify", "SSTP Connect", n.id, "sstpconnect", title, text, []string{}, map[string]dbus.Variant{}, int32(-1)).Store(&n.id)
}

func (n *notifier) clear() {
	if n.id != 0 {
		n.call("CloseNotification", n.id)
		n.id = 0
	}
}

// defaultWays says how this computer reaches the internet, without the VPN. Empty: not at all.
func defaultWays(table string) string {
	var ways []string
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l) // interface, destination, gateway, flags, .., .., metric, mask
		if len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" && !strings.HasPrefix(f[0], "sstp") {
			ways = append(ways, f[0]+" "+f[2])
		}
	}
	slices.Sort(ways)
	return strings.Join(slices.Compact(ways), ", ")
}

// watchNetwork calls changed at once, after each change of the network and after sleep. online is false
// while there is no network.
func watchNetwork(ctx context.Context, changed func(online bool)) {
	news := make(chan struct{}, 1)
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV4_ROUTE})
	}
	if err == nil {
		f := os.NewFile(uintptr(fd), "netlink")
		context.AfterFunc(ctx, func() { f.Close() })
		go func() {
			buf := make([]byte, 65536)
			for {
				// Too many messages at once are an error too, but what they say does not matter.
				if _, err := f.Read(buf); err != nil && !errors.Is(err, unix.ENOBUFS) {
					return
				}
				select {
				case news <- struct{}{}:
				default:
				}
			}
		}()
	}
	awake := make(chan *dbus.Signal, 10)
	if bus, err := dbus.ConnectSystemBus(); err == nil {
		context.AfterFunc(ctx, func() { bus.Close() })
		bus.AddMatchSignal(dbus.WithMatchObjectPath("/org/freedesktop/login1"), dbus.WithMatchInterface("org.freedesktop.login1.Manager"), dbus.WithMatchMember("PrepareForSleep"))
		bus.Signal(awake)
	}
	look := func() string {
		b, _ := os.ReadFile("/proc/net/route")
		return defaultWays(string(b))
	}
	last := look()
	changed(last != "")
	for {
		select {
		case <-ctx.Done():
			return
		case s, ok := <-awake:
			if !ok {
				awake = nil // the bus has stopped
				continue
			}
			if len(s.Body) == 1 && s.Body[0] == false {
				changed(look() != "")
			}
		case <-news:
			time.Sleep(300 * time.Millisecond) // a change consists of many messages
			if now := look(); now != last {
				last = now
				changed(now != "")
			}
		}
	}
}

// ---------- start at login ----------

const serviceUnit = "sstpconnect.service"

func userUnits() (string, error) {
	base, err := os.UserConfigDir()
	return filepath.Join(base, "systemd", "user"), err
}

// writeUnit registers the background service for this user.
func writeUnit() error {
	dir, err := userUnits()
	if err != nil {
		return err
	}
	exe, err := installedPath()
	if err != nil {
		return err
	}
	text := fmt.Sprintf(`[Unit]
Description=SSTP Connect
After=graphical-session.target
PartOf=graphical-session.target

[Service]
ExecStart="%s" service
Restart=on-failure
TimeoutStopSec=15

[Install]
WantedBy=graphical-session.target
`, strings.ReplaceAll(exe, "%", "%%"))
	path := filepath.Join(dir, serviceUnit)
	if b, err := os.ReadFile(path); err == nil && string(b) == text {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return err
	}
	_, err = sh("systemctl", "--user", "daemon-reload")
	return err
}

func removeUnit() error {
	dir, err := userUnits()
	if err != nil {
		return err
	}
	if startsAtLogin() {
		if err := setStartAtLogin(false); err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Join(dir, serviceUnit)); err != nil {
		return nil // there is none
	}
	_, err = sh("systemctl", "--user", "daemon-reload")
	return err
}

func startsAtLogin() bool {
	dir, err := userUnits()
	if err != nil {
		return false
	}
	links, _ := filepath.Glob(filepath.Join(dir, "*.wants", serviceUnit))
	return len(links) > 0
}

func setStartAtLogin(on bool) error {
	if err := writeUnit(); err != nil {
		return err
	}
	if !on {
		_, err := sh("systemctl", "--user", "disable", serviceUnit)
		return err
	}
	if _, err := sh("systemctl", "--user", "is-active", "graphical-session.target"); err == nil {
		_, err := sh("systemctl", "--user", "enable", serviceUnit)
		return err
	}
	_, err := sh("systemctl", "--user", "add-wants", "default.target", serviceUnit) // without a desktop
	return err
}

// ---------- proxy of the desktop ----------

const proxySchema = "org.gnome.system.proxy"

// proxySettings are those that we change. The keys are "schema key".
var proxySettings = []string{proxySchema + " autoconfig-url", proxySchema + ".http host", proxySchema + ".http port",
	proxySchema + ".https host", proxySchema + ".https port", proxySchema + " mode"}

func gsettings(command, key string, value ...string) (string, error) {
	out, err := sh("gsettings", append(append([]string{command}, strings.Fields(key)...), value...)...)
	return strings.TrimSpace(out), err
}

// hasProxySettings reports whether the programs of this desktop follow the settings of GNOME.
func hasProxySettings() bool {
	known := slices.ContainsFunc(strings.Split(os.Getenv("XDG_CURRENT_DESKTOP"), ":"), func(d string) bool {
		return slices.Contains([]string{"GNOME", "Unity", "X-Cinnamon", "Cinnamon", "Budgie", "Pantheon"}, d)
	})
	if _, err := exec.LookPath("gsettings"); !known || err != nil {
		return false
	}
	_, err := gsettings("get", proxySchema+" mode")
	return err == nil
}

// setProxy keeps the settings of the user in a file, so that they come back also after a crash.
func setProxy(file, proxy string) error {
	if _, err := os.Stat(file); err != nil {
		before := map[string]string{}
		for _, k := range proxySettings {
			v, err := gsettings("get", k)
			if err != nil {
				return err
			}
			before[k] = v
		}
		b, _ := json.Marshal(before)
		if err := os.WriteFile(file, b, 0o600); err != nil {
			return err
		}
	}
	change := map[string]string{proxySchema + " autoconfig-url": proxy, proxySchema + " mode": "auto"}
	if host, port, err := net.SplitHostPort(proxy); err == nil && !strings.Contains(proxy, "/") {
		change = map[string]string{proxySchema + ".http host": host, proxySchema + ".http port": port,
			proxySchema + ".https host": host, proxySchema + ".https port": port, proxySchema + " mode": "manual"}
	}
	for _, k := range proxySettings {
		if v, ok := change[k]; ok {
			if _, err := gsettings("set", k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func restoreProxy(file string) error {
	b, err := os.ReadFile(file)
	if err != nil { // nothing was changed
		return nil
	}
	before := map[string]string{}
	if err := json.Unmarshal(b, &before); err != nil {
		return err
	}
	for _, k := range proxySettings {
		if v, ok := before[k]; ok {
			if _, err := gsettings("set", k, v); err != nil {
				return err
			}
		}
	}
	return os.Remove(file)
}

// desktopProxy returns the HTTPS proxy on the way to a host, from the variables or the desktop.
func desktopProxy(host string) string {
	if p := systemProxy(host); p != "" || !hasProxySettings() {
		return p
	}
	get := func(key string) string {
		v, _ := gsettings("get", key)
		return strings.Trim(v, "'")
	}
	name, port := get(proxySchema+".https host"), get(proxySchema+".https port")
	if get(proxySchema+" mode") != "manual" || name == "" || port == "0" {
		return ""
	}
	ignore := strings.FieldsFunc(get(proxySchema+" ignore-hosts"), func(r rune) bool { return strings.ContainsRune("[]', ", r) })
	if excepted(host, ignore) {
		return ""
	}
	return net.JoinHostPort(name, port)
}
