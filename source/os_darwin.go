package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type utun struct {
	f  *os.File
	rx []byte // only used by the one goroutine that reads
}

func openTun() (io.ReadWriteCloser, string, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
	if err != nil {
		return nil, "", err
	}
	unix.CloseOnExec(fd)
	info := &unix.CtlInfo{}
	copy(info.Name[:], "com.apple.net.utun_control")
	if err = unix.IoctlCtlInfo(fd, info); err == nil {
		err = unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: 0})
	}
	var name string
	if err == nil {
		name, err = unix.GetsockoptString(fd, 2, 2) // SYSPROTO_CONTROL, UTUN_OPT_IFNAME
	}
	if err == nil {
		err = unix.SetNonblock(fd, true)
	}
	if err != nil {
		unix.Close(fd)
		return nil, "", err
	}
	return &utun{f: os.NewFile(uintptr(fd), name), rx: make([]byte, 65536+4)}, name, nil
}

func (u *utun) Read(p []byte) (int, error) {
	n, err := u.f.Read(u.rx)
	if err != nil {
		return 0, err
	}
	if n < 4 {
		return 0, nil
	}
	return copy(p, u.rx[4:n]), nil
}

func (u *utun) Write(p []byte) (int, error) {
	b := make([]byte, 4, 4+len(p))
	binary.BigEndian.PutUint32(b, unix.AF_INET)
	n, err := u.f.Write(append(b, p...))
	return max(0, n-4), err
}

func (u *utun) Close() error { return u.f.Close() }

// sh runs a program of macOS. Replaced in tests.
var sh = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %s", filepath.Base(name), strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

const resolverDir = "/etc/resolver"
const marker = "# created by SSTP Connect"

// cleanStaleDNS removes the files that versions up to 0.4.0 left behind after a crash.
func cleanStaleDNS() {
	files, _ := filepath.Glob(resolverDir + "/*")
	found := false
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && strings.HasPrefix(string(b), marker) {
			os.Remove(f)
			found = true
		}
	}
	if found {
		flushDNS()
	}
}

func flushDNS() {
	sh("/usr/bin/dscacheutil", "-flushcache")
	sh("/usr/bin/killall", "-HUP", "mDNSResponder")
}

var errRouteExists = errors.New("this route exists already")

// route changes the routing table. The program ends with exit code 0 even if it could not do
// anything, so its output has to be read.
func route(args ...string) error {
	out, err := sh("/sbin/route", append([]string{"-n"}, args...)...)
	if err != nil {
		return err
	}
	if strings.Contains(out, "File exists") {
		return errRouteExists
	}
	if _, why, failed := strings.Cut(out, "writing to routing socket: "); failed {
		why, _, _ = strings.Cut(why, "\n")
		return fmt.Errorf("route %s: %s", strings.Join(args, " "), why)
	}
	return nil
}

// nextHop returns how the Mac reaches an address now, as arguments for the route command.
func nextHop(addr string) ([]string, error) {
	out, err := sh("/sbin/route", "-n", "get", addr)
	if err != nil {
		return nil, err
	}
	v := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, x, ok := strings.Cut(strings.TrimSpace(l), ": "); ok {
			v[k] = strings.TrimSpace(x)
		}
	}
	if gw, err := netip.ParseAddr(v["gateway"]); err == nil && gw.Is4() {
		return []string{gw.String()}, nil
	}
	if v["interface"] != "" { // same network, or another VPN without a gateway
		return []string{"-interface", v["interface"]}, nil
	}
	return nil, errors.New("no route to " + addr)
}

func configure(n netSettings, log, warn func(string, ...any)) (undo func(), err error) {
	var undos []func()
	undo = func() {
		for i := len(undos) - 1; i >= 0; i-- {
			undos[i]()
		}
	}
	peer := n.Peer
	if !peer.IsValid() || peer.IsUnspecified() {
		peer = n.IP
	}
	if _, err = sh("/sbin/ifconfig", n.Name, "inet", n.IP.String(), peer.String(), "netmask", "255.255.255.255", "mtu", fmt.Sprint(n.MTU), "up"); err != nil {
		return undo, err
	}
	// add is only undone if it worked. A route that was there before belongs to somebody else.
	add := func(r string, to []string) error {
		err := route(append([]string{"add", "-net", r}, to...)...)
		if err == nil {
			undos = append(undos, func() { route(append([]string{"delete", "-net", r}, to...)...) })
		}
		return err
	}
	direct := slices.Clone(n.Exclude)
	if server := n.Server.String() + "/32"; covers(n.Routes, n.Server) && !slices.Contains(direct, server) {
		direct = append(direct, server)
	}
	for _, r := range direct {
		addr, _, _ := strings.Cut(r, "/")
		hop, err := nextHop(addr)
		if err == nil {
			err = add(r, hop)
		}
		if err != nil && err != errRouteExists { // if it exists, the way there is already the right one
			warn("%s could not be kept outside the VPN: %v", r, err)
			continue
		}
		log("Outside the VPN: %s", r)
	}
	for _, r := range n.Routes {
		switch err := add(r, []string{"-interface", n.Name}); err {
		case nil:
			log("Route %s", r)
		case errRouteExists:
			warn("%s does not go through the VPN, because your own network or another VPN already uses it.", r)
		default:
			warn("%s does not go through the VPN: %v", r, err)
		}
	}
	n.Resolvers = slices.DeleteFunc(slices.Clone(n.Resolvers), func(r resolver) bool {
		f := filepath.Join(resolverDir, r.Domain)
		_, err := os.Lstat(f)
		if err == nil {
			warn("%s already exists and was left alone.", f)
		}
		return err == nil
	})
	if len(n.Resolvers) == 0 {
		log("No DNS settings applied (no server or domain known)")
	}
	cmds, count := storeCommands(n)
	if count == 0 {
		return undo, nil
	}
	stop, err := publish(cmds, count)
	if err != nil {
		return undo, err
	}
	undos = append(undos, func() { stop(); flushDNS() })
	for _, r := range n.Resolvers {
		log("DNS for %s via %s", r.Domain, strings.Join(r.Servers, ", "))
	}
	if n.Proxy != "" {
		log("Proxy %s", n.Proxy)
	}
	flushDNS()
	return undo, nil
}

const storeKey = "State:/Network/Service/sstpconnect-"

// publish puts entries into the settings of the running system. They are temporary: macOS removes
// them as soon as scutil ends, also if this program crashes.
var publish = func(cmds string, count int) (stop func(), err error) {
	c := exec.Command("/usr/sbin/scutil")
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	in, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	stop = func() { in.Close(); c.Wait() }
	if _, err := io.WriteString(in, cmds); err != nil {
		stop()
		return nil, err
	}
	for range 30 {
		if list, err := listStore(); err == nil && strings.Count(list, storeKey) >= count {
			return stop, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	return nil, fmt.Errorf("macOS does not accept the DNS settings: %s", strings.TrimSpace(out.String()))
}

func listStore() (string, error) {
	c := exec.Command("/usr/sbin/scutil")
	c.Stdin = strings.NewReader("list " + storeKey + ".*\nquit\n")
	b, err := c.Output()
	return string(b), err
}

// proxySettings returns the proxy settings of this Mac as text.
func proxySettings() string {
	out, _ := sh("/usr/sbin/scutil", "--proxy")
	return out
}
