package main

// The system parts for Linux: a TUN interface, routes with ip (iproute2), DNS with systemd-resolved.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

func openTun() (io.ReadWriteCloser, string, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", fmt.Errorf("/dev/net/tun: %w", err)
	}
	r, err := unix.NewIfreq("sstp%d") // Linux fills in the first free number
	if err == nil {
		r.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, r)
	}
	if err != nil {
		unix.Close(fd)
		return nil, "", err
	}
	return os.NewFile(uintptr(fd), "tun"), r.Name(), nil
}

// routeMark is the "protocol" of our routes, a free number. It tells them apart from all others.
const routeMark = "115"

func ip4(args ...string) (string, error) { return sh("ip", append([]string{"-4"}, args...)...) }

// cleanStale removes our routes. Those through the VPN vanish with the interface, but not those that
// keep a network outside, for example after a crash.
func cleanStale() { ip4("route", "flush", "proto", routeMark) }

// nextHop returns how this computer reaches an address now, as arguments for the ip command.
func nextHop(addr string) ([]string, error) {
	out, err := ip4("route", "get", addr)
	if err != nil {
		return nil, err
	}
	var hop []string
	f := strings.Fields(out)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "via" || f[i] == "dev" {
			hop = append(hop, f[i], f[i+1])
		}
	}
	if !slices.Contains(hop, "dev") {
		return nil, errors.New("no route to " + addr)
	}
	return hop, nil
}

// addRoute refuses a route that is already there. Linux itself would accept it if the other one has
// another metric, like those of NetworkManager, and then prefer ours.
func addRoute(route string, hop []string) error {
	old, err := ip4("route", "show", "exact", route)
	if err != nil {
		return err
	}
	if strings.TrimSpace(old) != "" {
		return errRouteExists
	}
	_, err = ip4(append([]string{"route", "add", route, "proto", routeMark}, hop...)...)
	return err
}

func configure(n netSettings, log, warn func(string, ...any)) (undo func(), err error) {
	undo = cleanStale
	addr := []string{"address", "add", n.IP.String()}
	if n.Peer.IsValid() && !n.Peer.IsUnspecified() && n.Peer != n.IP {
		addr = append(addr, "peer", n.Peer.String())
	}
	if _, err = ip4(append(addr, "dev", n.Name)...); err != nil {
		return undo, err
	}
	if _, err = ip4("link", "set", n.Name, "mtu", fmt.Sprint(n.MTU), "up"); err != nil {
		return undo, err
	}
	setRoutes(n, []string{"dev", n.Name}, addRoute, log, warn)
	if n.Proxy != "" {
		warn("The proxy %s is not used by itself, Linux has no common setting for it. Enter it in your browser.", n.Proxy)
	}
	if len(n.Resolvers) == 0 {
		log("No DNS settings applied (no server or domain known)")
		return undo, nil
	}
	stop, err := setDNS(n)
	if err != nil {
		warn("Internal names do not work, because systemd-resolved does not accept the DNS settings: %v", err)
		return undo, nil
	}
	for _, r := range n.Resolvers {
		log("DNS for %s via %s", r.Domain, strings.Join(r.Servers, ", "))
	}
	if !usesResolved() {
		warn("Internal names may not work, because %s does not point to systemd-resolved. The README says how to change that.", nameFiles.resolv)
	}
	return func() { stop(); cleanStale() }, nil
}

var nameFiles = struct{ resolv, nsswitch string }{"/etc/resolv.conf", "/etc/nsswitch.conf"}

// usesResolved reports whether programs ask systemd-resolved for names, over its own address or directly.
func usesResolved() bool {
	b, _ := os.ReadFile(nameFiles.resolv)
	if strings.Contains(string(b), "127.0.0.53") {
		return true
	}
	b, _ = os.ReadFile(nameFiles.nsswitch)
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "hosts:" && slices.Contains(f, "resolve") {
			return true
		}
	}
	return false
}

// setDNS tells systemd-resolved which names belong to the VPN. It forgets them when the interface is
// gone, also after a crash.
func setDNS(n netSettings) (stop func(), err error) {
	stop = func() {}
	servers := n.Resolvers[0].Servers
	if slices.ContainsFunc(n.Resolvers, func(r resolver) bool { return !slices.Equal(r.Servers, servers) }) {
		var addr string
		if addr, stop, err = startForwarder(n.IP, n.Resolvers); err != nil {
			return nil, err
		}
		servers = []string{addr}
	}
	var domains []string
	for _, r := range n.Resolvers {
		if r.Search {
			domains = append(domains, r.Domain)
		} else { // not for short names
			domains = append(domains, "~"+r.Domain)
		}
	}
	for _, c := range [][]string{
		{"default-route", n.Name, "no"}, // all other names stay with the servers of the own network
		{"dnsovertls", n.Name, "no"},    // the servers of a company rarely know these two, and the
		{"dnssec", n.Name, "no"},        // questions are inside the VPN anyway
		append([]string{"dns", n.Name}, servers...),
		append([]string{"domain", n.Name}, domains...),
	} {
		if _, err := sh("resolvectl", c...); err != nil {
			stop()
			return nil, err
		}
	}
	return stop, nil
}

// systemProxy returns the proxy for a host from the variables https_proxy and no_proxy.
func systemProxy(host string) string {
	u, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: host}})
	if err != nil || u == nil || u.Scheme != "http" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// settingsName is the folder in ~/.config.
const settingsName = "sstpconnect"

const getTermios, setTermios = unix.TCGETS, unix.TCSETS

const usage = `usage: sstpconnect                     open the settings
       sstpconnect up | down | status | log
       sstpconnect certificate file.p12
       sstpconnect update | version
       sstpconnect uninstall           remove the helper and the service
Without the background service:
       sstpconnect import profile.xml [root-ca.pem] > config.json
       sudo $(command -v sstpconnect) connect config.json [certificate.p12]`

// systemCommand runs the commands that exist only on Linux.
func systemCommand(arg func(int) string) (done bool, err error) {
	switch arg(1) {
	case "":
		if _, err := unix.IoctlGetTermios(int(os.Stdout.Fd()), getTermios); err != nil {
			return false, nil
		}
		err = notRoot(runWindow)
	case "up":
		err = notRoot(runUp)
	case "down":
		err = notRoot(runDown)
	case "status":
		err = notRoot(runStatus)
	case "log":
		err = notRoot(runLog)
	case "certificate":
		if arg(2) == "" {
			return false, nil
		}
		err = notRoot(func() error { return runCertificate(arg(2)) })
	case "uninstall":
		if os.Geteuid() == 0 { // only the helper
			return false, nil
		}
		err = runUninstall()
	case "service": // started by systemd for the user
		err = runService()
	case "cleanup": // started as root by systemd, after the helper has ended
		err = cleanUp()
	default:
		return false, nil
	}
	return true, err
}

// notRoot stops somebody who puts sudo in front out of habit. The settings of root are not theirs.
func notRoot(f func() error) error {
	if os.Geteuid() == 0 && os.Getenv("SUDO_UID") != "" {
		return errors.New("run this without sudo")
	}
	return f()
}
