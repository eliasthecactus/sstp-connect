//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func out(name string, args ...string) string {
	b, _ := exec.Command(name, args...).CombinedOutput()
	return string(b)
}

// TestMain lets systemd start this test program as the helper.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "serve" || os.Args[1] == "cleanup") {
		main()
		return
	}
	os.Exit(m.Run())
}

func way(addr string) string {
	hop, _ := nextHop(addr)
	return strings.Join(hop, " ")
}

// fakeLinux answers like ip and resolvectl, with a routing table of its own.
type fakeLinux struct {
	routes map[string]string
	ours   []string
	dns    []string
	noDNS  bool // systemd-resolved does not run
}

func (f *fakeLinux) sh(name string, args ...string) (string, error) {
	if name == "resolvectl" {
		if f.noDNS {
			return "", errors.New("resolvectl: the name org.freedesktop.resolve1 was not provided")
		}
		f.dns = append(f.dns, strings.Join(args, " "))
		return "", nil
	}
	switch s := strings.Join(args[1:], " "); {
	case s == "route get 203.0.113.9":
		return "", errors.New("RTNETLINK answers: Network is unreachable")
	case strings.HasPrefix(s, "route get"):
		return "10.1.2.3 via 192.168.1.1 dev wlan0 src 192.168.1.20 uid 0 \n    cache \n", nil
	case strings.HasPrefix(s, "route show exact"):
		if gw := f.routes[args[4]]; gw != "" {
			return args[4] + " " + gw + " proto kernel scope link metric 600 \n", nil
		}
	case strings.HasPrefix(s, "route add"):
		f.routes[args[3]] = strings.Join(args[6:], " ")
		f.ours = append(f.ours, args[3])
	case s == "route flush proto "+routeMark:
		for _, r := range f.ours {
			delete(f.routes, r)
		}
		f.ours = nil
	}
	return "", nil
}

// Routes that were there before the VPN must still be there after it.
func TestConfigure(t *testing.T) {
	f := &fakeLinux{routes: map[string]string{"192.168.1.0/24": "dev wlan0", "10.50.0.0/16": "dev wg0"}}
	old, oldFiles := sh, nameFiles
	defer func() { sh, nameFiles = old, oldFiles }()
	sh = f.sh
	nameFiles.resolv, nameFiles.nsswitch = filepath.Join(t.TempDir(), "resolv.conf"), filepath.Join(t.TempDir(), "nsswitch.conf")
	os.WriteFile(nameFiles.resolv, []byte("nameserver 127.0.0.53\nsearch home.test\n"), 0o644)
	var warned []string
	ip := netip.MustParseAddr
	n := netSettings{Name: "sstp0", IP: ip("192.168.1.77"), Peer: ip("192.168.1.2"), MTU: 1400, Server: ip("10.1.2.3"),
		Routes: []string{"192.168.1.0/24", "10.0.0.0/8"}, Exclude: []string{"10.50.0.0/16", "10.1.2.3/32", "203.0.113.9/32"},
		Resolvers: []resolver{{DNSRule{"corp.test", []string{"10.0.0.53", "10.0.0.54"}}, true}, {DNSRule{"lab.test", []string{"10.0.0.53", "10.0.0.54"}}, false}}}
	run := func() func() {
		t.Helper()
		warned = nil
		undo, err := configure(n, t.Logf, func(f string, a ...any) { warned = append(warned, fmt.Sprintf(f, a...)) })
		if err != nil {
			t.Fatal(err)
		}
		return undo
	}
	undo := run()
	if s := fmt.Sprint(f.routes); s != "map[10.0.0.0/8:dev sstp0 10.1.2.3/32:via 192.168.1.1 dev wlan0 10.50.0.0/16:dev wg0 192.168.1.0/24:dev wlan0]" {
		t.Error("connected: ", s)
	}
	if len(warned) != 2 || !strings.HasPrefix(warned[0], "203.0.113.9/32 could not be kept outside") || !strings.HasPrefix(warned[1], "192.168.1.0/24 does not go through the VPN, because") {
		t.Errorf("%q", warned)
	}
	if !slices.Contains(f.dns, "dns sstp0 10.0.0.53 10.0.0.54") || !slices.Contains(f.dns, "domain sstp0 corp.test ~lab.test") || !slices.Contains(f.dns, "default-route sstp0 no") {
		t.Errorf("%q", f.dns)
	}
	undo()
	if s := fmt.Sprint(f.routes); s != "map[10.50.0.0/16:dev wg0 192.168.1.0/24:dev wlan0]" {
		t.Error("disconnected: ", s)
	}

	os.WriteFile(nameFiles.resolv, []byte("nameserver 192.168.1.1\n"), 0o644)
	undo = run()
	if len(warned) != 3 || !strings.HasPrefix(warned[2], "Internal names may not work") {
		t.Errorf("%q", warned)
	}
	undo()
	os.WriteFile(nameFiles.nsswitch, []byte("passwd: files\nhosts: files resolve [!UNAVAIL=return] dns\n"), 0o644)
	undo = run()
	if len(warned) != 2 {
		t.Errorf("%q", warned)
	}
	undo()

	f.noDNS = true // the connection is still useful
	undo = run()
	if len(warned) != 3 || !strings.HasPrefix(warned[2], "Internal names do not work") {
		t.Errorf("%q", warned)
	}
	undo()
}

func TestSystemProxy(t *testing.T) { // Go reads the variables only once
	t.Setenv("https_proxy", "http://proxy.corp.test:8080")
	t.Setenv("no_proxy", ".inside.test")
	for host, want := range map[string]string{"vpn.example.com": "proxy.corp.test:8080", "vpn.inside.test": ""} {
		if got := systemProxy(host); got != want {
			t.Errorf("%s: %q", host, got)
		}
	}
}

// TestLinux uses the real network interface, routes and DNS settings of this computer. It only touches
// 198.18.0.0/16 (reserved for tests) and the domain sstp-connect.test. Run it with: make test-root
func TestLinux(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights, use: make test-root")
	}
	must := func(name string, args ...string) {
		t.Helper()
		if _, err := sh(name, args...); err != nil {
			t.Fatal(err)
		}
	}
	before := way("198.18.0.1")
	const foreign, stale = "198.18.200.0/24", "198.18.201.0/24"
	must("ip", "route", "add", foreign, "dev", "lo", "metric", "600")  // like the own network
	must("ip", "route", "add", stale, "dev", "lo", "proto", routeMark) // left behind by a crash
	defer out("ip", "route", "del", foreign, "dev", "lo", "metric", "600")

	l := newLab(t, MethodPEAPTLS, func(l *lab) {
		l.cfg.DNSSuffixes = nil
		l.cfg.SearchDomains = []string{testDomain}
		l.cfg.Routes = append(l.cfg.Routes, foreign)
		l.cfg.DNSRules = []DNSRule{{"special." + testDomain, []string{"198.18.0.54"}}}
		l.cfg.Exclude = []string{"198.18.255.0/24"}
	})
	realNet = true
	defer func() { realNet = false }()
	c := connect(t, l.cfg)
	if s := c.wait("connected"); len(s.Warnings) != 1 || !strings.HasPrefix(s.Warnings[0], foreign) {
		t.Errorf("warnings: %q", s.Warnings)
	}
	const ifc = "sstp0"
	if s := out("ip", "route", "show", "proto", routeMark); !strings.Contains(s, "198.18.0.0/16 dev "+ifc) || strings.Contains(s, stale) || strings.Contains(s, foreign) {
		t.Error("routes: ", s)
	}
	for addr, want := range map[string]string{"198.18.0.1": "dev " + ifc, "198.18.7.7": "dev " + ifc, "198.18.255.1": before, "198.18.200.1": "dev lo"} {
		if s := way(addr); s != want {
			t.Errorf("%s goes to %q, not to %q", addr, s, want)
		}
	}
	if s := out("ip", "address", "show", ifc); !strings.Contains(s, "inet 198.18.0.77 peer 198.18.0.1/32") || !strings.Contains(s, "mtu 1400") {
		t.Error(s)
	}
	pings := func(size string) {
		t.Helper()
		if s := out("ping", "-n", "-M", "do", "-c", "5", "-i", "0.2", "-W", "5", "-s", size, "198.18.0.1"); !strings.Contains(s, " 5 received") {
			t.Error(s)
		}
	}
	pings("56")
	pings("1372")
	names := func(when string) {
		t.Helper()
		for name, want := range map[string]string{"intranet." + testDomain: "198.18.0.1", "server.special." + testDomain: "198.18.0.2", "sstp-short-name": "198.18.0.1"} {
			if s := out("resolvectl", "query", "-4", "--cache=no", name); !strings.Contains(s, want) {
				t.Errorf("%s: %s is not %s: %s\n%s", when, name, want, s, out("resolvectl", "status", ifc))
			}
		}
	}
	names("connected")

	// Reconnect with the real interface.
	l.dropAll()
	c.wait("retrying")
	c.wait("connected")
	pings("56")
	names("after reconnecting")

	c.stop()
	<-c.ended
	time.Sleep(200 * time.Millisecond)
	if s := way("198.18.0.1"); s != before {
		t.Errorf("route left behind: %q", s)
	}
	if s := way("198.18.200.1"); s != "dev lo" {
		t.Errorf("the route of somebody else is gone, now %q", s)
	}
	if s := out("ip", "route", "show", "proto", routeMark); s != "" {
		t.Error("routes left behind: ", s)
	}
	if s := out("ip", "link", "show", ifc); !strings.Contains(s, "does not exist") {
		t.Error("interface left behind: ", s)
	}
	if s := out("resolvectl", "domain"); strings.Contains(s, testDomain) {
		t.Error("DNS settings left behind: ", s)
	}
	if p := l.problems(); p != "" {
		t.Error("server: ", p)
	}
}

// TestLinuxHelper installs the helper under another name, connects through it and removes it.
func TestLinuxHelper(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights, use: make test-root")
	}
	os.MkdirAll("/usr/local/libexec", 0o755)
	dir, err := os.MkdirTemp("/usr/local/libexec", ".sstp-test-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	defer os.RemoveAll(dir)
	h := helperFiles{"sstpconnecttest", filepath.Join(dir, "program"), "/etc/systemd/system", "/run"}
	const uid, nobody = 1000, 65534
	for range 2 { // the second time is an update
		if err := h.install(uid); err != nil {
			t.Fatal(err)
		}
	}
	defer h.uninstall()
	if !h.current(uid) || h.current(uid+1) {
		t.Error("the installation is not recognized")
	}
	if st, err := os.Stat(h.socket(uid)); err != nil || st.Mode().Perm() != 0o600 || st.Sys().(*syscall.Stat_t).Uid != uid {
		t.Error("rights of the socket: ", st, err)
	}
	c := exec.Command("test", "-w", h.socket(uid))
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	if c.Run() == nil {
		t.Error("another user can use the helper")
	}

	l := newLab(t, MethodPEAPMSCHAP, func(l *lab) {
		l.cfg.DNSSuffixes, l.cfg.DNSRules, l.cfg.Exclude = []string{testDomain}, nil, []string{"198.18.255.0/24"}
	})
	dial := func() (*net.UnixConn, *bufio.Scanner) {
		t.Helper()
		c, err := h.dial(context.Background(), uid)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(30 * time.Second))
		json.NewEncoder(c).Encode(l.cfg)
		return c.(*net.UnixConn), bufio.NewScanner(c)
	}
	wait := func(sc *bufio.Scanner, state string) {
		t.Helper()
		for sc.Scan() {
			var s Status
			if json.Unmarshal(sc.Bytes(), &s); s.State == state {
				return
			}
			if s.Error != "" {
				t.Fatal(s.Error)
			}
		}
		t.Fatalf("the helper ended before it was %s\n%s", state, out("journalctl", "-n", "20", "--no-pager"))
	}
	clean := func(when string) {
		t.Helper()
		for i := 0; ; i++ {
			r, d := out("ip", "route", "show", "proto", routeMark), out("resolvectl", "domain")
			if r == "" && !strings.Contains(d, testDomain) {
				return
			}
			if i == 50 {
				t.Fatalf("left behind after %s:\n%s\n%s", when, r, d)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	works := func() {
		t.Helper()
		if s := out("ping", "-n", "-c", "2", "-i", "0.2", "-W", "5", "198.18.0.1"); !strings.Contains(s, " 2 received") {
			t.Error(s)
		}
		if s := out("resolvectl", "query", "-4", "--cache=no", "intranet."+testDomain); !strings.Contains(s, "198.18.0.1") {
			t.Error(s)
		}
	}

	u, sc := dial()
	wait(sc, "connected")
	works()
	if err := cleanUp(); err != nil || out("ip", "route", "show", "proto", routeMark) == "" {
		t.Error("the clean-up of another helper removed the routes of this connection: ", err)
	}
	u.CloseWrite()
	wait(sc, "disconnected")
	u.Close()
	clean("disconnecting")

	u, sc = dial()
	wait(sc, "connected")
	u.Close() // the service of the user died
	clean("the end of the service")

	u, sc = dial()
	wait(sc, "connected")
	// Only the helper, like in a crash. Without this option, systemd kills the clean-up as well.
	if s := out("systemctl", "kill", "--kill-whom=main", "--signal=KILL", h.unit(uid)+"@*.service"); s != "" {
		t.Error(s)
	}
	u.Close()
	clean("a crash of the helper")

	if err := h.uninstall(); err != nil {
		t.Error(err)
	}
	if files, _ := filepath.Glob("/etc/systemd/system/" + h.name + "*"); len(files) != 0 {
		t.Error("left behind: ", files)
	}
	if _, err := os.Stat(h.socket(uid)); err == nil {
		t.Error("the socket is still there")
	}
}

// TestLinuxNetwork changes the way to the internet. The end of a sleep is a message of systemd-logind.
func TestLinuxNetwork(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights, use: make test-root")
	}
	const dev = "sstptest0" // starts like the interface of the VPN, and so does not count
	defer out("ip", "link", "del", "wantest0")
	defer out("ip", "link", "del", dev)
	news := make(chan bool, 100)
	expect := func(what string, want int) {
		t.Helper()
		n := 0
		for {
			select {
			case <-news:
				n++
				continue
			case <-time.After(700 * time.Millisecond):
			}
			break
		}
		if n != want {
			t.Errorf("%s: %d messages, want %d", what, n, want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchNetwork(ctx, func(online bool) { news <- online })
	expect("start", 1)
	for _, d := range []string{"wantest0", dev} {
		if s := out("ip", "link", "add", d, "type", "dummy"); s != "" {
			t.Fatal(s)
		}
		out("ip", "addr", "add", "198.18.7.1/24", "dev", d)
		out("ip", "link", "set", d, "up")
	}
	expect("new interfaces", 0)
	out("ip", "route", "add", "default", "dev", dev, "metric", "9000")
	expect("route of a VPN", 0)
	out("ip", "route", "add", "default", "via", "198.18.7.9", "dev", "wantest0", "metric", "9001", "onlink")
	expect("new way", 1)
	out("ip", "link", "del", "wantest0")
	expect("way is gone", 1)
	for _, before := range []string{"true", "false"} { // before and after the sleep
		if s := out("busctl", "emit", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", "b", before); s != "" {
			t.Fatal(s)
		}
	}
	expect("sleep", 1)
}
