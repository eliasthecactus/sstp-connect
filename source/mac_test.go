//go:build darwin

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testDomain = "sstp-connect.test"

func out(name string, args ...string) string {
	b, _ := exec.Command(name, args...).CombinedOutput()
	return string(b)
}

func routeInterface(addr string) string {
	for _, l := range strings.Split(out("/sbin/route", "-n", "get", addr), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), ": "); ok && k == "interface" {
			return v
		}
	}
	return ""
}

func TestNextHop(t *testing.T) {
	hop, err := nextHop("127.0.0.1")
	if err != nil || strings.Join(hop, " ") != "-interface lo0" {
		t.Fatal(hop, err)
	}
}

// fakeMac answers like the programs of macOS, with a routing table of its own.
type fakeMac struct {
	routes map[string]string
	store  []string
}

func (f *fakeMac) sh(name string, args ...string) (string, error) {
	if filepath.Base(name) != "route" {
		return "", nil
	}
	fail := func(cmd, dest, gw, why string) (string, error) { // and exit code 0, like the real one
		return fmt.Sprintf("route: writing to routing socket: %s\n%s net %s: gateway %s: %s\n", why, cmd, dest, gw, why), nil
	}
	switch args[1] {
	case "get":
		if args[2] == "203.0.113.9" {
			return "route: writing to routing socket: not in table\n", nil
		}
		return "   route to: x\n    gateway: 192.168.1.1\n  interface: en0\n", nil
	case "add":
		dest, gw := args[3], args[len(args)-1]
		if _, ok := f.routes[dest]; ok {
			return fail("add", dest, gw, "File exists")
		}
		f.routes[dest] = gw
	case "delete": // does not look at the gateway, like the kernel
		if _, ok := f.routes[args[3]]; !ok {
			return fail("delete", args[3], args[len(args)-1], "not in table")
		}
		delete(f.routes, args[3])
	}
	return args[1] + " net\n", nil
}

// Routes that were there before the VPN must still be there after it.
func TestForeignRoutes(t *testing.T) {
	f := &fakeMac{routes: map[string]string{"192.168.1.0/24": "en0", "10.50.0.0/16": "utun3"}}
	oldSh, oldPublish := sh, publish
	defer func() { sh, publish = oldSh, oldPublish }()
	sh = f.sh
	publish = func(cmds string, count int) (func(), error) {
		f.store = append(f.store, cmds)
		return func() { f.store = nil }, nil
	}
	var warned []string
	ip := netip.MustParseAddr
	undo, err := configure(netSettings{Name: "utun9", IP: ip("192.168.1.77"), Peer: ip("192.168.1.2"), MTU: 1400, Server: ip("10.1.2.3"),
		Routes: []string{"192.168.1.0/24", "10.0.0.0/8"}, Exclude: []string{"10.50.0.0/16", "10.1.2.3/32", "203.0.113.9/32"},
		Resolvers: []resolver{{DNSRule{"corp.test", []string{"10.0.0.53"}}, true}}},
		t.Logf, func(f string, a ...any) { warned = append(warned, fmt.Sprintf(f, a...)) })
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(f.routes); s != "map[10.0.0.0/8:utun9 10.1.2.3/32:192.168.1.1 10.50.0.0/16:utun3 192.168.1.0/24:en0]" {
		t.Error("connected: ", s)
	}
	if len(warned) != 2 || !strings.HasPrefix(warned[0], "203.0.113.9/32 could not be kept outside") || !strings.HasPrefix(warned[1], "192.168.1.0/24 does not go through the VPN, because") {
		t.Errorf("%q", warned)
	}
	if len(f.store) != 1 {
		t.Error("no DNS settings")
	}
	undo()
	if s := fmt.Sprint(f.routes); s != "map[10.50.0.0/16:utun3 192.168.1.0/24:en0]" || f.store != nil {
		t.Error("disconnected: ", s, f.store)
	}
}

// The program of macOS that changes routes says with its exit code that everything is fine.
func TestRouteErrors(t *testing.T) {
	if err := route("get", "-ifscope", "lo0", "198.18.0.1"); err == nil || !strings.Contains(err.Error(), "not in table") {
		t.Error(err)
	}
}

func TestHelperFiles(t *testing.T) {
	h := helperFiles{"local.sstpconnect.test", filepath.Join(t.TempDir(), "program"), t.TempDir(), t.TempDir()}
	f := h.plist(501)
	os.WriteFile(f, []byte(h.plistText(501)), 0o644)
	must(t, "/usr/bin/plutil", "-lint", f)
	exe, _ := os.Executable()
	b, _ := os.ReadFile(exe)
	os.WriteFile(h.program, b, 0o755)
	if os.Geteuid() != 0 && h.current(501) {
		t.Error("a helper that a user can change was accepted")
	}
	if os.Geteuid() != 0 && (h.install(501) == nil || h.uninstall() == nil) {
		t.Error("installed without administrator rights")
	}
}

// TestMain lets launchd start this test program as the helper.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		main()
		return
	}
	os.Exit(m.Run())
}

// testRoutes lists the routes of the test network. Entries with the flag W do not count: macOS makes
// them by itself for every address that a program sends something to, also through other VPNs.
func testRoutes() string {
	var found []string
	for _, l := range strings.Split(out("/usr/sbin/netstat", "-rnf", "inet"), "\n") {
		if f := strings.Fields(l); len(f) > 2 && strings.HasPrefix(f[0], "198.18") && !strings.Contains(f[2], "W") {
			found = append(found, l)
		}
	}
	return strings.Join(found, "\n")
}

func store(key string) string {
	c := exec.Command("/usr/sbin/scutil")
	c.Stdin = strings.NewReader("list " + key + "\nquit\n")
	b, _ := c.Output()
	return string(b)
}

// TestMacHelper installs the helper under another name, connects through it and removes it.
func TestMacHelper(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights, use: make test-root")
	}
	os.MkdirAll("/Library/PrivilegedHelperTools", 0o755) // a new Mac does not have it
	dir, err := os.MkdirTemp("/Library/PrivilegedHelperTools", ".sstp-test-")
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	defer os.RemoveAll(dir)
	h := helperFiles{"local.sstpconnect.test", filepath.Join(dir, "program"), dir, "/var/run"}
	const uid, nobody = 501, 4294967294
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
	for user, want := range map[uint32]bool{uid: true, nobody: false} {
		c := exec.Command("/usr/bin/nc", "-U", h.socket(uid))
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: user, Gid: 20}}
		c.Stdin = strings.NewReader("nonsense\n")
		if err := c.Run(); (err == nil) != want {
			t.Errorf("user %d: %v", user, err)
		}
	}

	l := newLab(t, MethodPEAPMSCHAP, func(l *lab) { l.cfg.DNSSuffixes, l.cfg.DNSRules = []string{testDomain}, nil })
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
		t.Fatal("the helper ended before it was ", state)
	}
	clean := func(when string) {
		t.Helper()
		for i := 0; ; i++ {
			r, k := testRoutes(), store(storeKey+".*")
			if r == "" && !strings.Contains(k, storeKey) {
				return
			}
			if i == 50 {
				t.Fatalf("left behind after %s:\n%s\n%s", when, r, k)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	c, sc := dial()
	wait(sc, "connected")
	if s := out("/sbin/ping", "-n", "-c", "2", "-t", "5", "198.18.0.1"); !strings.Contains(s, "2 packets received") {
		t.Error(s)
	}
	c.CloseWrite()
	wait(sc, "disconnected")
	c.Close()
	clean("disconnecting")

	c, sc = dial()
	wait(sc, "connected")
	c.Close() // the agent died
	clean("the end of the agent")

	c, sc = dial()
	wait(sc, "connected")
	must(t, "/usr/bin/pkill", "-9", "-f", h.program+" serve")
	c.Close()
	clean("a crash of the helper")

	if err := h.uninstall(); err != nil {
		t.Error(err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Error("left behind: ", files)
	}
	if s := out("/bin/launchctl", "print", "system/"+h.job(uid)); !strings.Contains(s, "Could not find service") {
		t.Error("still registered: ", s)
	}
}

// TestMac uses the real network interface, routes and DNS settings of this Mac. It only touches
// 198.18.0.0/16 (reserved for tests) and the domain sstp-connect.test. Run it with: make test-root
func TestMac(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights, use: make test-root")
	}
	before := routeInterface("198.18.0.1")
	stale := filepath.Join(resolverDir, "stale."+testDomain) // left behind by a crash
	os.MkdirAll(resolverDir, 0o755)
	os.WriteFile(stale, []byte(marker+"\nnameserver 198.18.0.9\n"), 0o644)
	const foreign = "198.18.200.0/24" // like the own network or another VPN
	must(t, "/sbin/route", "-n", "add", "-net", foreign, "-interface", "lo0")
	defer out("/sbin/route", "-n", "delete", "-net", foreign, "-interface", "lo0")

	l := newLab(t, MethodPEAPTLS, func(l *lab) {
		l.cfg.DNSSuffixes = nil
		l.cfg.SearchDomains = []string{testDomain}
		l.cfg.Proxy = "http://198.18.0.1/proxy.pac"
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
	time.Sleep(500 * time.Millisecond)

	if s := testRoutes(); !strings.Contains(s, "198.18.255") || !strings.Contains(s, "198.18.200") {
		t.Error("the check for routes does not see them: ", s)
	}
	ifc := routeInterface("198.18.0.1")
	if !strings.HasPrefix(ifc, "utun") || ifc == before {
		t.Errorf("198.18.0.1 goes to %q", ifc)
	}
	if i := routeInterface("198.18.255.1"); i != before {
		t.Errorf("the excluded network goes to %q, not to %q", i, before)
	}
	if s := out("/sbin/ifconfig", ifc); !strings.Contains(s, "inet 198.18.0.77 --> 198.18.0.1") || !strings.Contains(s, "mtu 1400") {
		t.Error(s)
	}
	for _, size := range []string{"56", "1372"} {
		if s := out("/sbin/ping", "-n", "-D", "-c", "5", "-i", "0.1", "-t", "5", "-s", size, "198.18.0.1"); !strings.Contains(s, "5 packets received") {
			t.Error(s)
		} else {
			t.Log(strings.TrimSpace(s[strings.LastIndex(strings.TrimSpace(s), "\n"):]))
		}
	}
	if s := out("/usr/bin/dscacheutil", "-q", "host", "-a", "name", "intranet."+testDomain); !strings.Contains(s, "198.18.0.1") {
		t.Errorf("DNS through the VPN: %q", s)
	}
	if s := out("/usr/bin/dscacheutil", "-q", "host", "-a", "name", "sstp-short-name"); !strings.Contains(s, "198.18.0.1") {
		t.Errorf("short name: %q\n%s", s, out("/usr/sbin/scutil", "--dns"))
	}
	if s := out("/usr/sbin/scutil", "--proxy"); !strings.Contains(s, "ProxyAutoConfigURLString : http://198.18.0.1/proxy.pac") {
		t.Errorf("proxy: %s", s)
	}
	if s := out("/usr/bin/dscacheutil", "-q", "host", "-a", "name", "server.special."+testDomain); !strings.Contains(s, "198.18.0.2") {
		t.Errorf("DNS rule for one domain: %q", s)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("old DNS file was not removed")
		os.Remove(stale)
	}

	// Reconnect with the real interface.
	l.dropAll()
	c.wait("retrying")
	c.wait("connected")
	if s := out("/sbin/ping", "-n", "-c", "2", "-t", "5", "198.18.0.1"); !strings.Contains(s, "2 packets received") {
		t.Error("after reconnecting: ", s)
	}
	ifc = routeInterface("198.18.0.1")

	c.stop()
	<-c.ended
	if i := routeInterface("198.18.0.1"); i != before {
		t.Errorf("route left behind: %q", i)
	}
	if i := routeInterface("198.18.200.1"); i != "lo0" {
		t.Errorf("the route of somebody else is gone, now %q", i)
	}
	out("/sbin/route", "-n", "delete", "-net", foreign, "-interface", "lo0")
	if s := store(storeKey + ".*"); strings.Contains(s, storeKey) {
		t.Error("DNS settings left behind: ", s)
	}
	if s := testRoutes(); s != "" {
		t.Error("routes left behind:\n", s)
	}
	if s := out("/sbin/ifconfig", ifc); !strings.Contains(s, "does not exist") {
		t.Error("interface left behind: ", s)
	}
	if files, _ := filepath.Glob(filepath.Join(resolverDir, "*"+testDomain)); len(files) > 0 {
		t.Error("DNS files left behind:", files)
	}
	if p := l.problems(); p != "" {
		t.Error("server: ", p)
	}
	os.Remove(resolverDir) // only if empty
}

// TestServe runs the test server for trying out the finished app. Run it with: make test-server
func TestServe(t *testing.T) {
	dir := os.Getenv("SSTP_SERVE")
	if dir == "" {
		t.Skip("only for: make test-server")
	}
	l := newLab(t, MethodPEAPTLS, nil)
	h := strings.ToUpper(thumb(l.ca.cert))
	if _, err := hex.DecodeString(h); err != nil {
		t.Fatal(err)
	}
	x := strings.NewReplacer("INNER", "13", "vpn1.corp.test;VPN One", l.cfg.Server+";Test", "nps2.corp.test", "nps9.corp.test",
		"00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00 11 22 33", h, "<Address>10.0.0.0</Address><PrefixSize>8<", "<Address>198.18.0.0</Address><PrefixSize>16<",
		"10.9.9.9", "198.18.255.1", "10.0.0.53,10.0.0.54", "198.18.0.53", "<DomainName>.corp.test", "<DomainName>."+testDomain,
		"<DnsSuffix>corp.test", "<DnsSuffix>"+testDomain).Replace(profile)
	os.MkdirAll(dir, 0o700)
	for name, b := range map[string][]byte{"test-profile.xml": []byte(x), "test-user.p12": l.cfg.P12, "test-root.pem": l.ca.pem()} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Printf("\nTest server on %s\nFiles for the app: %s\nCertificate password: secret (only for this test certificate)\nWhen connected, try: ping 198.18.0.1   and   ping intranet.%s   and   ping intranet\nStop with Ctrl-C\n\n", l.cfg.Server, dir, testDomain)
	seen := ""
	for {
		time.Sleep(time.Second)
		if s := fmt.Sprintf("logins %d, connected %d, clean disconnects %d, problems: %q", l.logins.Load(), l.up.Load(), l.goodbye.Load(), l.problems()); s != seen {
			fmt.Println(time.Now().Format("15:04:05"), s)
			seen = s
		}
	}
}
