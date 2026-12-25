//go:build darwin

package main

import (
	"encoding/hex"
	"fmt"
	"net"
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

	l := newLab(t, MethodPEAPTLS, func(l *lab) {
		l.cfg.DNSSuffixes = []string{testDomain}
		l.cfg.DNSRules = []DNSRule{{"special." + testDomain, []string{"198.18.0.54"}}}
		l.cfg.Exclude = []string{"198.18.255.0/24"}
	})
	realNet = true
	defer func() { realNet = false }()
	c := connect(t, l.cfg)
	c.wait("connected")
	time.Sleep(500 * time.Millisecond)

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
	if s := out("/usr/sbin/netstat", "-rnf", "inet"); strings.Contains(s, "198.18") {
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

// Only a program that runs as root may take the settings from the agent.
func TestMacHelperRights(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights, use: make test-root")
	}
	dir, err := os.MkdirTemp("/tmp", "sstp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	os.Chmod(dir, 0o755)
	os.Chmod(sock, 0o777)
	const nobody = 4294967294
	for uid, want := range map[uint32]bool{0: true, nobody: false} {
		c := exec.Command("/usr/bin/nc", "-U", sock)
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		l.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
		x, err := l.Accept()
		if err != nil {
			t.Fatal(uid, err)
		}
		if peerIsHelper(x) != want {
			t.Errorf("user %d accepted: %v", uid, !want)
		}
		x.Close()
		c.Process.Kill()
		c.Wait()
	}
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
	fmt.Printf("\nTest server on %s\nFiles for the app: %s\nCertificate password: secret (only for this test certificate)\nWhen connected, try: ping 198.18.0.1   and   ping intranet.%s\nStop with Ctrl-C\n\n", l.cfg.Server, dir, testDomain)
	seen := ""
	for {
		time.Sleep(time.Second)
		if s := fmt.Sprintf("logins %d, connected %d, clean disconnects %d, problems: %q", l.logins.Load(), l.up.Load(), l.goodbye.Load(), l.problems()); s != seen {
			fmt.Println(time.Now().Format("15:04:05"), s)
			seen = s
		}
	}
}
