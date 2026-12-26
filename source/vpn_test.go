package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// lab is a server with its certificates and a client configuration that fits.
type lab struct {
	*testServer
	ca  *testCA
	cfg Config
}

const testUser, testPass = "test.user@corp.test", "Pässword1!"

func newLab(t testing.TB, method string, change func(*lab)) *lab {
	ca := newCA(t, "Corp Root CA")
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	l := &lab{ca: ca, testServer: &testServer{method: method, user: testUser, pass: testPass, nps: ca.server(t, "nps1.corp.test"), clientCA: pool, npsStyle: true}}
	l.cfg = Config{Method: method, CA: ca.pem(), ServerNames: []string{"nps1.corp.test"}, Routes: []string{"198.18.0.0/16"}, DNSSuffixes: []string{"corp.test", "lab.corp.test"}, DNSRules: []DNSRule{{".Lab.corp.test", []string{"198.18.0.54"}}}, RequireBinding: true}
	if method == MethodPEAPMSCHAP {
		l.cfg.Username, l.cfg.Password = testUser, testPass
	} else {
		l.cfg.P12, l.cfg.P12Password = p12(t, ca.user(t, testUser), "secret"), "secret"
	}
	sstp := ca.server(t, "vpn.corp.test")
	if change != nil {
		change(l)
	}
	l.cfg.Server = startServer(t, l.testServer, sstp)
	t.Cleanup(func() {
		if p := l.problems(); p != "" {
			t.Log("server:", p)
		}
	})
	return l
}

type fakeTun struct {
	in, out chan []byte
	closed  chan struct{}
	once    sync.Once
}

func (f *fakeTun) Read(p []byte) (int, error) {
	select {
	case b := <-f.in:
		return copy(p, b), nil
	case <-f.closed:
		return 0, io.EOF
	}
}
func (f *fakeTun) Write(p []byte) (int, error) {
	select {
	case f.out <- append([]byte(nil), p...):
	case <-f.closed:
	}
	return len(p), nil
}
func (f *fakeTun) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

type client struct {
	t      testing.TB
	st     chan Status
	tuns   chan *fakeTun
	nets   chan netSettings
	undone atomic.Int32
	stop   context.CancelFunc
	ended  chan struct{}
	check  chan struct{}
}

var realNet bool // use the real network interface, needs administrator rights

func connect(t testing.TB, cfg Config) *client {
	c := &client{t: t, st: make(chan Status, 1000), tuns: make(chan *fakeTun, 10), nets: make(chan netSettings, 10), ended: make(chan struct{}), check: make(chan struct{}, 1)}
	oldTun, oldNet := newTun, setupNet
	if !realNet {
		c.fakeNet()
	}
	var ctx context.Context
	ctx, c.stop = context.WithCancel(context.Background())
	go func() {
		defer close(c.ended)
		runVPN(ctx, &cfg, nil, c.check, func(s Status) {
			if s.Log != "" {
				t.Log("client:", s.Log)
			}
			c.st <- s
		})
	}()
	t.Cleanup(func() { c.stop(); <-c.ended; newTun, setupNet = oldTun, oldNet })
	return c
}

func (c *client) fakeNet() {
	newTun = func() (io.ReadWriteCloser, string, error) {
		f := &fakeTun{in: make(chan []byte), out: make(chan []byte, 100), closed: make(chan struct{})}
		c.tuns <- f
		return f, "utun99", nil
	}
	setupNet = func(n netSettings, _, _ func(string, ...any)) (func(), error) {
		c.nets <- n
		return func() { c.undone.Add(1) }, nil
	}
}

func (c *client) wait(state string) Status {
	c.t.Helper()
	timeout := time.After(70 * time.Second)
	for {
		select {
		case s := <-c.st:
			if s.State == state {
				return s
			}
			if s.State == "disconnected" {
				c.t.Fatalf("waiting for %s, but: %+v", state, s)
			}
		case <-timeout:
			c.t.Fatal("timeout waiting for " + state)
		}
	}
}

func ping(seq byte, size int) []byte {
	p := make([]byte, 28+size)
	p[0], p[8], p[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], []byte{198, 18, 0, 77, 198, 18, 0, 1})
	p[20], p[27] = 8, seq
	for i := range size {
		p[28+i] = byte(i) ^ seq
	}
	binary.BigEndian.PutUint16(p[10:], checksum(p[:20]))
	binary.BigEndian.PutUint16(p[22:], checksum(p[20:]))
	return p
}

func (c *client) pingAll(f *fakeTun) {
	c.t.Helper()
	for i, size := range []int{0, 1, 56, 1372} {
		q := ping(byte(i), size)
		f.in <- q
		select {
		case r := <-f.out:
			if !bytes.Equal(r, reflect(q)) {
				c.t.Fatalf("answer to ping with %d bytes: %x", size, r)
			}
		case <-time.After(5 * time.Second):
			c.t.Fatalf("no answer to ping with %d bytes", size)
		}
	}
}

func TestLogin(t *testing.T) {
	for _, m := range []string{MethodTLS, MethodPEAPTLS, MethodPEAPMSCHAP} {
		for name, change := range map[string]func(*lab){
			"nps":            nil,
			"other server":   func(l *lab) { l.npsStyle = false },
			"sha1 only":      func(l *lab) { l.hashes = 1 },
			"tiny fragments": func(l *lab) { l.frag = 90 },
			"big fragments":  func(l *lab) { l.frag = 4000 },
			"no binding":     func(l *lab) { l.noBinding, l.cfg.RequireBinding = true, false },
		} {
			t.Run(m+"/"+name, func(t *testing.T) {
				l := newLab(t, m, change)
				c := connect(t, l.cfg)
				s := c.wait("connected")
				if s.IP != "198.18.0.77" || !slices.Equal(s.DNS, []string{"198.18.0.53"}) {
					t.Fatalf("%+v", s)
				}
				n := <-c.nets
				if n.MTU != 1400 || n.Peer != netip.MustParseAddr("198.18.0.1") || n.Server != netip.MustParseAddr("127.0.0.1") || !slices.Equal(n.Routes, []string{"198.18.0.0/16"}) ||
					fmt.Sprint(n.Resolvers) != "[{{corp.test [198.18.0.53]} false} {{lab.corp.test [198.18.0.54]} false}]" {
					t.Fatalf("%+v", n)
				}
				f := <-c.tuns
				c.pingAll(f)
				c.stop()
				<-c.ended
				select {
				case <-f.closed:
				default:
					t.Fatal("interface left open")
				}
				for i := 0; l.goodbye.Load() == 0 && i < 100; i++ {
					time.Sleep(10 * time.Millisecond)
				}
				if p := l.problems(); p != "" || c.undone.Load() != 1 || l.goodbye.Load() != 1 {
					t.Fatalf("server: %q, network undone %d times, clean disconnects %d", p, c.undone.Load(), l.goodbye.Load())
				}
			})
		}
	}
}

// Every failed login must end with a clear message and must not be tried again.
func TestRefused(t *testing.T) {
	for name, x := range map[string]struct {
		method, want string
		logins       int32
		change       func(*lab)
	}{
		"wrong password":         {MethodPEAPMSCHAP, "wrong user name or password", 1, func(l *lab) { l.cfg.Password = "nope" }},
		"certificate refused":    {MethodTLS, "TLS login failed: remote error", 1, func(l *lab) { l.clientCA = x509.NewCertPool() }},
		"refused inside PEAP":    {MethodPEAPTLS, "TLS login failed: remote error", 1, func(l *lab) { l.clientCA = x509.NewCertPool() }},
		"NPS name":               {MethodPEAPMSCHAP, "the login server is nps1.corp.test, nps1.corp.test, but only other.corp.test is allowed", 1, func(l *lab) { l.cfg.ServerNames = []string{"other.corp.test"} }},
		"NPS name not set":       {MethodTLS, `calls itself "nps1.corp.test"`, 1, func(l *lab) { l.cfg.ServerNames = nil }},
		"NPS thumbprint":         {MethodTLS, "does not come from the root CA named in the profile", 1, func(l *lab) { l.cfg.RootThumbprints = []string{strings.Repeat("ab", 20)} }},
		"NPS from another CA":    {MethodPEAPMSCHAP, "is not trusted, choose your internal root CA", 1, func(l *lab) { l.nps = newCA(t, "Evil").server(t, "nps1.corp.test") }},
		"VPN from another CA":    {MethodPEAPMSCHAP, "failed to verify certificate", 0, func(l *lab) { l.cfg.CA = nil }},
		"no crypto binding":      {MethodPEAPTLS, "sent no crypto binding", 1, func(l *lab) { l.noBinding = true }},
		"attacker in the middle": {MethodPEAPMSCHAP, "crypto binding check failed", 1, func(l *lab) { l.badMAC = true }},
		"p12 password":           {MethodTLS, "wrong password for the certificate file", 0, func(l *lab) { l.cfg.P12Password = "x" }},
		"certificate expired": {MethodTLS, "your certificate is not valid now", 0, func(l *lab) {
			l.cfg.P12 = p12(t, l.ca.issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "x"}, NotAfter: time.Now().Add(-time.Minute)}), "secret")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, x.method, x.change)
			c := connect(t, l.cfg)
			s := c.wait("disconnected")
			if !strings.Contains(s.Error, x.want) {
				t.Fatalf("got %q, want %q", s.Error, x.want)
			}
			select {
			case <-c.ended:
			case <-time.After(5 * time.Second):
				t.Fatal("client goes on after a refused login")
			}
			if n := l.logins.Load(); n != x.logins || len(c.tuns) != 0 {
				t.Fatalf("%d logins, %d interfaces", n, len(c.tuns))
			}
		})
	}
}

func TestReconnect(t *testing.T) {
	l := newLab(t, MethodPEAPTLS, nil)
	c := connect(t, l.cfg)
	c.wait("connected")
	c.pingAll(<-c.tuns)
	l.dropAll()
	if s := c.wait("retrying"); !strings.Contains(s.Error, "connection lost") {
		t.Fatalf("%+v", s)
	}
	c.wait("connected")
	c.pingAll(<-c.tuns)
	if c.undone.Load() != 1 || l.logins.Load() != 2 || l.problems() != "" {
		t.Fatal(c.undone.Load(), l.logins.Load(), l.problems())
	}

	// If the login stops working meanwhile, there is exactly one more try.
	l.clientCA = x509.NewCertPool()
	l.dropAll()
	if s := c.wait("disconnected"); !strings.Contains(s.Error, "TLS login failed") {
		t.Fatalf("%+v", s)
	}
	<-c.ended
	if l.logins.Load() != 3 {
		t.Fatal(l.logins.Load(), "logins")
	}
}

// A server that keeps the connection open but no longer answers.
func TestDeadServer(t *testing.T) {
	if os.Getenv("SSTP_SLOW") == "" {
		t.Skip("takes a minute, set SSTP_SLOW=1")
	}
	l := newLab(t, MethodPEAPMSCHAP, nil)
	c := connect(t, l.cfg)
	c.wait("connected")
	time.Sleep(40 * time.Second) // longer than the echo interval: a healthy server keeps the connection
	c.pingAll(<-c.tuns)
	l.silent.Store(true)
	start := time.Now()
	if s := c.wait("retrying"); s.Error != "the server no longer answers" {
		t.Fatalf("%+v", s)
	}
	if d := time.Since(start); d < 45*time.Second || d > 55*time.Second {
		t.Fatal("noticed after", d)
	}
}

// setTimes makes the client less patient until the test ends.
func setTimes(t *testing.T, setup, login, idle, hint, probe time.Duration) {
	a, b, c, d, e := setupLimit, loginLimit, loginIdle, loginHint, probeLimit
	setupLimit, loginLimit, loginIdle, loginHint, probeLimit = setup, login, idle, hint, probe
	t.Cleanup(func() { setupLimit, loginLimit, loginIdle, loginHint, probeLimit = a, b, c, d, e })
}

// A network that goes away in the middle of a login is no reason to give up.
func TestReconnectAfterCutLogin(t *testing.T) {
	l := newLab(t, MethodPEAPMSCHAP, nil)
	c := connect(t, l.cfg)
	c.wait("connected")
	l.cutLogins.Store(1)
	l.dropAll()
	c.wait("retrying")
	if s := c.wait("retrying"); !strings.Contains(s.Error, "closed the connection during login") {
		t.Fatalf("%+v", s)
	}
	c.wait("connected")
	c.stop()
	<-c.ended

	// The first login is different: the server probably does not want it.
	l.cutLogins.Store(1)
	n := l.logins.Load()
	c = connect(t, l.cfg)
	if s := c.wait("disconnected"); !strings.Contains(s.Error, "closed the connection during login") || l.logins.Load() != n+1 {
		t.Fatalf("%+v, %d logins", s, l.logins.Load()-n)
	}
}

// After sleep or a change of the network, a dead connection must be noticed quickly.
func TestCheck(t *testing.T) {
	setTimes(t, time.Minute, time.Minute, time.Minute, time.Minute, 2*time.Second)
	l := newLab(t, MethodPEAPMSCHAP, nil)
	c := connect(t, l.cfg)
	c.wait("connected")
	f := <-c.tuns
	c.check <- struct{}{}
	time.Sleep(4 * time.Second)
	c.pingAll(f) // still the same connection
	if n := l.logins.Load(); n != 1 {
		t.Fatal(n, "logins, although the connection was fine")
	}

	l.silent.Store(true)
	c.check <- struct{}{}
	start := time.Now()
	if s := c.wait("retrying"); !strings.Contains(s.Error, "did not survive") {
		t.Fatalf("%+v", s)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatal("noticed after", d)
	}
	l.silent.Store(false)
	c.wait("connected")
}

// Somebody needs a moment to approve the login on a phone.
func TestSlowApproval(t *testing.T) {
	setTimes(t, 2*time.Second, time.Minute, 30*time.Second, time.Second, time.Minute)
	l := newLab(t, MethodPEAPMSCHAP, func(l *lab) { l.approval = 5 * time.Second })
	c := connect(t, l.cfg)
	hinted := false
	for s := range c.st {
		hinted = hinted || strings.Contains(s.Detail, "approve the login")
		if s.State == "disconnected" {
			t.Fatalf("%+v", s)
		}
		if s.State == "connected" {
			break
		}
	}
	if !hinted {
		t.Error("the window did not say why it takes so long")
	}

	setTimes(t, 2*time.Second, time.Minute, 2*time.Second, time.Second, time.Minute)
	c.stop()
	<-c.ended
	c = connect(t, l.cfg)
	if s := c.wait("disconnected"); s.Error != "the login took too long" {
		t.Fatalf("%+v", s)
	}
}

func TestPlanDNS(t *testing.T) {
	c := Config{SearchDomains: []string{"corp.test", "lab.test"}, DNSSuffixes: []string{"corp.test", "other.test"},
		DNSRules: []DNSRule{{"lab.test", []string{"10.9.0.53"}}, {"x.test", []string{"10.9.0.54", "10.9.0.55"}}}}
	r := planDNS(&c, []string{"10.0.0.53"})
	if s := fmt.Sprint(r); s != "[{{corp.test [10.0.0.53]} true} {{lab.test [10.9.0.53]} true} {{other.test [10.0.0.53]} false} {{x.test [10.9.0.54 10.9.0.55]} false}]" {
		t.Error(s)
	}
	if s := fmt.Sprint(planDNS(&c, nil)); s != "[{{lab.test [10.9.0.53]} true} {{x.test [10.9.0.54 10.9.0.55]} false}]" {
		t.Error("without servers: ", s)
	}
	cmds, n := storeCommands(netSettings{Resolvers: r[2:], Proxy: "proxy.corp.test:8080"})
	want := `d.init
d.add ServerAddresses * 10.0.0.53
d.add SupplementalMatchDomains * other.test
d.add SearchOrder # 100000
d.add SupplementalMatchDomainsNoSearch # 1
add State:/Network/Service/sstpconnect-dns0/DNS temporary
d.init
d.add ServerAddresses * 10.9.0.54 10.9.0.55
d.add SupplementalMatchDomains * x.test
d.add SearchOrder # 100001
d.add SupplementalMatchDomainsNoSearch # 1
add State:/Network/Service/sstpconnect-dns1/DNS temporary
d.init
d.add SupplementalMatchDomains * ""
d.add HTTPEnable # 1
d.add HTTPProxy proxy.corp.test
d.add HTTPPort # 8080
d.add HTTPSEnable # 1
d.add HTTPSProxy proxy.corp.test
d.add HTTPSPort # 8080
d.add ExcludeSimpleHostnames # 1
d.add ExceptionsList * *.local 169.254/16
add State:/Network/Service/sstpconnect-proxy/Proxies temporary
`
	if cmds != want || n != 3 {
		t.Errorf("%d\n%s", n, cmds)
	}
	if cmds, _ := storeCommands(netSettings{Proxy: "http://pac.corp.test/proxy.pac"}); !strings.Contains(cmds, "d.add ProxyAutoConfigURLString http://pac.corp.test/proxy.pac\n") {
		t.Error(cmds)
	}
}

const proxyText = `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
    2 : *.corp.test
    3 : 10.0.0.0/8
  }
  HTTPSEnable : 1
  HTTPSPort : PORT
  HTTPSProxy : 127.0.0.1
  __SCOPED__ : <dictionary> {
    en0 : <dictionary> {
      HTTPSProxy : wrong.test
    }
  }
}`

func TestParseProxy(t *testing.T) {
	on := strings.Replace(proxyText, "PORT", "8080", 1)
	for _, x := range []struct{ settings, host, want string }{
		{on, "vpn.example.com", "127.0.0.1:8080"},
		{on, "VPN.corp.test", ""},
		{on, "10.1.2.3", ""},
		{on, "192.0.2.1", "127.0.0.1:8080"},
		{strings.Replace(on, "HTTPSEnable : 1", "HTTPSEnable : 0", 1), "vpn.example.com", ""},
		{"<dictionary> {\n  FTPPassive : 1\n}", "vpn.example.com", ""},
		{"", "vpn.example.com", ""},
	} {
		if got := parseProxy(x.settings, x.host); got != x.want {
			t.Errorf("%s: %q, want %q", x.host, got, x.want)
		}
	}
}

func TestDialProxy(t *testing.T) {
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host == "forbidden.test:443" {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, "no", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		down, _, _ := w.(http.Hijacker).Hijack()
		go func() { io.Copy(up, down); up.Close() }()
		io.Copy(down, up)
		down.Close()
	}))
	defer proxy.Close()
	d := &net.Dialer{Timeout: 5 * time.Second}
	at := proxy.Listener.Addr().String()
	c, err := dialProxy(context.Background(), d, at, target.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "hello")
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatal(err, b)
	}
	if _, err := dialProxy(context.Background(), d, at, "forbidden.test:443"); err == nil || !strings.Contains(err.Error(), "403 Forbidden") {
		t.Error(err)
	}
}

func TestNoSSTPServer(t *testing.T) {
	ca := newCA(t, "Corp Root CA")
	for want, answer := range map[string]string{
		"refused SSTP: HTTP/1.1 404 Not Found": "HTTP/1.1 404 Not Found\r\n\r\n",
		"does not answer as an SSTP server":    "",
	} {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{ca.server(t, "x.test")}})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if c, err := ln.Accept(); err == nil {
				c.Read(make([]byte, 1000))
				io.WriteString(c, answer)
				c.Close()
			}
		}()
		c := connect(t, Config{Server: ln.Addr().String(), Method: MethodPEAPMSCHAP, Username: "u", Password: "p", CA: ca.pem()})
		if s := c.wait("disconnected"); !strings.Contains(s.Error, want) {
			t.Fatalf("%+v", s)
		}
		ln.Close()
	}
}

func TestPlanRoutes(t *testing.T) {
	ip := netip.MustParseAddr
	for _, x := range []struct {
		c    Config
		ip   string
		want string
	}{
		{Config{Routes: []string{"192.0.2.0/24"}}, "10.1.2.3", "192.0.2.0/24"},
		{Config{ClassRoute: true}, "10.1.2.3", "10.0.0.0/8"},
		{Config{ClassRoute: true}, "172.16.2.3", "172.16.0.0/16"},
		{Config{ClassRoute: true}, "192.168.2.3", "192.168.2.0/24"},
		{Config{ClassRoute: true, Routes: []string{"10.0.0.0/8"}}, "10.1.2.3", "10.0.0.0/8"},
		{Config{Routes: []string{"0.0.0.0/0"}}, "10.1.2.3", "0.0.0.0/1 128.0.0.0/1"},
		{Config{FullTunnel: true, Routes: []string{"10.0.0.0/8"}}, "10.1.2.3", "0.0.0.0/1 128.0.0.0/1"},
	} {
		if got := strings.Join(planRoutes(&x.c, ip(x.ip)), " "); got != x.want {
			t.Errorf("%+v: %s", x, got)
		}
	}
	if covers([]string{"10.0.0.0/8"}, ip("11.0.0.1")) || !covers([]string{"10.0.0.0/8", "128.0.0.0/1"}, ip("203.0.113.1")) {
		t.Error("covers")
	}
}

func TestCertificateFile(t *testing.T) {
	ca := newCA(t, "Corp Root CA")
	u := ca.user(t, testUser)
	try := func(b []byte) (*credentials, error) {
		return loadCredentials(&Config{Method: MethodTLS, P12: b, P12Password: "x"}, nil)
	}
	cr, err := try(p12(t, u, "x", ca.cert))
	if err != nil || cr.identity != testUser || len(cr.cert.Certificate) != 1 {
		t.Fatal(err, cr)
	}
	swapped := tls.Certificate{PrivateKey: u.PrivateKey, Leaf: ca.cert} // the CA certificate comes first in the file
	if cr, err = try(p12(t, swapped, "x", u.Leaf)); err != nil || cr.identity != testUser || cr.cert.Leaf != nil && !cr.cert.Leaf.Equal(u.Leaf) {
		t.Fatal(err, cr)
	}
	if _, err = try(p12(t, swapped, "x")); err == nil || !strings.Contains(err.Error(), "no certificate that belongs to its private key") {
		t.Fatal(err)
	}
	if _, err = try([]byte("hello")); err == nil {
		t.Fatal("accepted garbage")
	}
}

func TestNameRules(t *testing.T) {
	for _, x := range []struct {
		pattern, name string
		want          bool
	}{
		{"nps1.corp.test", "NPS1.corp.test", true},
		{"nps1.corp.test", "nps1xcorp.test", false}, // a plain name is not a pattern
		{`nps\d\.corp\.test`, "nps2.corp.test", true},
		{`.*\.corp\.test`, "a.corp.test.evil.example", false},
		{`(`, "(x", false},
	} {
		if nameMatches(x.pattern, x.name) != x.want {
			t.Errorf("%+v", x)
		}
	}
	// A certificate without any name must be an error, not a crash.
	ca := newCA(t, "Corp Root CA")
	c := ca.issue(t, &x509.Certificate{})
	cr := &credentials{roots: x509.NewCertPool()}
	cr.roots.AddCert(ca.cert)
	if err := cr.verifyNPS(&Config{}, []*x509.Certificate{c.Leaf}); err == nil || !strings.Contains(err.Error(), "contains no name") {
		t.Error(err)
	}
}

func BenchmarkTunnel(b *testing.B) {
	l := newLab(b, MethodPEAPMSCHAP, nil)
	c := connect(b, l.cfg)
	c.wait("connected")
	f := <-c.tuns
	q := ping(1, 1372)
	b.SetBytes(int64(2 * len(q)))
	b.ResetTimer()
	go func() {
		for range b.N {
			f.in <- q
		}
	}()
	for range b.N {
		<-f.out
	}
}

// ---------- hostile input: nothing the server or a file contains may crash the client ----------

type nullConn struct{ net.Conn }

func (nullConn) Write(p []byte) (int, error)      { return len(p), nil }
func (nullConn) SetWriteDeadline(time.Time) error { return nil }
func (nullConn) Close() error                     { return nil }
func (nullConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}

func FuzzFrame(f *testing.F) {
	for _, s := range []string{"\xff\x03\xc0\x21\x01\x01\x00\x08\x03\x04\xc2\x27", "\xc0\x21\x03\x00\x00\x08\x01\x04\x05\x78", "\x80\x21\x01\x01\x00\x0a\x03\x06\x0a\x00\x00\x01",
		"\x80\x21\x03\x01\x00\x0a\x03\x06\x0a\x00\x00\x02", "\x80\xfd\x01\x01\x00\x04", "\xc2\x27\x01\x01\x00\x05\x01", "\x00\x21\x45\x00"} {
		f.Add([]byte(s), []byte(s), true)
	}
	newTun = func() (io.ReadWriteCloser, string, error) {
		return &fakeTun{in: make(chan []byte), out: make(chan []byte, 100), closed: make(chan struct{})}, "utun99", nil
	}
	setupNet = func(netSettings, func(string, ...any), func(string, ...any)) (func(), error) { return func() {}, nil }
	f.Fuzz(func(t *testing.T, a, b []byte, authed bool) {
		cfg := &Config{Method: MethodPEAPMSCHAP}
		s := &session{cfg: cfg, creds: &credentials{identity: "u"}, report: func(Status) {}, conn: &sstpConn{c: nullConn{}, certs: [][]byte{{1}}}, authed: authed, mtu: maxMTU}
		s.start()
		s.sendReq(s.lcp)
		s.sendReq(s.ipcp)
		s.frame(a)
		s.frame(b)
		s.conn.parseAck(a)
		statusText(a)
		s.eap.close()
		if s.tun != nil {
			s.tun.Close()
		}
	})
}

func FuzzInnerPEAP(f *testing.F) {
	for _, s := range []string{"\x01", "\x01\x01\x00\x05\x01", "\x01\x01\x00\x10\xfe\x00\x01\x37\x00\x00\x00\x22\x00\x00\x00\x01", "\x1a\x01\x01\x00\x18\x10aaaaaaaaaaaaaaaaNPS", "\x01\x01\x00\x0b\x21\x80\x03\x00\x02\x00\x01"} {
		f.Add([]byte(s), []byte(s))
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		e := newEAPPeer(&Config{Method: MethodPEAPMSCHAP, Password: "p"}, &credentials{identity: "u"}, func(string, ...any) {})
		e.outer = &tlsLayer{keys: make([]byte, 128)}
		for _, x := range [][]byte{a, b} {
			if len(x) > 0 {
				e.peapInner(x)
			}
		}
		if e.ready && !e.chap.ok {
			t.Fatal("login counted without a proven password")
		}
	})
}

func FuzzImport(f *testing.F) {
	f.Add([]byte(profile))
	f.Fuzz(func(t *testing.T, b []byte) {
		var c Config
		importXML(b, &c)
	})
}
