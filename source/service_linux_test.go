package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// desk is the background service with a helper that needs no administrator rights.
type desk struct {
	t   *testing.T
	dir string
	s   *service
	end func()
}

func newDesk(t *testing.T) *desk {
	run := shortDir(t)
	t.Setenv("XDG_RUNTIME_DIR", run)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(run, "config"))
	if os.Getenv("SSTP_KEYRING") == "" { // no desktop
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nowhere")
	}
	oldOpen, oldInstalled := openHelper, helperInstalled
	helperInstalled = func() bool { return true }
	hl, err := net.Listen("unix", filepath.Join(run, "helper"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := hl.Accept()
			if err != nil {
				return
			}
			go runHelper(c)
		}
	}()
	openHelper = func(context.Context, func()) (net.Conn, error) { return net.Dial("unix", filepath.Join(run, "helper")) }
	socket, err := serviceSocket()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	dir, err := settingsPath()
	if err != nil {
		t.Fatal(err)
	}
	d := &desk{t: t, dir: dir, s: newService(dir, cancel)}
	ended := make(chan struct{})
	go func() { d.s.run(ctx, l); close(ended) }()
	d.end = func() { cancel(); <-ended }
	t.Cleanup(func() { d.end(); hl.Close(); openHelper, helperInstalled = oldOpen, oldInstalled })
	return d
}

// withoutNet replaces the network interface, routes and DNS.
func withoutNet(t *testing.T) {
	oldTun, oldNet := newTun, setupNet
	(&client{t: t, tuns: make(chan *fakeTun, 10), nets: make(chan netSettings, 10)}).fakeNet()
	t.Cleanup(func() { newTun, setupNet = oldTun, oldNet })
}

type talker struct {
	*remote
	t      *testing.T
	states chan Status
}

func (d *desk) talker() *talker {
	d.t.Helper()
	w := &talker{t: d.t, states: make(chan Status, 1000)}
	r, err := dialService(false, func(a answer) {
		if a.Status != nil {
			w.states <- *a.Status
		}
	})
	if err != nil {
		d.t.Fatal(err)
	}
	w.remote = r
	d.t.Cleanup(r.close)
	if err := r.ask(request{Cmd: "load"}, nil); err != nil { // before that, there are no messages
		d.t.Fatal(err)
	}
	return w
}

func (w *talker) load() (s serviceState) {
	w.t.Helper()
	if err := w.ask(request{Cmd: "load", Window: true}, &s); err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *talker) wait(state string) Status {
	w.t.Helper()
	for {
		select {
		case s := <-w.states:
			if s.State == state {
				return s
			}
			if s.State == "disconnected" {
				w.t.Fatalf("waiting for %s, but: %+v", state, s)
			}
		case <-time.After(30 * time.Second):
			w.t.Fatal("timeout waiting for " + state)
		}
	}
}

// secretsOnDisk looks for the private key and passwords in all files.
func (d *desk) secretsOnDisk(secrets ...string) {
	d.t.Helper()
	filepath.Walk(d.dir, func(path string, st os.FileInfo, err error) error {
		if err != nil || st.IsDir() {
			return err
		}
		if st.Mode().Perm()&0o077 != 0 {
			d.t.Errorf("others can read %s", path)
		}
		b, _ := os.ReadFile(path)
		for _, s := range append(secrets, "PRIVATE KEY") {
			if bytes.Contains(b, []byte(s)) {
				d.t.Errorf("%q is in %s", s, path)
			}
		}
		return nil
	})
}

func TestServiceCertificate(t *testing.T) {
	withKeyring := os.Getenv("SSTP_KEYRING") != ""
	l := newLab(t, MethodPEAPTLS, nil)
	withoutNet(t)
	d := newDesk(t)
	w, other := d.talker(), d.talker()
	p12, cfg := l.cfg.P12, l.cfg
	cfg.P12, cfg.P12Password = nil, ""

	var ask needPassword
	if err := w.ask(request{Cmd: "importCertificate", Data: p12}, nil); !errors.As(err, &ask) {
		t.Fatal(err)
	}
	var i importedCertificate
	if err := w.ask(request{Cmd: "importCertificate", Data: p12, Password: "secret"}, &i); err != nil {
		t.Fatal(err)
	}
	s := w.load()
	if len(s.Identities) != 1 || s.Identities[0].ID != i.ID || s.Identities[0].Locked == withKeyring || s.Keyring != withKeyring || s.Identities[0].Issuer != "Corp Root CA" {
		t.Fatalf("%+v", s)
	}
	cfg.Identity = i.ID
	connect := func(password string) error {
		return w.ask(request{Cmd: "connect", Config: &cfg, Password: password}, nil)
	}
	if !withKeyring {
		if err := connect(""); !errors.As(err, &ask) || !strings.HasPrefix(ask.text, "Password of the certificate") {
			t.Fatal(err)
		}
		if err := connect("wrong"); !errors.As(err, &ask) || !strings.HasPrefix(ask.text, "That was wrong") {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := connect("secret"); err != nil {
			t.Fatal(err)
		}
		if err := connect("secret"); err == nil || !strings.Contains(err.Error(), "already") {
			t.Error(err)
		}
		w.wait("connected")
		if s := other.wait("connected"); s.IP != "198.18.0.77" {
			t.Errorf("%+v", s)
		}
		if err := w.ask(request{Cmd: "removeCertificate", Name: i.ID}, nil); err == nil {
			t.Error("removed the certificate while connected")
		}
		if err := other.ask(request{Cmd: "disconnect"}, nil); err != nil {
			t.Error(err)
		}
		w.wait("disconnected")
		other.wait("disconnected")
	}
	if s := w.load(); s.Config.Identity != i.ID || len(s.Log) == 0 || s.Config.Server != cfg.Server {
		t.Errorf("%+v", s)
	}
	d.secretsOnDisk("secret")
	if err := w.ask(request{Cmd: "removeCertificate", Name: i.ID}, nil); err != nil {
		t.Error(err)
	}
	if s := w.load(); len(s.Identities) != 0 {
		t.Errorf("%+v", s.Identities)
	}
	if err := connect("secret"); err == nil || !strings.Contains(err.Error(), "choose a certificate") {
		t.Error(err)
	}
	for _, id := range []string{"../config", "", "/etc/passwd"} {
		if err := w.ask(request{Cmd: "removeCertificate", Name: id}, nil); err == nil {
			t.Errorf("removed %q", id)
		}
	}
	if p := l.problems(); p != "" {
		t.Error("server: ", p)
	}
}

func TestServicePassword(t *testing.T) {
	withKeyring := os.Getenv("SSTP_KEYRING") != ""
	l := newLab(t, MethodPEAPMSCHAP, nil)
	withoutNet(t)
	d := newDesk(t)
	w := d.talker()
	w.load()
	cfg := l.cfg
	cfg.Password, cfg.SavePassword = "", true
	var ask needPassword
	if err := w.ask(connectRequest(cfg, ""), nil); !errors.As(err, &ask) || !strings.Contains(ask.text, testUser) {
		t.Fatal(err)
	}
	for i := range 2 {
		password := testPass
		if i > 0 && withKeyring {
			password = "" // saved the first time
		}
		if err := w.ask(connectRequest(cfg, password), nil); err != nil {
			t.Fatal(err)
		}
		w.wait("connected")
		w.ask(request{Cmd: "disconnect"}, nil)
		w.wait("disconnected")
	}
	d.secretsOnDisk(testPass)
	if s := strings.Join(w.load().Log, "\n"); strings.Contains(s, testPass) || !withKeyring && !strings.Contains(s, "The password was not saved") {
		t.Error(s)
	}
	if withKeyring { // the user does not want it any more
		cfg.SavePassword = false
		w.ask(connectRequest(cfg, testPass), nil)
		w.wait("connected")
		w.ask(request{Cmd: "disconnect"}, nil)
		w.wait("disconnected")
		cfg.SavePassword = true
		if err := w.ask(connectRequest(cfg, ""), nil); !errors.As(err, &ask) {
			t.Error("the password is still in the keyring: ", err)
		}
	}
}

// The settings file can be edited by hand, and the service connects by itself.
func TestServiceAuto(t *testing.T) {
	l := newLab(t, MethodPEAPMSCHAP, nil)
	withoutNet(t)
	d := newDesk(t)
	w := d.talker()
	cfg := view(l.cfg)
	cfg.AutoConnect = true
	b, _ := json.Marshal(cfg)
	os.WriteFile(filepath.Join(d.dir, "config.json"), b, 0o600)
	if s := w.load(); s.Config.Server != cfg.Server || !s.Config.AutoConnect {
		t.Errorf("%+v", s.Config)
	}
	d.s.connectBySelf(context.Background())
	if s := strings.Join(w.load().Log, "\n"); !strings.Contains(s, "Could not connect by itself: VPN password") {
		t.Error(s)
	}
	cfg.Password = testPass
	if err := w.ask(connectRequest(cfg, ""), nil); err != nil {
		t.Fatal(err)
	}
	w.wait("connected")
	if err := w.ask(request{Cmd: "quit"}, nil); err == nil {
		t.Error("ended while connected")
	}
	d.end() // like at logout
	if n := l.goodbye.Load(); n != 1 {
		t.Errorf("%d clean disconnects", n)
	}
}

func TestDefaultWays(t *testing.T) {
	const head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	for want, table := range map[string]string{
		"":                              head + "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n",
		"eth0 0101A8C0, wlan0 0101A8C0": head + "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\nsstp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\nsstp0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n",
	} {
		if got := defaultWays(table); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestProxySettings(t *testing.T) {
	values := map[string]string{proxySchema + " mode": "'none'", proxySchema + " autoconfig-url": "''", proxySchema + ".http host": "'old.test'", proxySchema + ".http port": "3128",
		proxySchema + ".https host": "''", proxySchema + ".https port": "0"}
	before := fmt.Sprint(values)
	old := sh
	defer func() { sh = old }()
	sh = func(name string, args ...string) (string, error) {
		k := args[1] + " " + args[2]
		if _, ok := values[k]; !ok || name != "gsettings" {
			return "", errors.New("no such key: " + k)
		}
		if args[0] == "set" {
			values[k] = args[3]
		}
		return values[k] + "\n", nil
	}
	file := filepath.Join(t.TempDir(), "before.json")
	for proxy, want := range map[string]string{"proxy.corp.test:8080": "manual  proxy.corp.test 8080", "http://pac.corp.test/x.pac": "auto http://pac.corp.test/x.pac old.test 3128"} {
		for range 2 { // the second time after a crash
			if err := setProxy(file, proxy); err != nil {
				t.Fatal(err)
			}
		}
		got := strings.Join([]string{values[proxySchema+" mode"], strings.Trim(values[proxySchema+" autoconfig-url"], "'"), strings.Trim(values[proxySchema+".http host"], "'"), values[proxySchema+".http port"]}, " ")
		if got != want {
			t.Errorf("%s: %q, want %q", proxy, got, want)
		}
		if err := restoreProxy(file); err != nil || fmt.Sprint(values) != before {
			t.Error(err, values)
		}
	}
	if err := restoreProxy(file); err != nil {
		t.Error("nothing to restore: ", err)
	}
}

func TestLinuxUpdate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	archive := func(name, script string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		w := tar.NewWriter(z)
		w.WriteHeader(&tar.Header{Name: "dir/" + name, Mode: 0o755, Size: int64(len(script)), Typeflag: tar.TypeReg})
		w.Write([]byte(script))
		w.Close()
		z.Close()
		return b.Bytes()
	}
	oldVersion, oldRepo, oldBase, oldKey := version, repo, apiBase, updateKey
	defer func() { version, repo, apiBase, updateKey = oldVersion, oldRepo, oldBase, oldKey }()
	version, repo, updateKey = "0.9.0", "o/r", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	for name, x := range map[string]struct {
		file   []byte
		change bool
		want   string
	}{
		"good":       {archive("sstpconnect", "#!/bin/sh\necho 0.10.0\n"), false, ""},
		"changed":    {archive("sstpconnect", "#!/bin/sh\necho 0.10.0\n"), true, "signature of the update is wrong"},
		"relabelled": {archive("sstpconnect", "#!/bin/sh\necho 0.8.0\n"), false, "contains 0.8.0"},
		"empty":      {archive("other", "x"), false, "does not contain the program"},
	} {
		t.Run(name, func(t *testing.T) {
			h := sha256.Sum256(x.file)
			sig, _ := ecdsa.SignASN1(rand.Reader, key, h[:])
			if x.change {
				x.file[len(x.file)-1] ^= 1
			}
			asset := "sstpconnect-0.10.0-linux-" + runtime.GOARCH + ".tar.gz"
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch filepath.Base(r.URL.Path) {
				case "latest":
					fmt.Fprintf(w, `{"tag_name":"v0.10.0","assets":[{"name":%q,"browser_download_url":"http://%s/file"},{"name":%q,"browser_download_url":"http://%s/sig"}]}`, asset, r.Host, asset+".sig", r.Host)
				case "file":
					w.Write(x.file)
				case "sig":
					w.Write(sig)
				}
			}))
			defer srv.Close()
			apiBase = srv.URL
			program := filepath.Join(t.TempDir(), "sstpconnect")
			os.WriteFile(program, []byte("old"), 0o755)
			r, err := latestRelease(context.Background())
			if err == nil {
				err = installUpdate(context.Background(), r, program)
			}
			b, _ := os.ReadFile(program)
			if x.want == "" && (err != nil || !strings.Contains(string(b), "0.10.0")) || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want) || string(b) != "old") {
				t.Errorf("%v, %q", err, b)
			}
			if files, _ := os.ReadDir(filepath.Dir(program)); len(files) != 1 {
				t.Error("left behind: ", files)
			}
		})
	}
}

// inbox is the part of the desktop that shows notifications.
type inbox struct{ got chan string }

func (i inbox) Notify(app string, replaces uint32, icon, title, text string, actions []string, hints map[string]dbus.Variant, timeout int32) (uint32, *dbus.Error) {
	i.got <- title + ": " + text
	return 7, nil
}

func (i inbox) CloseNotification(id uint32) *dbus.Error {
	i.got <- fmt.Sprint("close ", id)
	return nil
}

func TestServiceNotification(t *testing.T) {
	if os.Getenv("SSTP_KEYRING") == "" {
		t.Skip("needs a desktop")
	}
	bus, err := sessionBus()
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	i := inbox{make(chan string, 10)}
	bus.Export(i, "/org/freedesktop/Notifications", "org.freedesktop.Notifications")
	if _, err := bus.RequestName("org.freedesktop.Notifications", 0); err != nil {
		t.Fatal(err)
	}
	expect := func(want string) {
		t.Helper()
		select {
		case s := <-i.got:
			if want == "" || !strings.HasPrefix(s, want) {
				t.Errorf("%q, want %q", s, want)
			}
		case <-time.After(3 * time.Second):
			if want != "" {
				t.Errorf("no notification %q", want)
			}
		}
	}
	l := newLab(t, MethodPEAPMSCHAP, nil)
	withoutNet(t)
	d := newDesk(t)
	w := d.talker()
	cfg := l.cfg
	cfg.Password = "wrong"
	fail := func() {
		t.Helper()
		if err := w.ask(connectRequest(cfg, ""), nil); err != nil {
			t.Fatal(err)
		}
		for s := range w.states {
			if s.State == "disconnected" && s.Error != "" {
				return
			}
		}
	}
	fail() // this window never said that it shows messages
	expect("The VPN could not connect: ")
	w.load()
	fail()
	expect("")
	cfg.Password = testPass
	if err := w.ask(connectRequest(cfg, ""), nil); err != nil {
		t.Fatal(err)
	}
	expect("close 7")
}

func TestLinuxInstallScript(t *testing.T) {
	for _, tool := range []string{"curl", "openssl", "tar"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs ", tool)
		}
	}
	desktop, err := os.ReadFile("../packaging/sstpconnect.desktop")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	home := t.TempDir()
	bin := filepath.Join(home, ".local/bin")
	for _, x := range []struct {
		offered, contains string
		change            bool
		want              string
	}{
		{"0.10.0", "0.10.0", false, "Installed SSTP Connect 0.10.0"},
		{"0.10.0", "0.10.0", false, "already installed"},
		{"0.11.0", "0.11.0", true, "the signature is wrong"},
		{"0.11.0", "0.9.0", false, "contains another version"},
		{"0.11.0", "0.11.0", false, "Updated SSTP Connect from 0.10.0 to 0.11.0"},
	} {
		name := "sstpconnect-" + x.offered + "-linux-" + runtime.GOARCH
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		w := tar.NewWriter(z)
		for n, text := range map[string]string{"sstpconnect": "#!/bin/sh\necho " + x.contains + "\n", "sstpconnect.desktop": string(desktop), "sstpconnect.png": "x", "licenses/a.txt": "x"} {
			w.WriteHeader(&tar.Header{Name: name + "/" + n, Mode: 0o755, Size: int64(len(text)), Typeflag: tar.TypeReg})
			w.Write([]byte(text))
		}
		w.Close()
		z.Close()
		file := b.Bytes()
		h := sha256.Sum256(file)
		sig, _ := ecdsa.SignASN1(rand.Reader, key, h[:])
		if x.change {
			file[len(file)-1] ^= 1
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch strings.TrimPrefix(r.URL.Path, "/o/r/") {
			case "releases/latest":
				http.Redirect(w, r, "/o/r/releases/tag/v"+x.offered, http.StatusFound)
			case "releases/tag/v" + x.offered:
			case "releases/download/v" + x.offered + "/" + name + ".tar.gz":
				w.Write(file)
			case "releases/download/v" + x.offered + "/" + name + ".tar.gz.sig":
				w.Write(sig)
			case "main/source/update_key.pub":
				pem.Encode(w, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
			default:
				http.NotFound(w, r)
			}
		}))
		c := exec.Command("/bin/sh", "../install.sh")
		c.Env = []string{"HOME=" + home, "REPO=o/r", "SSTP_TEST_URL=" + srv.URL, "PATH=/usr/local/bin:/usr/bin:/bin"}
		out, err := c.CombinedOutput()
		srv.Close()
		if !strings.Contains(string(out), x.want) || (err != nil) != strings.Contains(string(out), "ERROR:") {
			t.Fatalf("%+v: %v\n%s", x, err, out)
		}
	}
	if b, _ := exec.Command(filepath.Join(bin, "sstpconnect"), "version").Output(); string(b) != "0.11.0\n" {
		t.Errorf("installed: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".local/share/applications/sstpconnect.desktop")); !strings.Contains(string(b), `Exec="`+bin+`/sstpconnect"`) {
		t.Errorf("menu entry: %s", b)
	}
	if files, _ := os.ReadDir(bin); len(files) != 1 {
		t.Error("left behind: ", files)
	}
}
