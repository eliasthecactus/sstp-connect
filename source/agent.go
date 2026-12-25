package main

// The agent runs next to the window of the app, as the same user. The app sends requests as JSON
// lines to its standard input and reads answers and events from its standard output. When the app
// ends, the input closes and the agent disconnects.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

type request struct {
	ID       int     `json:"id"`
	Cmd      string  `json:"cmd"`
	Config   *Config `json:"config"`
	Data     []byte  `json:"data"`
	Password string  `json:"password"`
	Now      bool    `json:"now"`
	Sig      []byte  `json:"sig"`
	Error    string  `json:"error"`
}

type event struct {
	ID     int          `json:"id,omitempty"` // the request that this answers
	Result any          `json:"result,omitempty"`
	Error  string       `json:"error,omitempty"`
	Status *Status      `json:"status,omitempty"`
	Log    string       `json:"log,omitempty"`
	Sign   *signRequest `json:"sign,omitempty"`
}

type agent struct {
	outMu sync.Mutex
	out   *json.Encoder

	mu       sync.Mutex
	dir      string
	cfg      Config
	st       Status
	conn     net.Conn // open while the helper runs
	cancel   context.CancelFunc
	busy     bool
	updating bool
	latest   *release // what GitHub said at the time below
	asked    time.Time
}

func (a *agent) send(e event) {
	a.outMu.Lock()
	defer a.outMu.Unlock()
	a.out.Encode(e)
}

func (a *agent) setStatus(s Status) { // with a.mu held
	a.st = s
	a.send(event{Status: &s})
}

func (a *agent) save() error {
	c := a.cfg
	c.Password, c.P12Password, c.P12, c.Certs = "", "", nil, nil
	b, _ := json.MarshalIndent(c, "", " ")
	tmp := filepath.Join(a.dir, "config.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(a.dir, "config.json"))
}

// startHelper runs this program as root through the macOS administrator prompt.
var startHelper = func(ctx context.Context, sock string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	const script = `on run argv
do shell script quoted form of (item 1 of argv) & " helper " & quoted form of (item 2 of argv) with prompt "SSTP Connect needs administrator rights to create the VPN interface." with administrator privileges
end run`
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script, exe, sock).CombinedOutput()
	if err != nil {
		if ctx.Err() != nil || strings.Contains(string(out), "-128") {
			return errors.New("administrator prompt was cancelled")
		}
		return errors.New("could not start with administrator rights: " + strings.TrimSpace(string(out)+" "+err.Error()))
	}
	return nil
}

func (a *agent) connect(cfg Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy {
		return errors.New("already connected or connecting")
	}
	if a.updating {
		return errors.New("wait until the update is installed")
	}
	dir, err := os.MkdirTemp("", "sstp")
	if err != nil {
		return err
	}
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		os.RemoveAll(dir)
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.busy, a.cancel = true, cancel
	a.setStatus(Status{State: "connecting", Detail: "Waiting for administrator approval"})
	ended := make(chan struct{})
	go func() {
		err := startHelper(ctx, sock)
		cancelled := ctx.Err() != nil
		cancel()
		l.Close()
		os.RemoveAll(dir)
		<-ended
		a.mu.Lock()
		defer a.mu.Unlock()
		a.busy, a.conn = false, nil
		if a.st.State != "disconnected" {
			s := Status{State: "disconnected"}
			if err != nil && !cancelled {
				s.Error = err.Error()
			}
			a.setStatus(s)
		}
	}()
	go func() {
		defer close(ended)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if !peerIsHelper(c) { // another program found the socket
				c.Close()
				continue
			}
			a.talk(c, cfg)
			return
		}
	}()
	return nil
}

// talk passes the settings to the helper and its messages to the app.
func (a *agent) talk(c net.Conn, cfg Config) {
	defer c.Close()
	a.mu.Lock()
	a.conn = c
	a.mu.Unlock()
	if json.NewEncoder(c).Encode(cfg) != nil {
		return
	}
	sc := bufio.NewScanner(c)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var s Status
		if json.Unmarshal(sc.Bytes(), &s) != nil {
			continue
		}
		if s.Sign != nil {
			a.send(event{Sign: s.Sign})
			continue
		}
		for _, m := range []string{s.Log, s.Error} {
			if m != "" {
				a.send(event{Log: m})
			}
		}
		if s.State != "" {
			a.mu.Lock()
			a.setStatus(s)
			a.mu.Unlock()
		}
	}
}

func (a *agent) disconnect() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if uc, ok := a.conn.(*net.UnixConn); ok {
		uc.CloseWrite() // the helper cleans up and then exits
	} else if a.cancel != nil {
		a.cancel() // closes the administrator prompt
	}
}

// repack reads any .p12 file and writes one for the Keychain of macOS, which does not know the
// newer formats. The result only exists in memory and has a random password.
func repack(data []byte, password string) (any, error) {
	cr, err := loadCredentials(&Config{Method: MethodTLS, P12: data, P12Password: password, Username: "-"}, nil)
	if err != nil {
		return nil, err
	}
	leaf := cr.cert.Leaf
	if len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0 {
		ok := false
		for _, u := range leaf.ExtKeyUsage {
			ok = ok || u == x509.ExtKeyUsageClientAuth || u == x509.ExtKeyUsageAny
		}
		if !ok {
			return nil, errors.New("this certificate is not meant for logins (purpose \"client authentication\" is missing)")
		}
	}
	var chain []*x509.Certificate
	for _, b := range cr.cert.Certificate[1:] {
		if c, err := x509.ParseCertificate(b); err == nil {
			chain = append(chain, c)
		}
	}
	pw := make([]byte, 16)
	rand.Read(pw)
	pass := hex.EncodeToString(pw)
	b, err := pkcs12.LegacyDES.Encode(cr.cert.PrivateKey, leaf, chain, pass)
	if err != nil {
		return nil, err
	}
	var ca []byte
	for _, c := range cr.p12Roots {
		ca = append(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return map[string]any{"id": fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)), "p12": b, "password": pass, "ca": ca}, nil
}

// checkUpdate asks GitHub at most once an hour, unless the user wants it now.
func (a *agent) checkUpdate(now bool) (*release, error) {
	a.mu.Lock()
	r, asked := a.latest, a.asked
	a.mu.Unlock()
	if r != nil && !now && time.Since(asked) < time.Hour {
		return r, nil
	}
	r, err := latestRelease(context.Background())
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.latest, a.asked = r, time.Now()
	a.mu.Unlock()
	return r, nil
}

func (a *agent) update() error {
	if err := updatesReady(); err != nil {
		return err
	}
	app, err := bundlePath()
	if err != nil {
		return err
	}
	a.mu.Lock()
	r, blocked := a.latest, a.busy || a.updating
	if !blocked {
		a.updating = true
	}
	a.mu.Unlock()
	if blocked {
		return errors.New("disconnect first, then update")
	}
	defer func() { a.mu.Lock(); a.updating = false; a.mu.Unlock() }()
	if r == nil || !newer(r.Version, version) {
		return errors.New("there is no newer version")
	}
	return installUpdate(context.Background(), r, app)
}

// relaunch opens the app again as soon as the running one has ended.
func relaunch() error {
	app, err := bundlePath()
	if err != nil {
		return err
	}
	c := exec.Command("/bin/sh", "-c", `while kill -0 "$1" 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open "$2"`, "sh", strconv.Itoa(os.Getppid()), app)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return c.Start()
}

func (a *agent) handle(r request) (any, error) {
	view := func(c Config) Config { // secrets never go back
		c.P12, c.Certs, c.Password, c.P12Password = nil, nil, "", ""
		return c
	}
	store := func() (Config, error) {
		if r.Config == nil {
			return Config{}, errors.New("settings are missing")
		}
		c := *r.Config
		if err := c.normalize(); err != nil {
			return c, err
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.cfg = view(c)
		return c, a.save()
	}
	switch r.Cmd {
	case "load":
		a.mu.Lock()
		defer a.mu.Unlock()
		return map[string]any{"config": view(a.cfg), "version": version, "updates": updatesReady() == nil}, nil
	case "save":
		c, err := store()
		return view(c), err
	case "import":
		var c Config
		if r.Config != nil {
			c = view(*r.Config)
		}
		notes, err := importXML(r.Data, &c)
		return map[string]any{"config": c, "notes": notes}, err
	case "repack":
		return repack(r.Data, r.Password)
	case "checkCA":
		cas, err := parseCerts(r.Data)
		if err != nil || len(cas) == 0 {
			return nil, errors.New("this file is not a certificate")
		}
		return cas[0].Subject.CommonName, nil
	case "connect":
		c, err := store()
		if err == nil {
			_, err = loadCredentials(&c, nil) // report problems before the administrator prompt
		}
		if err == nil {
			err = a.connect(c)
		}
		return view(c), err
	case "disconnect":
		a.disconnect()
		return true, nil
	case "checkUpdate":
		if err := updatesReady(); err != nil {
			return nil, err
		}
		rel, err := a.checkUpdate(r.Now)
		if err != nil {
			return nil, err
		}
		v := map[string]string{}
		if newer(rel.Version, version) {
			v["latest"], v["page"] = rel.Version, rel.Page
		}
		return v, nil
	case "update":
		if err := a.update(); err != nil {
			return nil, err
		}
		return true, relaunch()
	}
	return nil, errors.New("unknown request " + r.Cmd)
}

func (a *agent) run(in io.Reader) {
	sc := bufio.NewScanner(in)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var r request
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			a.send(event{Error: "invalid request"})
			continue
		}
		if r.Cmd == "signed" {
			a.mu.Lock()
			if a.conn != nil {
				json.NewEncoder(a.conn).Encode(signAnswer{r.ID, r.Sig, r.Error})
			}
			a.mu.Unlock()
			continue
		}
		go func() {
			v, err := a.handle(r)
			e := event{ID: r.ID, Result: v}
			if err != nil {
				e.Result, e.Error = nil, err.Error()
			}
			a.send(e)
		}()
	}
	a.disconnect()
	for range 100 {
		a.mu.Lock()
		b := a.busy
		a.mu.Unlock()
		if !b {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func newAgent(dir string, out io.Writer) *agent {
	a := &agent{dir: dir, out: json.NewEncoder(out), st: Status{State: "disconnected"}}
	a.cfg = Config{Method: MethodPEAPTLS, ClassRoute: true}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		json.Unmarshal(b, &a.cfg)
	}
	return a
}

func runAgent() error {
	base, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(base, "SSTP Connect")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	newAgent(dir, os.Stdout).run(os.Stdin)
	return nil
}
