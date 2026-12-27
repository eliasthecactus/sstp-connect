package main

// The agent runs next to the window of the app, as the same user. The app sends requests as JSON
// lines to its standard input and reads answers and events from its standard output. When the app
// ends, the input closes and the agent disconnects. On Linux, the background service contains an agent.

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
	"path/filepath"
	"sync"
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
	Name     string  `json:"name"`   // only on Linux, a certificate
	Window   bool    `json:"window"` // only on Linux, somebody sees the messages
}

type event struct {
	ID     int          `json:"id,omitempty"` // the request that this answers
	Result any          `json:"result,omitempty"`
	Error  string       `json:"error,omitempty"`
	Status *Status      `json:"status,omitempty"`
	Log    string       `json:"log,omitempty"`
	Sign   *signRequest `json:"sign,omitempty"`
	Ask    bool         `json:"ask,omitempty"` // only on Linux, the request needs a password
}

type agent struct {
	send func(event)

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

func (a *agent) setStatus(s Status) { // with a.mu held
	a.st = s
	a.send(event{Status: &s})
}

func (a *agent) save() error {
	b, _ := json.MarshalIndent(view(a.cfg), "", " ")
	tmp := filepath.Join(a.dir, "config.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(a.dir, "config.json"))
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
	ctx, cancel := context.WithCancel(context.Background())
	a.busy, a.cancel = true, cancel
	a.setStatus(Status{State: "connecting", Detail: "Connecting to " + cfg.Server})
	go func() {
		defer cancel()
		last := Status{State: "disconnected"}
		c, err := openHelper(ctx, func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.setStatus(Status{State: "connecting", Detail: "Waiting for administrator approval, only needed once"})
		})
		if err == nil {
			last = a.talk(ctx, c, cfg)
		} else if ctx.Err() == nil {
			last.Error = err.Error()
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.busy, a.conn = false, nil
		a.setStatus(last)
	}()
	return nil
}

// talk passes the settings to the helper and its messages to the app. It returns the last status,
// after the helper has cleaned up and ended.
func (a *agent) talk(ctx context.Context, c net.Conn, cfg Config) Status {
	defer c.Close()
	a.mu.Lock()
	stopped := ctx.Err() != nil // the user was faster
	if !stopped {
		a.conn = c
	}
	a.mu.Unlock()
	last := Status{State: "disconnected"}
	if stopped {
		return last
	}
	last.Error = "the VPN helper has stopped unexpectedly"
	if json.NewEncoder(c).Encode(cfg) != nil {
		return last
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
		switch s.State {
		case "":
		case "disconnected":
			last = s
		default:
			a.mu.Lock()
			a.setStatus(s)
			a.mu.Unlock()
		}
	}
	return last
}

func (a *agent) disconnect() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.conn.(interface{ CloseWrite() error }); ok {
		c.CloseWrite() // the helper cleans up and then exits
	} else if a.cancel != nil {
		a.cancel() // closes the administrator prompt
	}
}

// tell sends a message to the helper, if it runs.
func (a *agent) tell(m agentMessage) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conn != nil {
		json.NewEncoder(a.conn).Encode(m)
	}
}

// readCertificate reads a .p12 file with a certificate for logins.
func readCertificate(data []byte, password string) (*credentials, error) {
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
	return cr, nil
}

// between returns the certificates between the one of the user and the root CA.
func (cr *credentials) between() (chain []*x509.Certificate) {
	for _, b := range cr.cert.Certificate[1:] {
		if c, err := x509.ParseCertificate(b); err == nil {
			chain = append(chain, c)
		}
	}
	return chain
}

// rootsPEM returns the root CAs that were in the .p12 file.
func (cr *credentials) rootsPEM() (ca []byte) {
	for _, c := range cr.p12Roots {
		ca = append(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return ca
}

func fingerprint(c *x509.Certificate) string { return fmt.Sprintf("%x", sha256.Sum256(c.Raw)) }

// repack reads any .p12 file and writes one for the Keychain of macOS, which does not know the
// newer formats. The result only exists in memory and has a random password.
func repack(data []byte, password string) (any, error) {
	cr, err := readCertificate(data, password)
	if err != nil {
		return nil, err
	}
	leaf := cr.cert.Leaf
	pw := make([]byte, 16)
	rand.Read(pw)
	pass := hex.EncodeToString(pw)
	b, err := pkcs12.LegacyDES.Encode(cr.cert.PrivateKey, leaf, cr.between(), pass)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": fingerprint(leaf), "p12": b, "password": pass, "ca": cr.rootsPEM()}, nil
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
	app, err := installedPath()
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

// view returns the settings without secrets, which never go back and never on the disk.
func view(c Config) Config {
	c.P12, c.Certs, c.Password, c.P12Password, c.Via = nil, nil, "", "", ""
	return c
}

// store checks and saves new settings. A draft can have mistakes, the user finishes it later.
func (a *agent) store(new *Config, draft bool) (Config, error) {
	if new == nil {
		return Config{}, errors.New("settings are missing")
	}
	c := *new
	if err := c.normalize(); err != nil {
		if !draft {
			return c, err
		}
		c = *new
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg = view(c)
	return c, a.save()
}

func (a *agent) handle(r request) (any, error) {
	switch r.Cmd {
	case "load":
		a.mu.Lock()
		defer a.mu.Unlock()
		return map[string]any{"config": view(a.cfg), "version": version, "updates": updatesReady() == nil, "helper": helperInstalled()}, nil
	case "save":
		c, err := a.store(r.Config, true)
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
		c, err := a.store(r.Config, false)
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
	case "check":
		a.tell(agentMessage{Check: true})
		return true, nil
	case "helper":
		return helperInstalled(), nil
	case "removeHelper":
		a.mu.Lock()
		busy := a.busy
		a.mu.Unlock()
		if busy {
			return nil, errors.New("disconnect first")
		}
		return true, removeHelper(context.Background())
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
			a.tell(agentMessage{signAnswer: signAnswer{r.ID, r.Sig, r.Error}})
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
	a.end()
}

// end disconnects and waits until the helper has cleaned up.
func (a *agent) end() {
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
	var mu sync.Mutex
	enc := json.NewEncoder(out)
	a := &agent{dir: dir, send: func(e event) { mu.Lock(); defer mu.Unlock(); enc.Encode(e) }, st: Status{State: "disconnected"}}
	a.load()
	return a
}

// load reads the settings file.
func (a *agent) load() {
	a.cfg = defaultConfig()
	if b, err := os.ReadFile(filepath.Join(a.dir, "config.json")); err == nil {
		json.Unmarshal(b, &a.cfg)
	}
}

// settingsPath creates the folder for the settings of this user.
func settingsPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, settingsName)
	return dir, os.MkdirAll(dir, 0o700)
}

func runAgent() error {
	dir, err := settingsPath()
	if err != nil {
		return err
	}
	newAgent(dir, os.Stdout).run(os.Stdin)
	return nil
}
