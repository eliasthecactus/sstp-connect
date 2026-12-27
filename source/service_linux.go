package main

// The background service holds the connection, so that it stays up when the terminal closes. It runs as
// the user and contains the same agent as the app on macOS. Windows and commands talk to it with JSON
// lines over a socket that only this user can open. The part with administrator rights is the helper.

import (
	"bufio"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// serviceState is everything that a window shows.
type serviceState struct {
	Config     Config     `json:"config"`
	Version    string     `json:"version"`
	Updates    bool       `json:"updates"` // this build can update itself
	Latest     string     `json:"latest"`  // a newer version, if there is one
	Page       string     `json:"page"`
	Helper     bool       `json:"helper"`
	Keyring    bool       `json:"keyring"`
	Autostart  bool       `json:"autostart"`
	Replaced   bool       `json:"replaced"` // the program was updated, but this is still the old one
	Identities []identity `json:"identities"`
	Status     Status     `json:"status"`
	Log        []string   `json:"log"`
}

type importedCertificate struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	CA   []byte `json:"ca"` // root CAs that were in the file
	Note string `json:"note"`
}

type visitor struct {
	c      net.Conn
	out    chan []byte
	window bool // shows messages to the user, so that no notification is needed
}

type service struct {
	*agent
	keys  keystore
	proxy string // the file with the settings of the user

	connecting sync.Mutex // one request to connect at a time

	cmu     sync.Mutex
	clients map[*visitor]bool // true: gets all messages, after it has loaded the state
	idle    time.Time         // since when nobody was connected to anything
	lines   []string
	key     crypto.Signer // for the current connection
	set     string        // the proxy that the desktop uses while connected
	changes chan Status
	quit    context.CancelFunc
}

const (
	logLines  = 500
	idleLimit = 30 * time.Minute
)

func newService(dir string, quit context.CancelFunc) *service {
	s := &service{agent: &agent{dir: dir, st: Status{State: "disconnected"}}, keys: keystore{filepath.Join(dir, "certificates")},
		proxy: filepath.Join(dir, "proxy-before.json"), clients: map[*visitor]bool{}, idle: time.Now(), changes: make(chan Status, 100), quit: quit}
	s.agent.send = s.spread
	s.load()
	return s
}

// spread passes the messages of the agent on to all clients. It must not wait for anything, because the
// agent can be locked.
func (s *service) spread(e event) {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	if q := e.Sign; q != nil {
		key := s.key
		go func() {
			a := signAnswer{ID: q.ID, Error: "the private key is not available"}
			if key != nil {
				sig, err := signDigest(key, q.Scheme, q.Digest)
				if a.Sig, a.Error = sig, ""; err != nil {
					a.Error = err.Error()
				}
			}
			s.tell(agentMessage{signAnswer: a})
		}()
		return
	}
	if e.Log != "" {
		fmt.Fprintln(os.Stderr, e.Log) // for the journal
		e.Log = time.Now().Format("15:04:05") + "  " + e.Log
		s.lines = append(s.lines, e.Log)
		s.lines = s.lines[max(0, len(s.lines)-logLines):]
	}
	if e.Status != nil {
		if e.Status.State == "disconnected" {
			s.key, s.idle = nil, time.Now()
		}
		select {
		case s.changes <- *e.Status:
		default:
		}
	}
	b := jsonLine(e)
	for c, ready := range s.clients {
		if ready {
			c.push(b)
		}
	}
}

func jsonLine(v any) []byte {
	b, _ := json.Marshal(v)
	return append(b, '\n')
}

// push never waits. A client that does not read is thrown out.
func (c *visitor) push(line []byte) {
	select {
	case c.out <- line:
	default:
		c.c.Close()
	}
}

func (s *service) watched() bool {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	for c := range s.clients {
		if c.window {
			return true
		}
	}
	return false
}

// follow does what the desktop needs after each change of the connection.
func (s *service) follow() {
	var n notifier
	was := false
	for st := range s.changes {
		s.cmu.Lock()
		proxy := s.set
		s.cmu.Unlock()
		if st.State == "connected" {
			was = true
			n.clear()
			if proxy != "" {
				if err := setProxy(s.proxy, proxy); err != nil {
					s.send(event{Log: "The proxy could not be set: " + err.Error()})
				} else {
					s.send(event{Log: "Proxy " + proxy})
				}
			}
			continue
		}
		s.restoreProxy()
		if st.State == "disconnected" {
			if st.Error != "" && !s.watched() {
				title := "The VPN could not connect"
				if was {
					title = "The VPN is disconnected"
				}
				n.show(title, st.Error)
			}
			was = false
		}
	}
}

func (s *service) restoreProxy() {
	if err := restoreProxy(s.proxy); err != nil {
		s.send(event{Log: "The proxy settings could not be restored: " + err.Error()})
	}
}

func (s *service) isBusy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.busy
}

// welcome sends everything that a window shows. The status, the log and the start of the messages belong
// together, so that nothing gets lost and nothing old comes later.
func (s *service) welcome(c *visitor, r request) {
	v := s.state()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmu.Lock()
	defer s.cmu.Unlock()
	v.Status, v.Log = s.st, append([]string{}, s.lines...)
	c.window = r.Window
	c.push(jsonLine(event{ID: r.ID, Result: v}))
	if _, ok := s.clients[c]; ok { // it can have left meanwhile
		s.clients[c] = true
	}
}

func (s *service) state() serviceState {
	ring, err := openKeyring()
	if err == nil {
		ring.close()
	}
	s.mu.Lock()
	if !s.busy { // somebody may have edited the file
		s.load()
	}
	v := serviceState{Config: view(s.cfg), Version: version, Updates: updatesReady() == nil}
	if s.latest != nil && newer(s.latest.Version, version) {
		v.Latest, v.Page = s.latest.Version, s.latest.Page
	}
	s.mu.Unlock()
	v.Helper, v.Keyring, v.Autostart, v.Replaced, v.Identities = helperInstalled(), err == nil, startsAtLogin(), replaced(), s.keys.list()
	return v
}

func (s *service) startVPN(r request) (Config, error) {
	s.connecting.Lock()
	defer s.connecting.Unlock()
	if s.isBusy() {
		return Config{}, errors.New("already connected or connecting")
	}
	c, err := s.store(r.Config, false)
	if err != nil {
		return c, err
	}
	var key crypto.Signer
	if c.Method == MethodPEAPMSCHAP {
		if c.Password == "" {
			c.Password = r.Password
		}
		if c.Password == "" && c.SavePassword {
			if ring, err := openKeyring(); err == nil {
				b, err := ring.get(passwordItem(&c))
				ring.close()
				if err != nil {
					return c, err
				}
				c.Password = string(b)
			}
		}
		if c.Password == "" && c.Username != "" {
			return c, needPassword{"VPN password of " + c.Username}
		}
	} else if key, c.Certs, err = s.keys.open(c.Identity, r.Password); err != nil {
		return c, err
	}
	if _, err := loadCredentials(&c, nil); err != nil {
		return c, err
	}
	if !helperInstalled() {
		return c, errNoHelper
	}
	if c.Via == "" {
		host, _, err := net.SplitHostPort(c.Server)
		if err != nil {
			host = c.Server
		}
		c.Via = desktopProxy(host)
	}
	saved, proxy := view(c), ""
	if c.Proxy != "" && hasProxySettings() { // otherwise the helper says that the proxy is not used
		proxy, c.Proxy = c.Proxy, ""
	}
	s.cmu.Lock()
	s.key, s.set = key, proxy
	s.cmu.Unlock()
	if err := s.connect(c); err != nil {
		return c, err
	}
	if c.Method == MethodPEAPMSCHAP {
		s.keepPassword(&c)
	}
	return saved, nil
}

// keepPassword saves the password, or removes it if the user does not want that any more.
func (s *service) keepPassword(c *Config) {
	ring, err := openKeyring()
	if err == nil {
		defer ring.close()
		if c.SavePassword {
			err = ring.set("SSTP Connect: "+c.Username, passwordItem(c), []byte(c.Password))
		} else {
			err = ring.remove(passwordItem(c))
		}
	}
	if err != nil && c.SavePassword {
		s.send(event{Log: "The password was not saved: " + err.Error()})
	}
}

func (s *service) importCertificate(data []byte, password string) (*importedCertificate, error) {
	cr, err := readCertificate(data, password)
	if err != nil {
		if password == "" {
			return nil, needPassword{"Password of the certificate file"}
		}
		return nil, err
	}
	if err := s.keys.add(cr, password); err != nil {
		return nil, err
	}
	i := &importedCertificate{ID: fingerprint(cr.cert.Leaf), Name: cr.cert.Leaf.Subject.CommonName, CA: cr.rootsPEM(),
		Note: "The private key is in the keyring now. You can delete the file."}
	if _, err := os.Stat(s.keys.path(i.ID, ".p12")); err == nil {
		i.Note = "This computer has no keyring, so the key stays encrypted with its password. You need the password for each connection. You can delete the file."
	}
	return i, nil
}

func (s *service) answer(r request) (any, error) {
	switch r.Cmd {
	case "connect":
		return s.startVPN(r)
	case "importCertificate":
		return s.importCertificate(r.Data, r.Password)
	case "removeCertificate":
		if s.isBusy() {
			return nil, errors.New("disconnect first")
		}
		return true, s.keys.remove(r.Name)
	case "autostart":
		return true, setStartAtLogin(r.Now)
	case "quit":
		if s.isBusy() {
			return nil, errors.New("disconnect first")
		}
		s.quit()
		return true, nil
	case "save", "import", "checkCA", "disconnect", "checkUpdate", "update":
		return s.handle(r)
	}
	return nil, errors.New("unknown request " + r.Cmd)
}

func (s *service) talkTo(conn net.Conn) {
	if uid, err := peerUID(conn); err != nil || int(uid) != os.Getuid() {
		conn.Close()
		return
	}
	c := &visitor{c: conn, out: make(chan []byte, 2000)}
	s.cmu.Lock()
	s.clients[c] = false
	s.cmu.Unlock()
	done := make(chan struct{})
	go func() {
		for {
			select {
			case b := <-c.out:
				if _, err := conn.Write(b); err != nil {
					conn.Close()
					return
				}
			case <-done:
				return
			}
		}
	}()
	sc := bufio.NewScanner(conn)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var r request
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			break
		}
		go func() {
			if r.Cmd == "load" {
				s.welcome(c, r)
				return
			}
			v, err := s.answer(r)
			e := event{ID: r.ID, Result: v}
			if err != nil {
				e.Result, e.Error = nil, err.Error()
				e.Ask = errors.As(err, &needPassword{})
			}
			c.push(jsonLine(e))
		}()
	}
	conn.Close()
	close(done)
	s.cmu.Lock()
	delete(s.clients, c)
	s.idle = time.Now()
	s.cmu.Unlock()
}

// connectBySelf is for "Connect when the app opens". Right after the login, the keyring can still be
// locked or the helper busy, so it tries a few times. Without a password that it can use, it gives up.
func (s *service) connectBySelf(ctx context.Context) {
	for try := range 6 {
		s.mu.Lock()
		c, busy := s.cfg, s.busy
		s.mu.Unlock()
		if busy {
			return
		}
		_, err := s.startVPN(request{Config: &c})
		if err == nil {
			return
		}
		if try == 5 || errors.As(err, &needPassword{}) {
			s.send(event{Log: "Could not connect by itself: " + err.Error()})
			s.changes <- Status{State: "disconnected", Error: err.Error()}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (s *service) run(ctx context.Context, l net.Listener) {
	s.restoreProxy() // after a crash
	followed := make(chan struct{})
	go func() { s.follow(); close(followed) }()
	soon := s.cfg.AutoConnect // as soon as there is a network
	go watchNetwork(ctx, func(online bool) {
		if !online {
			return
		}
		if s.isBusy() {
			s.tell(agentMessage{Check: true})
		} else if soon {
			go s.connectBySelf(ctx)
		}
		soon = false
	})
	if updatesReady() == nil {
		go func() {
			for {
				if _, err := s.checkUpdate(false); err != nil {
					s.send(event{Log: "Update check: " + err.Error()})
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(24 * time.Hour):
				}
			}
		}()
	}
	go func() { // ends when nobody needs it
		for range time.Tick(time.Minute) {
			busy, login := s.isBusy(), startsAtLogin()
			s.cmu.Lock()
			end := !busy && !login && len(s.clients) == 0 && time.Since(s.idle) > idleLimit
			s.cmu.Unlock()
			if end {
				s.quit()
				return
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.talkTo(c)
		}
	}()
	<-ctx.Done()
	l.Close()
	s.end()
	s.restoreProxy()
}

// runService is started by systemd, or by a window if there is no systemd for this user.
func runService() error {
	socket, err := serviceSocket()
	if err != nil {
		return err
	}
	lock, err := os.OpenFile(socket+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return errors.New("the service runs already")
	}
	dir, err := settingsPath()
	if err != nil {
		return err
	}
	os.Remove(socket) // left behind by a crash
	old := unix.Umask(0o077)
	l, err := net.Listen("unix", socket)
	unix.Umask(old)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer cancel()
	newService(dir, cancel).run(ctx, l)
	return nil
}

func serviceSocket() (string, error) {
	dir, err := runtimeDir()
	return filepath.Join(dir, "sstpconnect.sock"), err
}
