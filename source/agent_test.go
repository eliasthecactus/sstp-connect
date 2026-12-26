package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// fakeWindow plays the window of the app: it sends requests to the agent and answers its questions.
type fakeWindow struct {
	t     testing.TB
	in    *io.PipeWriter
	dir   string
	sign  func(signRequest) ([]byte, error)
	ended chan struct{}

	mu     sync.Mutex
	next   int
	raw    bytes.Buffer // everything that the agent sent
	open   map[int]chan event
	states chan Status
}

func newWindow(t testing.TB) *fakeWindow {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	w := &fakeWindow{t: t, in: inW, dir: t.TempDir(), ended: make(chan struct{}), open: map[int]chan event{}, states: make(chan Status, 1000)}
	oldOpen := openHelper
	sock := filepath.Join(shortDir(t), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go runHelper(c)
		}
	}()
	openHelper = func(context.Context, func()) (net.Conn, error) { return net.Dial("unix", sock) } // without administrator rights
	a := newAgent(w.dir, outW)
	go func() { a.run(inR); outW.Close(); close(w.ended) }()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(nil, 16<<20)
		for sc.Scan() {
			var e event
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				t.Errorf("agent sent %q", sc.Text())
			}
			w.mu.Lock()
			w.raw.Write(sc.Bytes())
			ch := w.open[e.ID]
			w.mu.Unlock()
			switch {
			case e.Sign != nil:
				go func() {
					r := map[string]any{"cmd": "signed", "id": e.Sign.ID}
					if sig, err := w.sign(*e.Sign); err != nil {
						r["error"] = err.Error()
					} else {
						r["sig"] = sig
					}
					w.send(r)
				}()
			case e.Status != nil:
				w.states <- *e.Status
			case ch != nil:
				ch <- e
			}
		}
	}()
	t.Cleanup(func() { inW.Close(); <-w.ended; l.Close(); openHelper = oldOpen })
	return w
}

// shortDir makes a folder for a socket, whose path must not be long.
func shortDir(t testing.TB) string {
	dir, err := os.MkdirTemp("/tmp", "sstp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func (w *fakeWindow) send(v any) {
	b, _ := json.Marshal(v)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.in.Write(append(b, '\n'))
}

func (w *fakeWindow) ask(cmd string, more map[string]any) (map[string]any, error) {
	w.t.Helper()
	ch := make(chan event, 1)
	w.mu.Lock()
	w.next++
	id := w.next
	w.open[id] = ch
	w.mu.Unlock()
	r := map[string]any{"cmd": cmd, "id": id}
	for k, v := range more {
		r[k] = v
	}
	w.send(r)
	select {
	case e := <-ch:
		if e.Error != "" {
			return nil, errors.New(e.Error)
		}
		m, _ := e.Result.(map[string]any)
		return m, nil
	case <-time.After(20 * time.Second):
		w.t.Fatal("no answer to " + cmd)
		return nil, nil
	}
}

func (w *fakeWindow) wait(state string) Status {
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

func (w *fakeWindow) noSecret(secrets ...string) {
	w.t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	f, err := os.ReadFile(filepath.Join(w.dir, "config.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	for _, s := range secrets {
		if bytes.Contains(f, []byte(s)) {
			w.t.Errorf("%q is on disk", s)
		}
		if bytes.Contains(w.raw.Bytes(), []byte(s)) {
			w.t.Errorf("%q was sent back", s)
		}
	}
}

// The private key stays with the app. The helper only gets signatures.
func TestAgentKeychainLogin(t *testing.T) {
	for _, method := range []string{MethodTLS, MethodPEAPTLS} {
		t.Run(method, func(t *testing.T) {
			var user struct {
				key  *rsa.PrivateKey
				cert []byte
			}
			l := newLab(t, method, func(l *lab) {
				u := l.ca.user(t, testUser)
				user.key, user.cert = u.PrivateKey.(*rsa.PrivateKey), u.Leaf.Raw
			})
			oldTun, oldNet := newTun, setupNet
			defer func() { newTun, setupNet = oldTun, oldNet }()
			(&client{t: t, tuns: make(chan *fakeTun, 10), nets: make(chan netSettings, 10)}).fakeNet()

			w := newWindow(t)
			signed := make(chan string, 10)
			w.sign = func(r signRequest) ([]byte, error) {
				signed <- r.Scheme
				kind, hash, _ := strings.Cut(r.Scheme, "-")
				h := map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}[hash]
				if kind == "pss" {
					return rsa.SignPSS(rand.Reader, user.key, h, r.Digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
				}
				return rsa.SignPKCS1v15(nil, user.key, h, r.Digest)
			}
			cfg := l.cfg
			cfg.P12, cfg.P12Password, cfg.Certs = nil, "", [][]byte{user.cert}
			r, err := w.ask("connect", map[string]any{"config": cfg})
			if err != nil || r["certs"] != nil {
				t.Fatal(r, err)
			}
			if s := w.wait("connected"); s.IP == "" {
				t.Error(s)
			}
			t.Log("signature type", <-signed)
			if _, err := w.ask("connect", map[string]any{"config": cfg}); err == nil {
				t.Error("connected twice")
			}
			l.dropAll() // connects again by itself, with a new signature
			w.wait("retrying")
			w.wait("connected")
			<-signed
			w.ask("disconnect", nil)
			if s := w.wait("disconnected"); s.Error != "" {
				t.Error(s)
			}

			w.sign = func(signRequest) ([]byte, error) { return nil, errors.New("access to the Keychain was refused") }
			w.ask("connect", map[string]any{"config": cfg})
			if s := w.wait("disconnected"); !strings.Contains(s.Error, "access to the Keychain was refused") {
				t.Errorf("%+v", s)
			}

			// The user gives up while macOS still asks about the key.
			asked, answer := make(chan bool, 1), make(chan bool)
			defer close(answer)
			w.sign = func(signRequest) ([]byte, error) { asked <- true; <-answer; return nil, errors.New("too late") }
			w.ask("connect", map[string]any{"config": cfg})
			<-asked
			start := time.Now()
			w.ask("disconnect", nil)
			if s := w.wait("disconnected"); s.Error != "" || time.Since(start) > 3*time.Second {
				t.Errorf("%+v after %v", s, time.Since(start))
			}
			if p := l.problems(); p != "" {
				t.Log("server:", p)
			}
		})
	}
}

func TestAgentEndsWithApp(t *testing.T) {
	l := newLab(t, MethodPEAPMSCHAP, nil)
	oldTun, oldNet := newTun, setupNet
	defer func() { newTun, setupNet = oldTun, oldNet }()
	c := &client{t: t, tuns: make(chan *fakeTun, 10), nets: make(chan netSettings, 10)}
	c.fakeNet()
	w := newWindow(t)
	if _, err := w.ask("connect", map[string]any{"config": l.cfg}); err != nil {
		t.Fatal(err)
	}
	w.wait("connected")
	w.noSecret(testPass)
	w.in.Close() // the app crashed
	select {
	case <-w.ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent did not end")
	}
	if c.undone.Load() != 1 {
		t.Error("routes were not removed")
	}
}

func TestAgentSettings(t *testing.T) {
	w := newWindow(t)
	r, err := w.ask("load", nil)
	if err != nil || r["config"].(map[string]any)["method"] != MethodPEAPTLS || r["version"] != version {
		t.Fatal(r, err)
	}
	// Unfinished settings are kept, but nobody can connect with them.
	draft := Config{Method: MethodTLS, Identity: "abc", Routes: []string{"10.0.0.0/8"}, DNSRules: []DNSRule{{"lab.corp.test", nil}}}
	if r, err := w.ask("save", map[string]any{"config": draft}); err != nil || r["identity"] != "abc" {
		t.Fatal(r, err)
	}
	if a := newAgent(w.dir, io.Discard); a.cfg.Identity != "abc" || len(a.cfg.DNSRules) != 1 || a.cfg.DNSRules[0].Domain != "lab.corp.test" {
		t.Errorf("unfinished settings were lost: %+v", a.cfg)
	}
	if _, err := w.ask("connect", map[string]any{"config": draft}); err == nil || !strings.Contains(err.Error(), "valid VPN server") {
		t.Fatal(err)
	}
	if !newAgent(t.TempDir(), io.Discard).cfg.RequireBinding {
		t.Error("crypto binding is not required by default")
	}
	r, err = w.ask("save", map[string]any{"config": Config{Server: " vpn.corp.test ", Method: MethodPEAPMSCHAP, Identity: "abc", Password: "SECRET1", P12Password: "SECRET2", P12: []byte("SECRET3"), Certs: [][]byte{[]byte("SECRET4")}}})
	if err != nil || r["server"] != "vpn.corp.test" || r["identity"] != "abc" {
		t.Fatal(r, err)
	}
	w.noSecret("SECRET1", "SECRET2", "U0VDUkVUM", "U0VDUkVUN")
	if a := newAgent(w.dir, io.Discard); a.cfg.Server != "vpn.corp.test" {
		t.Error("settings were not loaded again")
	}
	r, err = w.ask("import", map[string]any{"data": []byte(strings.Replace(profile, "INNER", "13", 1)), "config": Config{Identity: "abc"}})
	if c, _ := r["config"].(map[string]any); err != nil || c["server"] != "vpn1.corp.test" || c["identity"] != "abc" {
		t.Error(r, err)
	}
	if _, err := w.ask("connect", map[string]any{"config": Config{Server: "vpn.corp.test", Method: MethodTLS}}); err == nil || !strings.Contains(err.Error(), "choose a certificate") {
		t.Error(err)
	}
	if _, err := w.ask("nonsense", nil); err == nil {
		t.Error("accepted an unknown request")
	}
	if _, err := w.ask("connect", map[string]any{"config": Config{Server: "127.0.0.1:1", Method: MethodPEAPMSCHAP, Username: "u", Password: "p"}}); err != nil {
		t.Fatal(err)
	}
	if s := w.wait("disconnected"); !strings.Contains(s.Error, "cannot reach 127.0.0.1:1") {
		t.Errorf("%+v", s)
	}
	// The window may connect again as soon as it hears that the connection has ended.
	if _, err := w.ask("connect", map[string]any{"config": Config{Server: "127.0.0.1:1", Method: MethodPEAPMSCHAP, Username: "u", Password: "p"}}); err != nil {
		t.Error(err)
	}
	w.wait("disconnected")
	if _, err := w.ask("check", nil); err != nil {
		t.Error(err)
	}
}

func TestRepack(t *testing.T) {
	ca := newCA(t, "Corp Root CA")
	u := ca.user(t, testUser)
	v, err := repack(p12(t, u, "x", ca.cert), "x")
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	key, leaf, chain, err := pkcs12.DecodeChain(m["p12"].([]byte), m["password"].(string))
	if err != nil || !leaf.Equal(u.Leaf) || !key.(*rsa.PrivateKey).Equal(u.PrivateKey) || len(chain) != 0 || !bytes.Equal(m["ca"].([]byte), ca.pem()) {
		t.Fatal(err, leaf, len(chain))
	}
	if _, err := repack(p12(t, u, "x"), "wrong"); err == nil || !strings.Contains(err.Error(), "wrong password") {
		t.Error(err)
	}
	if _, err := repack(p12(t, ca.server(t, "vpn.corp.test"), "x"), "x"); err == nil || !strings.Contains(err.Error(), "not meant for logins") {
		t.Error(err)
	}
}
