package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var page string

type ui struct {
	mu       sync.Mutex
	dir      string
	token    string
	host     string
	cfg      Config
	st       Status
	logs     []string
	conn     net.Conn // open while the helper runs
	busy     bool
	lastSeen time.Time
	updating bool
	latest   *release // what GitHub said at the time below
	asked    time.Time
}

func (u *ui) save() error {
	c := u.cfg
	c.Password, c.P12Password = "", ""
	b, _ := json.MarshalIndent(c, "", " ")
	tmp := filepath.Join(u.dir, "config.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(u.dir, "config.json"))
}

func (u *ui) addLog(s string) {
	u.logs = append(u.logs, time.Now().Format("15:04:05 ")+s)
	if len(u.logs) > 200 {
		u.logs = u.logs[len(u.logs)-200:]
	}
}

func openBrowser(url string) { exec.Command("/usr/bin/open", url).Run() }

// startHelper runs this program as root through the macOS administrator prompt.
var startHelper = func(sock string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	const script = `on run argv
do shell script quoted form of (item 1 of argv) & " helper " & quoted form of (item 2 of argv) with prompt "SSTP Connect needs administrator rights to create the VPN interface." with administrator privileges
end run`
	out, err := exec.Command("/usr/bin/osascript", "-e", script, exe, sock).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "-128") {
			return errors.New("administrator prompt was cancelled")
		}
		return errors.New("could not start with administrator rights: " + strings.TrimSpace(string(out)+" "+err.Error()))
	}
	return nil
}

func (u *ui) connect(cfg Config) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.busy {
		return errors.New("already connected or connecting")
	}
	if u.updating {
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
	u.busy = true
	u.st = Status{State: "connecting", Detail: "Waiting for administrator approval"}
	ended := make(chan struct{})
	finish := func(msg string) {
		u.mu.Lock()
		u.busy, u.conn = false, nil
		if u.st.State != "disconnected" {
			u.st = Status{State: "disconnected", Error: msg}
		}
		u.mu.Unlock()
	}
	go func() {
		err := startHelper(sock)
		l.Close()
		os.RemoveAll(dir)
		<-ended
		if err != nil {
			finish(err.Error())
		} else {
			finish("")
		}
	}()
	go func() {
		defer close(ended)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		u.mu.Lock()
		u.conn = c
		u.mu.Unlock()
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
			u.mu.Lock()
			for _, m := range []string{s.Log, s.Error} {
				if m != "" {
					u.addLog(m)
				}
			}
			if s.State != "" {
				u.st = s
			}
			u.mu.Unlock()
		}
	}()
	return nil
}

func (u *ui) disconnect() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if uc, ok := u.conn.(*net.UnixConn); ok {
		uc.CloseWrite() // the helper cleans up and then exits
	}
}

// checkUpdate asks GitHub at most once an hour, unless the user wants it now.
func (u *ui) checkUpdate(ctx context.Context, now bool) (*release, error) {
	u.mu.Lock()
	r, asked := u.latest, u.asked
	u.mu.Unlock()
	if r != nil && !now && time.Since(asked) < time.Hour {
		return r, nil
	}
	r, err := latestRelease(ctx)
	if err != nil {
		return nil, err
	}
	u.mu.Lock()
	u.latest, u.asked = r, time.Now()
	u.mu.Unlock()
	return r, nil
}

func (u *ui) update(ctx context.Context) error {
	if err := updatesReady(); err != nil {
		return err
	}
	app, err := bundlePath()
	if err != nil {
		return err
	}
	u.mu.Lock()
	r, blocked := u.latest, u.busy || u.updating
	if !blocked {
		u.updating = true
	}
	u.mu.Unlock()
	if blocked {
		return errors.New("disconnect first, then update")
	}
	defer func() { u.mu.Lock(); u.updating = false; u.mu.Unlock() }()
	if r == nil || !newer(r.Version, version) {
		return errors.New("there is no newer version")
	}
	return installUpdate(ctx, r, app)
}

// restart opens the new version, which shows its own page.
var restart = func(u *ui) {
	time.Sleep(500 * time.Millisecond) // let the page get its answer
	os.Remove(filepath.Join(u.dir, "instance"))
	if err := background(); err != nil {
		return
	}
	os.Exit(0)
}

func (u *ui) handler() http.Handler {
	okTok := func(t string) bool { return subtle.ConstantTimeCompare([]byte(t), []byte(u.token)) == 1 }
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if !okTok(r.URL.Query().Get("t")) {
			http.Error(w, "Open SSTP Connect from the Applications folder.", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		io.WriteString(w, strings.Replace(page, "__TOKEN__", u.token, 1))
	})
	reply := func(w http.ResponseWriter, v any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			v = map[string]string{"error": err.Error()}
		}
		json.NewEncoder(w).Encode(v)
	}
	api := func(pat string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc(pat, func(w http.ResponseWriter, r *http.Request) {
			if !okTok(r.Header.Get("X-Token")) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
			v, err := f(r)
			reply(w, v, err)
		})
	}
	view := func(c Config) Config { // file contents never go back to the page
		c.P12, c.CA, c.Password, c.P12Password = nil, nil, "", ""
		return c
	}
	// merge takes the form and keeps stored files that were not replaced.
	merge := func(r *http.Request) (Config, error) {
		var c Config
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			return c, err
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		if c.P12Name != "" && len(c.P12) == 0 {
			c.P12 = u.cfg.P12
		}
		if c.CAName != "" && len(c.CA) == 0 {
			c.CA = u.cfg.CA
		}
		if err := c.normalize(); err != nil {
			return c, err
		}
		u.cfg = c
		u.cfg.Password, u.cfg.P12Password = "", ""
		return c, u.save()
	}
	api("GET /api/config", func(*http.Request) (any, error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		return view(u.cfg), nil
	})
	api("GET /api/state", func(*http.Request) (any, error) {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.lastSeen = time.Now()
		return map[string]any{"status": u.st, "log": u.logs, "busy": u.busy}, nil
	})
	api("POST /api/import", func(r *http.Request) (any, error) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		u.mu.Lock()
		c := view(u.cfg)
		u.mu.Unlock()
		notes, err := importXML(b, &c)
		return map[string]any{"config": c, "notes": notes}, err
	})
	api("POST /api/save", func(r *http.Request) (any, error) { c, err := merge(r); return view(c), err })
	api("POST /api/connect", func(r *http.Request) (any, error) {
		c, err := merge(r)
		if err == nil {
			_, err = loadCredentials(&c) // report wrong passwords before the administrator prompt
		}
		if err == nil {
			err = u.connect(c)
		}
		return view(c), err
	})
	api("POST /api/disconnect", func(*http.Request) (any, error) { u.disconnect(); return true, nil })
	api("GET /api/update", func(r *http.Request) (any, error) {
		v := map[string]any{"version": version, "enabled": updatesReady() == nil}
		if updatesReady() != nil {
			return v, nil
		}
		rel, err := u.checkUpdate(r.Context(), r.URL.Query().Has("now"))
		if err == nil && newer(rel.Version, version) {
			v["latest"], v["page"] = rel.Version, rel.Page
		}
		if err != nil { // the page still shows the version
			v["problem"] = err.Error()
		}
		return v, nil
	})
	api("POST /api/update", func(r *http.Request) (any, error) {
		err := u.update(context.WithoutCancel(r.Context())) // closing the page must not stop it halfway
		if err == nil {
			go restart(u)
		}
		return true, err
	})
	api("POST /api/quit", func(*http.Request) (any, error) {
		go u.quit()
		return true, nil
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != u.host { // blocks DNS rebinding
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (u *ui) quit() {
	u.disconnect()
	for range 50 {
		time.Sleep(100 * time.Millisecond)
		u.mu.Lock()
		b := u.busy
		u.mu.Unlock()
		if !b {
			break
		}
	}
	os.Remove(filepath.Join(u.dir, "instance"))
	os.Exit(0)
}

func runUI() {
	base, err := os.UserConfigDir()
	if err != nil {
		os.Exit(1)
	}
	dir := filepath.Join(base, "SSTP Connect")
	os.MkdirAll(dir, 0o700)
	inst := filepath.Join(dir, "instance")
	if b, err := os.ReadFile(inst); err == nil { // already running: just show the page again
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", string(b), nil)
		if err == nil {
			if r, err := http.DefaultClient.Do(req); err == nil && r.StatusCode == 200 {
				cancel()
				openBrowser(string(b))
				return
			}
		}
		cancel()
	}
	t := make([]byte, 24)
	rand.Read(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(1)
	}
	u := &ui{dir: dir, token: hex.EncodeToString(t), host: l.Addr().String(), st: Status{State: "disconnected"}, lastSeen: time.Now()}
	u.cfg = Config{Method: MethodPEAPTLS, ClassRoute: true}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		json.Unmarshal(b, &u.cfg)
	}
	url := "http://" + u.host + "/?t=" + u.token
	os.WriteFile(inst, []byte(url), 0o600)
	go func() { // quit by itself when nobody uses it
		for range time.Tick(30 * time.Second) {
			u.mu.Lock()
			idle := !u.busy && time.Since(u.lastSeen) > 5*time.Minute
			u.mu.Unlock()
			if idle {
				u.quit()
			}
		}
	}()
	go openBrowser(url)
	http.Serve(l, u.handler())
}
