package main

// The other side of the background service: it is started when it is needed, and the commands of the
// terminal use it.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type answer struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
	Ask    bool            `json:"ask"`
	Status *Status         `json:"status"`
	Log    string          `json:"log"`
}

// remote is a connection to the background service.
type remote struct {
	c     net.Conn
	news  func(answer) // status and log lines, in order
	ended chan struct{}

	mu   sync.Mutex
	next int
	open map[int]chan answer
}

var (
	errNotRunning = errors.New("the service does not run")
	errStopped    = errors.New("the background service has stopped")
)

// dialService connects to the service. It starts it if it does not run yet and start is true.
func dialService(start bool, news func(answer)) (*remote, error) {
	socket, err := serviceSocket()
	if err != nil {
		return nil, err
	}
	c, err := net.Dial("unix", socket)
	if err != nil {
		if !start {
			return nil, errNotRunning
		}
		if err := startService(); err != nil {
			return nil, err
		}
		for range 50 {
			if c, err = net.Dial("unix", socket); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			return nil, errors.New("the background service does not start. Look at: journalctl --user -u sstpconnect")
		}
	}
	if uid, err := peerUID(c); err != nil || int(uid) != os.Getuid() {
		c.Close()
		return nil, errors.New("the service belongs to another user")
	}
	r := &remote{c: c, news: news, ended: make(chan struct{}), open: map[int]chan answer{}}
	go r.read()
	return r, nil
}

func startService() error {
	if writeUnit() == nil {
		if _, err := sh("systemctl", "--user", "start", serviceUnit); err == nil {
			return nil
		}
	}
	exe, err := installedPath() // no systemd for this user
	if err != nil {
		return err
	}
	c := exec.Command(exe, "service")
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return c.Start()
}

func (r *remote) read() {
	sc := bufio.NewScanner(r.c)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		var a answer
		if json.Unmarshal(sc.Bytes(), &a) != nil {
			continue
		}
		if a.ID == 0 {
			r.news(a)
			continue
		}
		r.mu.Lock()
		ch := r.open[a.ID]
		delete(r.open, a.ID)
		r.mu.Unlock()
		if ch != nil {
			ch <- a
		}
	}
	close(r.ended)
}

func (r *remote) close() { r.c.Close() }

// ask sends a request and waits for the answer. result can be nil.
func (r *remote) ask(q request, result any) error {
	ch := make(chan answer, 1)
	r.mu.Lock()
	r.next++
	q.ID = r.next
	r.open[q.ID] = ch
	_, err := r.c.Write(jsonLine(q))
	r.mu.Unlock()
	if err != nil {
		return errStopped
	}
	var a answer
	select {
	case a = <-ch:
	case <-r.ended:
		select {
		case a = <-ch: // it answered before it ended
		default:
			return errStopped
		}
	}
	if a.Ask {
		return needPassword{a.Error}
	}
	if a.Error != "" {
		return errors.New(a.Error)
	}
	if result == nil {
		return nil
	}
	return json.Unmarshal(a.Result, result)
}

// quit ends the service, if there is no connection. It can be gone before it has answered.
func (r *remote) quit() error {
	if err := r.ask(request{Cmd: "quit"}, nil); err != nil && err != errStopped {
		return err
	}
	select {
	case <-r.ended:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("the background service does not end")
	}
}

// openService connects to the service and loads its state. A service from before an update is replaced,
// if that does not cost a connection.
func openService(window bool, news func(answer)) (*remote, serviceState, error) {
	for again := false; ; again = true {
		r, err := dialService(true, news)
		if err != nil {
			return nil, serviceState{}, err
		}
		var s serviceState
		if err := r.ask(request{Cmd: "load", Window: window}, &s); err != nil {
			r.close()
			return nil, s, err
		}
		if !s.Replaced || again || s.Status.State != "disconnected" || r.quit() != nil {
			return r, s, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// connectRequest adds what only this terminal knows.
func connectRequest(c Config, password string) request {
	host, _, err := net.SplitHostPort(c.Server)
	if err != nil {
		host = c.Server
	}
	c.Via = systemProxy(host)
	return request{Cmd: "connect", Config: &c, Password: password}
}

func installHelper() error {
	fmt.Println("SSTP Connect needs administrator rights once, to install the helper that creates the VPN interface.")
	return asRoot("install", strconv.Itoa(os.Getuid()))
}

func title(s Status) string {
	if t := map[string]string{"connected": "Connected", "connecting": "Connecting", "retrying": "Reconnecting"}[s.State]; t != "" {
		return t
	}
	return "Disconnected"
}

func describe(s Status) string {
	name := title(s)
	if s.IP != "" {
		name += "  " + s.IP
	}
	if len(s.DNS) > 0 {
		name += "  DNS " + strings.Join(s.DNS, ", ")
	}
	return name
}

func runUp() error {
	news := make(chan Status, 100)
	r, s, err := openService(true, func(a answer) {
		if a.Status != nil {
			news <- *a.Status
		}
	})
	if err != nil {
		return err
	}
	defer r.close()
	if s.Status.State == "connected" {
		fmt.Println(describe(s.Status))
		return nil
	}
	if s.Config.Server == "" {
		return errors.New("nothing is set up yet. Run sstpconnect without anything to open the settings")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	if s.Status.State == "disconnected" {
		for password := ""; ; {
			err := r.ask(connectRequest(s.Config, password), nil)
			if errors.As(err, &needPassword{}) {
				if password = askPassword(err.Error() + ": "); password == "" {
					return errors.New("a password is needed")
				}
				continue
			}
			if err != nil && err.Error() == errNoHelper.Error() && !helperInstalled() {
				err = installHelper()
				if err == nil {
					continue
				}
			}
			if err != nil {
				return err
			}
			break
		}
	}
	for shown := ""; ; {
		select {
		case <-ctx.Done():
			r.ask(request{Cmd: "disconnect"}, nil)
			return errors.New("cancelled")
		case <-r.ended:
			return errStopped
		case s := <-news:
			switch {
			case s.State == "connected":
				fmt.Println(describe(s))
				for _, w := range s.Warnings {
					fmt.Println("  WARNING:", w)
				}
				return nil
			case s.State == "disconnected" && s.Error != "":
				return errors.New(s.Error)
			case s.State == "disconnected":
				return errors.New("disconnected")
			case s.Detail != shown:
				shown = s.Detail
				fmt.Println(shown)
			}
		}
	}
}

func runDown() error {
	news := make(chan Status, 100)
	r, err := dialService(false, func(a answer) {
		if a.Status != nil {
			news <- *a.Status
		}
	})
	if err == errNotRunning {
		fmt.Println("Disconnected")
		return nil
	}
	if err != nil {
		return err
	}
	defer r.close()
	var s serviceState
	if err := r.ask(request{Cmd: "load"}, &s); err != nil {
		return err
	}
	if s.Status.State != "disconnected" {
		if err := r.ask(request{Cmd: "disconnect"}, nil); err != nil {
			return err
		}
		for limit := time.After(20 * time.Second); s.Status.State != "disconnected"; {
			select {
			case s.Status = <-news:
			case <-r.ended:
				return errStopped
			case <-limit:
				return errors.New("the connection does not end")
			}
		}
	}
	fmt.Println("Disconnected")
	return nil
}

var errDisconnected = errors.New("")

// runStatus ends with an error if there is no connection, for scripts.
func runStatus() error {
	r, err := dialService(false, func(answer) {})
	if err == errNotRunning {
		fmt.Println("Disconnected")
		return errDisconnected
	}
	if err != nil {
		return err
	}
	defer r.close()
	var s serviceState
	if err := r.ask(request{Cmd: "load"}, &s); err != nil {
		return err
	}
	fmt.Println(describe(s.Status))
	if s.Status.State != "disconnected" {
		fmt.Println("  Server:", s.Config.Server)
	}
	for _, w := range s.Status.Warnings {
		fmt.Println("  WARNING:", w)
	}
	if s.Status.Error != "" {
		fmt.Println("  ERROR:", s.Status.Error)
	}
	if s.Status.State != "connected" {
		return errDisconnected
	}
	return nil
}

func runLog() error {
	r, err := dialService(false, func(answer) {})
	if err == errNotRunning {
		return errors.New("the service does not run. Older messages are in: journalctl --user -u sstpconnect")
	}
	if err != nil {
		return err
	}
	defer r.close()
	var s serviceState
	if err := r.ask(request{Cmd: "load"}, &s); err != nil {
		return err
	}
	for _, l := range s.Log {
		fmt.Println(l)
	}
	return nil
}

// runUninstall removes everything except the settings and the program itself.
func runUninstall() error {
	r, err := dialService(false, func(answer) {})
	if err == nil {
		defer r.close()
		if err := r.quit(); err != nil {
			return err
		}
	}
	if err := removeUnit(); err != nil {
		return err
	}
	if err := asRoot("uninstall"); err != nil {
		return err
	}
	dir, err := settingsPath()
	fmt.Println("The helper and the service are removed. Your settings are still in " + shortPath(dir))
	return err
}

// runCertificate imports a .p12 file and uses it for the login.
func runCertificate(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	r, s, err := openService(true, func(answer) {})
	if err != nil {
		return err
	}
	defer r.close()
	var i importedCertificate
	err = r.ask(request{Cmd: "importCertificate", Data: data, Password: os.Getenv("P12_PASSWORD")}, &i)
	if errors.As(err, &needPassword{}) {
		err = r.ask(request{Cmd: "importCertificate", Data: data, Password: askPassword(err.Error() + ": ")}, &i)
	}
	if err != nil {
		return err
	}
	useCertificate(&s.Config, i, path)
	if err := r.ask(request{Cmd: "save", Config: &s.Config}, nil); err != nil {
		return err
	}
	fmt.Println(i.Name + ": " + i.Note)
	return nil
}

func useCertificate(c *Config, i importedCertificate, path string) {
	c.Identity = i.ID
	if len(i.CA) > 0 && len(c.CA) == 0 {
		c.CA, c.CAName = i.CA, "From "+path[strings.LastIndex(path, "/")+1:]
	}
}
