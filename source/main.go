// SSTP Connect: a small SSTP VPN client for macOS that works with Microsoft RRAS and NPS.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
)

func main() {
	arg := func(i int) string {
		if len(os.Args) > i {
			return os.Args[i]
		}
		return ""
	}
	fail := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
	}
	switch arg(1) {
	case "agent": // started by the app, talks over standard input and output
		fail(runAgent())
	case "serve": // started as root by launchd, talks to the agent of one user
		fail(serveHelper(arg(2)))
	case "install": // started as root by the agent, once
		uid, err := strconv.Atoi(arg(2))
		fail(err)
		fail(helper.install(uid))
	case "uninstall":
		fail(helper.uninstall())
	case "connect": // sudo sstpconnect connect config.json [certificate.p12]
		runCLI(arg(2), arg(3))
	case "update":
		fail(runUpdate())
	case "version":
		fmt.Println(version)
	default:
		fmt.Println("usage: sstpconnect update | version\n       sudo sstpconnect connect config.json [certificate.p12]\n       sudo sstpconnect uninstall")
		os.Exit(2)
	}
}

// agentMessage is what the agent sends to the helper after the settings.
type agentMessage struct {
	signAnswer
	Check bool `json:"check,omitempty"` // the Mac woke up or changed its network
}

func runHelper(c net.Conn) error {
	defer c.Close()
	r := bufio.NewReader(c)
	line, err := r.ReadBytes('\n')
	cfg := &Config{}
	if err == nil {
		err = json.Unmarshal(line, cfg)
	}
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer cancel()
	var mu sync.Mutex
	enc := json.NewEncoder(c)
	report := func(s Status) { mu.Lock(); enc.Encode(s); mu.Unlock() }
	desk := &signDesk{ask: func(q signRequest) { report(Status{Sign: &q}) }, done: ctx.Done()}
	check := make(chan struct{}, 1)
	go func() { // the agent closes the socket to disconnect, also when it dies
		defer cancel()
		for {
			line, err := r.ReadBytes('\n')
			if err != nil {
				return
			}
			var m agentMessage
			if json.Unmarshal(line, &m) != nil {
				continue
			}
			if m.Check {
				select {
				case check <- struct{}{}:
				default: // one is already waiting
				}
				continue
			}
			desk.answer(m.signAnswer)
		}
	}()
	if os.Geteuid() == 0 {
		lock, err := lockVPN(ctx)
		if err != nil {
			s := Status{State: "disconnected"}
			if ctx.Err() == nil {
				s.Error = err.Error()
			}
			report(s)
			return nil
		}
		defer lock.Close()
	}
	runVPN(ctx, cfg, desk.sign, check, report)
	return nil
}

func runCLI(path, p12 string) {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "ERROR: this needs administrator rights, put sudo in front")
		os.Exit(1)
	}
	b, err := os.ReadFile(path)
	cfg := &Config{RequireBinding: true}
	if err == nil {
		err = json.Unmarshal(b, cfg)
	}
	if err == nil && p12 != "" {
		cfg.P12, err = os.ReadFile(p12)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if v := os.Getenv("P12_PASSWORD"); v != "" {
		cfg.P12Password = v
	}
	if v := os.Getenv("VPN_PASSWORD"); v != "" {
		cfg.Password = v
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	lock, err := lockVPN(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
	defer lock.Close()
	failed := false
	runVPN(ctx, cfg, nil, nil, func(s Status) {
		switch {
		case s.Error != "":
			failed = s.State == "disconnected" // a lost connection is tried again
			fmt.Println("ERROR:", s.Error)
		case s.Log != "":
			fmt.Println(" ", s.Log)
		default:
			fmt.Println(s.State, s.Detail, s.IP)
		}
	})
	if failed {
		os.Exit(1)
	}
}
