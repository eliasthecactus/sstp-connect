// SSTP Connect: a small SSTP VPN client for macOS that works with Microsoft RRAS and NPS.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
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
	switch arg(1) {
	case "": // opened as an app
		if err := background(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "ui":
		runUI()
	case "helper": // started as root by the UI, talks over a private socket
		runHelper(arg(2))
	case "connect": // sudo sstpconnect connect config.json
		runCLI(arg(2))
	case "update":
		if err := runUpdate(); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		fmt.Println("usage: sstpconnect [ui | update | version]  |  sudo sstpconnect connect config.json")
		os.Exit(2)
	}
}

// background starts the program again on its own and returns, so that macOS sees the app as
// finished. Opening it a second time then starts it again, which shows the settings page.
func background() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	c := exec.Command(exe, "ui")
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return c.Start()
}

func runHelper(path string) {
	c, err := net.Dial("unix", path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	r := bufio.NewReader(c)
	line, err := r.ReadBytes('\n')
	cfg := &Config{}
	if err != nil || json.Unmarshal(line, cfg) != nil {
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer cancel()
	go func() { // the UI closes the socket to disconnect, also when it dies
		r.ReadByte()
		cancel()
	}()
	var mu sync.Mutex
	enc := json.NewEncoder(c)
	runVPN(ctx, cfg, func(s Status) { mu.Lock(); enc.Encode(s); mu.Unlock() })
}

func runCLI(path string) {
	b, err := os.ReadFile(path)
	cfg := &Config{}
	if err == nil {
		err = json.Unmarshal(b, cfg)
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
	failed := false
	runVPN(ctx, cfg, func(s Status) {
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
