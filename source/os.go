package main

// System parts that are the same on macOS and Linux.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// sh runs a program of the system. Replaced in tests.
var sh = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		why := strings.TrimSpace(string(out))
		if why == "" {
			why = err.Error()
		}
		return "", fmt.Errorf("%s %s: %s", filepath.Base(name), strings.Join(args, " "), why)
	}
	return string(out), nil
}

var errRouteExists = errors.New("this route exists already")

// setRoutes keeps some networks outside the VPN and sends others through it. inside is the way through
// the VPN. add returns errRouteExists for a route that belongs to somebody else.
func setRoutes(n netSettings, inside []string, add func(route string, hop []string) error, log, warn func(string, ...any)) {
	direct := slices.Clone(n.Exclude)
	if server := n.Server.String() + "/32"; covers(n.Routes, n.Server) && !slices.Contains(direct, server) {
		direct = append(direct, server)
	}
	for _, r := range direct {
		addr, _, _ := strings.Cut(r, "/")
		hop, err := nextHop(addr)
		if err == nil {
			err = add(r, hop)
		}
		if err != nil && err != errRouteExists { // if it exists, the way there is already the right one
			warn("%s could not be kept outside the VPN: %v", r, err)
			continue
		}
		log("Outside the VPN: %s", r)
	}
	for _, r := range n.Routes {
		switch err := add(r, inside); err {
		case nil:
			log("Route %s", r)
		case errRouteExists:
			warn("%s does not go through the VPN, because your own network or another VPN already uses it.", r)
		default:
			warn("%s does not go through the VPN: %v", r, err)
		}
	}
}

// lockVPN makes sure that there is only one connection on this computer. The one before may still be
// cleaning up, so it waits a moment.
func lockVPN(ctx context.Context) (io.Closer, error) {
	for range 50 {
		if f, err := tryLock(); err != unix.EWOULDBLOCK {
			return f, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return nil, errors.New("another SSTP connection is active on this computer")
}

// tryLock returns EWOULDBLOCK if there is a connection. The lock ends with the program, also after a crash.
func tryLock() (io.Closer, error) {
	f, err := os.OpenFile("/var/run/sstpconnect.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// askPassword reads a password from the terminal without showing it. Without a terminal, it is empty.
func askPassword(prompt string) string {
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return ""
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	unix.IoctlSetTermios(fd, setTermios, &quiet)
	defer unix.IoctlSetTermios(fd, setTermios, old)
	fmt.Fprint(os.Stderr, prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	fmt.Fprintln(os.Stderr)
	return strings.TrimRight(line, "\r\n")
}
