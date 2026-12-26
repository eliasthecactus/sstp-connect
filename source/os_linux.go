package main

// Linux support exists only for automated tests.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

func openTun() (io.ReadWriteCloser, string, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", err
	}
	r, _ := unix.NewIfreq("sstp0")
	r.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, r); err != nil {
		return nil, "", err
	}
	unix.SetNonblock(fd, true)
	return os.NewFile(uintptr(fd), "tun"), "sstp0", nil
}

func cleanStaleDNS() {}

func configure(n netSettings, log, _ func(string, ...any)) (func(), error) {
	for _, a := range [][]string{{"addr", "add", n.IP.String(), "peer", n.Peer.String(), "dev", n.Name}, {"link", "set", n.Name, "mtu", fmt.Sprint(n.MTU), "up"}} {
		if out, err := exec.Command("ip", a...).CombinedOutput(); err != nil {
			return func() {}, fmt.Errorf("%s", out)
		}
	}
	log("test config %+v", n)
	return func() {}, nil
}

var errMacOnly = errors.New("only on macOS")

type noHelper struct{}

func (noHelper) install(int) error { return errMacOnly }
func (noHelper) uninstall() error  { return errMacOnly }

var helper noHelper

var openHelper = func(context.Context, func()) (net.Conn, error) { return nil, errMacOnly }

func helperInstalled() bool              { return false }
func removeHelper(context.Context) error { return errMacOnly }
func serveHelper(string) error           { return errMacOnly }

func lockVPN(context.Context) (io.Closer, error) { return io.NopCloser(nil), nil }

func proxySettings() string { return "" }
