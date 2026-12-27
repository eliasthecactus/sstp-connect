package main

// The part that runs as root. The user installs it once with sudo. After that, systemd starts it for
// every connection of this user, so that connecting needs no password.
//
// The program is a copy that only root can change, and only this user can open its socket.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// helperFiles are the places of an installation. The tests use other ones.
type helperFiles struct{ name, program, units, sockets string }

var helper = helperFiles{"sstpconnect", "/usr/local/libexec/sstpconnect-helper", "/etc/systemd/system", "/run"}

func (h helperFiles) unit(uid int) string   { return h.name + "-" + strconv.Itoa(uid) }
func (h helperFiles) socket(uid int) string { return filepath.Join(h.sockets, h.unit(uid)+".sock") }

// files returns the units of systemd: a socket, and a service that starts for each connection to it.
func (h helperFiles) files(uid int) map[string]string {
	return map[string]string{
		filepath.Join(h.units, h.unit(uid)+".socket"): fmt.Sprintf(`[Unit]
Description=SSTP Connect for user %d

[Socket]
ListenStream=%s
SocketUser=%d
SocketMode=0600
Accept=yes
MaxConnections=4
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`, uid, h.socket(uid), uid),
		// After a crash, the clean-up removes the routes that do not vanish with the interface.
		filepath.Join(h.units, h.unit(uid)+"@.service"): fmt.Sprintf(`[Unit]
Description=SSTP Connect for user %d
CollectMode=inactive-or-failed

[Service]
ExecStart=%s serve %d
ExecStopPost=%s cleanup
StandardInput=socket
StandardOutput=null
StandardError=journal
TimeoutStopSec=15
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/run
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
MemoryDenyWriteExecute=yes
LockPersonality=yes
`, uid, h.program, uid, h.program),
	}
}

// current reports whether the installed helper is the same program as this one.
func (h helperFiles) current(uid int) bool {
	for path, text := range h.files(uid) {
		if b, err := os.ReadFile(path); err != nil || string(b) != text {
			return false
		}
	}
	return ownCopy(h.program)
}

func (h helperFiles) unload(uid int) {
	sh("systemctl", "disable", "--now", h.unit(uid)+".socket") // fails if it is not there
	sh("systemctl", "stop", h.unit(uid)+"@*.service")
}

// install puts a copy of this program where only root can change it and registers it with systemd.
func (h helperFiles) install(uid int) error {
	if os.Geteuid() != 0 {
		return errors.New("this needs administrator rights, put sudo in front")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("this needs systemd. Without it, use: sudo sstpconnect connect")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	program, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.program), 0o755); err != nil {
		return err
	}
	h.unload(uid)
	if err := replaceFile(h.program, program, 0o755); err != nil {
		return err
	}
	for path, text := range h.files(uid) {
		if err := replaceFile(path, []byte(text), 0o644); err != nil {
			return err
		}
	}
	if _, err := sh("systemctl", "daemon-reload"); err != nil {
		return err
	}
	_, err = sh("systemctl", "enable", "--now", h.unit(uid)+".socket")
	return err
}

// uninstall removes the helper of all users.
func (h helperFiles) uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("this needs administrator rights, put sudo in front")
	}
	sockets, _ := filepath.Glob(filepath.Join(h.units, h.name+"-*.socket"))
	var errs []error
	for _, f := range sockets {
		uid, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), h.name+"-"), ".socket"))
		if err != nil {
			continue
		}
		h.unload(uid)
		for path := range h.files(uid) {
			errs = append(errs, os.Remove(path))
		}
	}
	if err := os.Remove(h.program); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if len(sockets) > 0 {
		sh("systemctl", "daemon-reload")
	}
	return errors.Join(errs...)
}

// cleanUp runs after the helper has ended, however that happened.
func cleanUp() error {
	lock, err := tryLock()
	if err == unix.EWOULDBLOCK { // the routes belong to another connection
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	cleanStale()
	return nil
}

var helperInstalled = func() bool { return helper.current(os.Getuid()) } // replaced in tests

// asRoot runs this program with administrator rights, in the terminal of the user.
func asRoot(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	for _, tool := range []string{"sudo", "pkexec"} {
		if path, err := exec.LookPath(tool); err == nil {
			c := exec.Command(path, append([]string{exe}, args...)...)
			c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
			if err := c.Run(); err != nil {
				return errors.New("it did not work with administrator rights")
			}
			return nil
		}
	}
	return fmt.Errorf("neither sudo nor pkexec is installed. Run this as root: %s %s", exe, strings.Join(args, " "))
}

// Only a terminal can ask for the administrator password, so the background service cannot do this.
var errNoHelper = errors.New("the helper is not installed yet, or it is from another version. Open SSTP Connect in a terminal, or run: sstpconnect up")

func removeHelper(context.Context) error { return errors.New("run: sudo sstpconnect uninstall") }

var openHelper = func(ctx context.Context, _ func()) (net.Conn, error) {
	uid := os.Getuid()
	if !helper.current(uid) {
		return nil, errNoHelper
	}
	return helper.dial(ctx, uid)
}

func (h helperFiles) dial(ctx context.Context, uid int) (net.Conn, error) {
	return dialHelper(ctx, h.socket(uid), "systemd does not start the helper. Look at: systemctl status "+h.unit(uid)+".socket")
}

// peerUID returns the user on the other side of a socket. For a socket of systemd, that is root.
func peerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	if e := raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }); e != nil {
		return 0, e
	}
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}

func dup2(from, to int) error { return unix.Dup3(from, to, 0) }
