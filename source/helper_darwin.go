package main

// The part that runs as root. An administrator installs it once. After that, launchd starts it for
// every connection of this user, so that connecting needs no password.
//
// The program is a copy that only root can change, and only this user can open its socket.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// helperFiles are the places of an installation. The tests use other ones.
type helperFiles struct{ label, program, plists, sockets string }

var helper = helperFiles{"local.sstpconnect.helper", "/Library/PrivilegedHelperTools/local.sstpconnect.helper", "/Library/LaunchDaemons", "/var/run"}

func (h helperFiles) job(uid int) string    { return h.label + "." + strconv.Itoa(uid) }
func (h helperFiles) plist(uid int) string  { return filepath.Join(h.plists, h.job(uid)+".plist") }
func (h helperFiles) socket(uid int) string { return filepath.Join(h.sockets, h.job(uid)+".sock") }

func (h helperFiles) plistText(uid int) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>AssociatedBundleIdentifiers</key><string>local.sstpconnect</string>
<key>ProgramArguments</key><array><string>%s</string><string>serve</string><string>%d</string></array>
<key>Sockets</key><dict><key>Listeners</key><dict>
<key>SockPathName</key><string>%s</string>
<key>SockPathOwner</key><integer>%d</integer>
<key>SockPathMode</key><integer>384</integer>
</dict></dict>
<key>inetdCompatibility</key><dict><key>Wait</key><false/></dict>
<key>StandardErrorPath</key><string>/dev/null</string>
</dict></plist>
`, h.job(uid), h.program, uid, h.socket(uid), uid)
}

// current reports whether the installed helper is the same program as this one.
func (h helperFiles) current(uid int) bool {
	st, err := os.Lstat(h.program)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		return false
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !ok || s.Uid != 0 {
		return false
	}
	if b, err := os.ReadFile(h.plist(uid)); err != nil || string(b) != h.plistText(uid) {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	ours, err := os.ReadFile(exe)
	if err != nil {
		return false
	}
	theirs, err := os.ReadFile(h.program)
	return err == nil && bytes.Equal(ours, theirs)
}

// replaceFile exchanges a file in one step, so that there is never half a program.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".sstpconnect-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails if everything worked
	_, err = f.Write(data)
	err = errors.Join(err, f.Chown(0, 0), f.Chmod(mode), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (h helperFiles) unload(uid int) {
	sh("/bin/launchctl", "bootout", "system/"+h.job(uid)) // fails if it is not there
	os.Remove(h.socket(uid))
}

// install puts a copy of this program where only root can change it and registers it with launchd.
func (h helperFiles) install(uid int) error {
	if os.Geteuid() != 0 {
		return errors.New("this needs administrator rights")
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
	if err := replaceFile(h.plist(uid), []byte(h.plistText(uid)), 0o644); err != nil {
		return err
	}
	sh("/bin/launchctl", "enable", "system/"+h.job(uid))
	for i := 0; ; i++ { // launchd may still be busy with the old one
		if _, err = sh("/bin/launchctl", "bootstrap", "system", h.plist(uid)); err == nil || i == 20 {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// uninstall removes the helper of all users.
func (h helperFiles) uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("this needs administrator rights")
	}
	files, _ := filepath.Glob(filepath.Join(h.plists, h.label+".*.plist"))
	var errs []error
	for _, f := range files {
		if uid, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), h.label+"."), ".plist")); err == nil {
			h.unload(uid)
			errs = append(errs, os.Remove(f))
		}
	}
	if err := os.Remove(h.program); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// asRoot runs this program with other arguments through the macOS administrator prompt.
func asRoot(ctx context.Context, prompt string, args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	const script = `on run argv
set cmd to ""
repeat with a in rest of argv
set cmd to cmd & quoted form of a & " "
end repeat
do shell script cmd with prompt (item 1 of argv) with administrator privileges
end run`
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript", append([]string{"-e", script, prompt, exe}, args...)...).CombinedOutput()
	if err != nil {
		if ctx.Err() != nil || strings.Contains(string(out), "-128") {
			return errors.New("administrator prompt was cancelled")
		}
		return errors.New("could not start with administrator rights: " + strings.TrimSpace(string(out)+" "+err.Error()))
	}
	return nil
}

func helperInstalled() bool { return helper.current(os.Getuid()) }

func removeHelper(ctx context.Context) error {
	return asRoot(ctx, "SSTP Connect wants to remove its helper. The next connection will ask for the administrator password again.", "uninstall")
}

// openHelper connects to the helper. If it is missing or from another version, it is installed first,
// and approve is called before macOS asks for the administrator password.
var openHelper = func(ctx context.Context, approve func()) (net.Conn, error) {
	uid := os.Getuid()
	if !helper.current(uid) {
		approve()
		if err := asRoot(ctx, "SSTP Connect needs administrator rights once, to install the helper that creates the VPN interface.", "install", strconv.Itoa(uid)); err != nil {
			return nil, err
		}
	}
	return helper.dial(ctx, uid)
}

func (h helperFiles) dial(ctx context.Context, uid int) (net.Conn, error) {
	for i := 0; ; i++ {
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", h.socket(uid))
		if err == nil {
			if id, err := peerUID(c); err != nil || id != 0 {
				c.Close()
				return nil, errors.New("the helper does not run as root, nothing was sent to it")
			}
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if i == 10 {
			return nil, errors.New("macOS does not start the helper. Allow SSTP Connect in the System Settings under General, Login Items & Extensions")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// serveHelper talks to one agent. launchd has put the socket on standard input.
func serveHelper(allowed string) error {
	c, err := net.FileConn(os.Stdin)
	if err != nil {
		return errors.New("only launchd can start this")
	}
	// Nothing else may write to the socket, for example the message of a crash.
	if null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0); err == nil {
		for fd := range 3 {
			unix.Dup2(int(null.Fd()), fd)
		}
	}
	id, err := peerUID(c)
	if err != nil || (id != 0 && strconv.Itoa(int(id)) != allowed) {
		c.Close()
		return errors.New("this user may not use the helper")
	}
	return runHelper(c)
}

// peerUID returns the user on the other side of a socket. For a socket of launchd, that is root.
func peerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	if e := raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED) }); e != nil {
		return 0, e
	}
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}

// lockVPN makes sure that there is only one connection on this Mac. The one before may still be
// cleaning up, so it waits a moment.
func lockVPN(ctx context.Context) (io.Closer, error) {
	f, err := os.OpenFile("/var/run/sstpconnect.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for range 50 {
		if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
			return f, nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	f.Close()
	return nil, errors.New("another SSTP connection is active on this Mac")
}
