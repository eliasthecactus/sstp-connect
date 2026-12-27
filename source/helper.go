package main

// The parts of the helper that are the same on macOS and Linux.

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// ownCopy reports whether a file is the same program as this one, and only root can change it.
func ownCopy(path string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		return false
	}
	if s, ok := st.Sys().(*syscall.Stat_t); !ok || s.Uid != 0 {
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
	theirs, err := os.ReadFile(path)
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

// dialHelper connects to the socket of the helper, which the system may still be creating. hint is the
// error if that does not happen.
func dialHelper(ctx context.Context, socket, hint string) (net.Conn, error) {
	for i := 0; ; i++ {
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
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
			return nil, errors.New(hint)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// serveHelper talks to one agent. launchd or systemd has put the socket on standard input.
func serveHelper(allowed string) error {
	c, err := net.FileConn(os.Stdin)
	if err != nil {
		return errors.New("only the system can start this")
	}
	// Nothing else may write to the socket, for example the message of a crash.
	if null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0); err == nil {
		for fd := range 3 {
			dup2(int(null.Fd()), fd)
		}
	}
	id, err := peerUID(c)
	if err != nil || (id != 0 && strconv.Itoa(int(id)) != allowed) {
		c.Close()
		return errors.New("this user may not use the helper")
	}
	return runHelper(c)
}
