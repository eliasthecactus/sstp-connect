package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type utun struct {
	f  *os.File
	rx []byte // only used by the one goroutine that reads
}

func openTun() (io.ReadWriteCloser, string, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
	if err != nil {
		return nil, "", err
	}
	unix.CloseOnExec(fd)
	info := &unix.CtlInfo{}
	copy(info.Name[:], "com.apple.net.utun_control")
	if err = unix.IoctlCtlInfo(fd, info); err == nil {
		err = unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: 0})
	}
	var name string
	if err == nil {
		name, err = unix.GetsockoptString(fd, 2, 2) // SYSPROTO_CONTROL, UTUN_OPT_IFNAME
	}
	if err == nil {
		err = unix.SetNonblock(fd, true)
	}
	if err != nil {
		unix.Close(fd)
		return nil, "", err
	}
	return &utun{f: os.NewFile(uintptr(fd), name), rx: make([]byte, 65536+4)}, name, nil
}

func (u *utun) Read(p []byte) (int, error) {
	n, err := u.f.Read(u.rx)
	if err != nil {
		return 0, err
	}
	if n < 4 {
		return 0, nil
	}
	return copy(p, u.rx[4:n]), nil
}

func (u *utun) Write(p []byte) (int, error) {
	b := make([]byte, 4, 4+len(p))
	binary.BigEndian.PutUint32(b, unix.AF_INET)
	n, err := u.f.Write(append(b, p...))
	return max(0, n-4), err
}

func (u *utun) Close() error { return u.f.Close() }

func sh(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %s", filepath.Base(name), strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

const resolverDir = "/etc/resolver"
const marker = "# created by SSTP Connect"

func cleanStaleDNS() {
	files, _ := filepath.Glob(resolverDir + "/*")
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && strings.HasPrefix(string(b), marker) {
			os.Remove(f)
		}
	}
}

func flushDNS() {
	sh("/usr/bin/dscacheutil", "-flushcache")
	sh("/usr/bin/killall", "-HUP", "mDNSResponder")
}

// nextHop returns how the Mac reaches an address now, as arguments for the route command.
func nextHop(addr string) ([]string, error) {
	out, err := sh("/sbin/route", "-n", "get", addr)
	if err != nil {
		return nil, err
	}
	v := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, x, ok := strings.Cut(strings.TrimSpace(l), ": "); ok {
			v[k] = strings.TrimSpace(x)
		}
	}
	if gw, err := netip.ParseAddr(v["gateway"]); err == nil && gw.Is4() {
		return []string{gw.String()}, nil
	}
	if v["interface"] != "" { // same network, or another VPN without a gateway
		return []string{"-interface", v["interface"]}, nil
	}
	return nil, errors.New("no route to " + addr)
}

func configure(n netSettings, log func(string, ...any)) (undo func(), err error) {
	var undos []func()
	undo = func() {
		for i := len(undos) - 1; i >= 0; i-- {
			undos[i]()
		}
	}
	peer := n.Peer
	if !peer.IsValid() || peer.IsUnspecified() {
		peer = n.IP
	}
	if _, err = sh("/sbin/ifconfig", n.Name, "inet", n.IP.String(), peer.String(), "netmask", "255.255.255.255", "mtu", fmt.Sprint(n.MTU), "up"); err != nil {
		return undo, err
	}
	direct := append([]string(nil), n.Exclude...)
	if covers(n.Routes, n.Server) {
		direct = append(direct, n.Server.String()+"/32")
	}
	for _, r := range direct {
		addr, _, _ := strings.Cut(r, "/")
		hop, err := nextHop(addr)
		if err != nil {
			return undo, err
		}
		if _, err := sh("/sbin/route", append([]string{"-n", "add", "-net", r}, hop...)...); err != nil {
			log("%v", err)
			continue
		}
		undos = append(undos, func() { sh("/sbin/route", append([]string{"-n", "delete", "-net", r}, hop...)...) })
		log("Outside the VPN: %s", r)
	}
	for _, r := range n.Routes {
		if _, err := sh("/sbin/route", "-n", "add", "-net", r, "-interface", n.Name); err != nil {
			log("%v", err)
			continue
		}
		undos = append(undos, func() { sh("/sbin/route", "-n", "delete", "-net", r, "-interface", n.Name) })
		log("Route %s", r)
	}
	if len(n.Resolvers) == 0 {
		log("No DNS settings applied (no server or domain known)")
		return undo, nil
	}
	if err := os.MkdirAll(resolverDir, 0o755); err != nil {
		return undo, err
	}
	for _, r := range n.Resolvers { // macOS uses the longest domain that fits a name
		f := filepath.Join(resolverDir, r.Domain)
		if _, err := os.Lstat(f); err == nil {
			log("%s already exists and was left alone", f)
			continue
		}
		body := marker + "\n"
		for _, d := range r.Servers {
			body += "nameserver " + d + "\n"
		}
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			return undo, err
		}
		undos = append(undos, func() { os.Remove(f); flushDNS() })
		log("DNS for %s via %s", r.Domain, strings.Join(r.Servers, ", "))
	}
	flushDNS()
	return undo, nil
}

var helperUID uint32 // root, changed in tests

// peerIsHelper checks that the program on the other side of the socket runs as root.
func peerIsHelper(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	ok = false
	raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		ok = err == nil && cred.Uid == helperUID
	})
	return ok
}
