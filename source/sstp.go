package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	msgConnectRequest = 1
	msgConnectAck     = 2
	msgConnectNak     = 3
	msgConnected      = 4
	msgAbort          = 5
	msgDisconnect     = 6
	msgDisconnectAck  = 7
	msgEchoRequest    = 8
	msgEchoResponse   = 9
)

type sstpConn struct {
	c        net.Conn
	r        *bufio.Reader
	mu       sync.Mutex
	certs    [][]byte
	nonce    []byte
	hashBits byte
}

// dialTCP connects to the VPN server, through the HTTP proxy of this computer if there is one.
func dialTCP(ctx context.Context, proxy, host, addr string, log func(string, ...any)) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if proxy == "" {
		proxy = findProxy(host)
	}
	if proxy != "" {
		c, err := dialProxy(ctx, d, proxy, addr)
		if err == nil {
			log("Connecting through the proxy %s", proxy)
			return c, nil
		}
		log("%v, trying without it", err)
	}
	return d.DialContext(ctx, "tcp4", addr)
}

func dialProxy(ctx context.Context, d *net.Dialer, proxy, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp4", proxy)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the proxy %s: %w", proxy, err)
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	// Nothing after the answer is lost in this reader, because the client speaks first in TLS.
	r, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err == nil && r.StatusCode != http.StatusOK {
		err = errors.New(r.Status)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("the proxy %s refused the connection (%w)", proxy, err)
	}
	return c, nil
}

func findProxy(host string) string {
	if ip := net.ParseIP(host); host == "localhost" || ip != nil && ip.IsLoopback() {
		return ""
	}
	return systemProxy(host)
}

// excepted reports whether a host is in a list of names with wildcards, addresses and networks.
func excepted(host string, list []string) bool {
	ip, _ := netip.ParseAddr(host)
	for _, e := range list {
		if p, err := netip.ParsePrefix(e); err == nil && p.Contains(ip) {
			return true
		}
		if ok, _ := path.Match(strings.ToLower(e), strings.ToLower(host)); ok {
			return true
		}
	}
	return false
}

// parseProxy finds the HTTPS proxy for a host in the output of "scutil --proxy".
func parseProxy(settings, host string) string {
	v, except := map[string]string{}, []string{}
	depth, list := 0, ""
	for _, l := range strings.Split(settings, "\n") {
		k, x, _ := strings.Cut(strings.TrimSpace(l), " : ")
		switch {
		case strings.HasSuffix(l, "{"):
			if depth++; depth == 2 {
				list = k
			}
		case k == "}":
			depth--
		case depth == 1:
			v[k] = x
		case depth == 2 && list == "ExceptionsList":
			except = append(except, x)
		}
	}
	if v["HTTPSEnable"] != "1" || v["HTTPSProxy"] == "" {
		return ""
	}
	if v["ExcludeSimpleHostnames"] == "1" && !strings.Contains(host, ".") {
		return ""
	}
	if excepted(host, except) {
		return ""
	}
	port := v["HTTPSPort"]
	if port == "" || port == "0" {
		port = "443"
	}
	return net.JoinHostPort(v["HTTPSProxy"], port)
}

func dialSSTP(ctx context.Context, cfg *Config, cr *credentials, log func(string, ...any)) (*sstpConn, error) {
	addr := cfg.Server
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host, addr = addr, net.JoinHostPort(addr, "443")
	}
	dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	nc, err := dialTCP(dctx, cfg.Via, host, addr, log)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", addr, err)
	}
	tc := tls.Client(nc, &tls.Config{ServerName: host, RootCAs: cr.roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err := tc.HandshakeContext(dctx); err != nil {
		nc.Close()
		return nil, fmt.Errorf("cannot reach %s: %w", addr, err)
	}
	s := &sstpConn{c: tc, r: bufio.NewReaderSize(tc, 65536)}
	for _, x := range tc.ConnectionState().PeerCertificates {
		s.certs = append(s.certs, x.Raw)
	}
	id := make([]byte, 16)
	rand.Read(id)
	tc.SetDeadline(time.Now().Add(20 * time.Second))
	stop := context.AfterFunc(ctx, func() { tc.SetDeadline(time.Unix(1, 0)) }) // do not make the user wait
	defer stop()
	fmt.Fprintf(tc, "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"+
		"Host: %s\r\nSSTPCORRELATIONID: {%X-%X-%X-%X-%X}\r\nContent-Length: 18446744073709551615\r\n\r\n",
		host, id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	status := ""
	for i := 0; ; i++ {
		line, err := s.r.ReadString('\n')
		if err != nil || i > 100 {
			tc.Close()
			return nil, fmt.Errorf("%s does not answer as an SSTP server", addr)
		}
		line = strings.TrimSpace(line)
		if i == 0 {
			status = line
		}
		if line == "" {
			break
		}
	}
	if f := strings.Fields(status); len(f) < 2 || f[1] != fmt.Sprint(http.StatusOK) {
		tc.Close()
		return nil, fmt.Errorf("%s refused SSTP: %s", addr, status)
	}
	if !stop() {
		tc.Close()
		return nil, ctx.Err()
	}
	tc.SetDeadline(time.Time{})
	if err := s.control(msgConnectRequest, []byte{0, 1, 0, 6, 0, 1}); err != nil {
		tc.Close()
		return nil, err
	}
	return s, nil
}

func (s *sstpConn) write(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.c.SetWriteDeadline(time.Now().Add(20 * time.Second))
	_, err := s.c.Write(b)
	return err
}

func controlPacket(typ uint16, attrs ...[]byte) []byte {
	p := []byte{0x10, 1, 0, 0, 0, byte(typ), 0, byte(len(attrs))}
	for _, a := range attrs {
		p = append(p, a...)
	}
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	return p
}

func (s *sstpConn) control(typ uint16, attrs ...[]byte) error {
	return s.write(controlPacket(typ, attrs...))
}

// data sends one PPP frame.
func (s *sstpConn) data(proto uint16, payload []byte) error {
	p := make([]byte, 8, 8+len(payload))
	p[0] = 0x10
	binary.BigEndian.PutUint16(p[2:], uint16(8+len(payload)))
	p[4], p[5] = 0xff, 0x03
	binary.BigEndian.PutUint16(p[6:], proto)
	return s.write(append(p, payload...))
}

func (s *sstpConn) read() (control bool, body []byte, err error) {
	var h [4]byte
	if _, err = io.ReadFull(s.r, h[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(h[2:]) & 0xfff)
	if h[0] != 0x10 || n < 4 {
		return false, nil, fmt.Errorf("invalid SSTP packet")
	}
	body = make([]byte, n-4)
	_, err = io.ReadFull(s.r, body)
	return h[1]&1 == 1, body, err
}

func (s *sstpConn) parseAck(b []byte) error {
	// type(2) count(2) attribute header(4) reserved(3) hash bits(1) nonce(32)
	if len(b) < 44 || b[5] != 4 {
		return fmt.Errorf("invalid SSTP acknowledge")
	}
	s.hashBits, s.nonce = b[11], append([]byte(nil), b[12:44]...)
	return nil
}

// connected sends Call Connected with the crypto binding ([MS-SSTP] 3.2.5.2).
func (s *sstpConn) connected(msk []byte) error {
	h, bits := func() hash.Hash { return sha256.New() }, byte(2)
	if s.hashBits&2 == 0 {
		h, bits = func() hash.Hash { return sha1.New() }, 1
	}
	return s.write(bindingPacket(h, bits, s.nonce, s.certs[0], msk))
}

func bindingPacket(h func() hash.Hash, bits byte, nonce, cert, msk []byte) []byte {
	hlak := make([]byte, 32)
	copy(hlak, msk)
	ch := h()
	ch.Write(cert)
	size := ch.Size()
	attr := make([]byte, 104)
	attr[1], attr[3], attr[7] = 3, 104, bits
	copy(attr[8:], nonce)
	copy(attr[40:], ch.Sum(nil))
	p := controlPacket(msgConnected, attr)
	k := hmac.New(h, hlak)
	k.Write([]byte("SSTP inner method derived CMK"))
	k.Write([]byte{byte(size), 0, 1})
	m := hmac.New(h, k.Sum(nil))
	m.Write(p)
	copy(p[8+72:], m.Sum(nil))
	return p
}
