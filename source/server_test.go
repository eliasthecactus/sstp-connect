package main

// A small SSTP server for the tests. It behaves like RRAS with NPS behind it: PPP options that
// must be rejected, IPv6 and compression offers, PEAP capabilities negotiation, crypto binding.
// The key derivations are written from the specifications and share no code with the client,
// so that a mistake on one side does not cancel out on the other.

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ---------- certificates ----------

type testCA struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func newKey(t testing.TB) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newCA(t testing.TB, name string) *testCA {
	k := newKey(t)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ = x509.ParseCertificate(der)
	return &testCA{c, k}
}

func (ca *testCA) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
}

func (ca *testCA) issue(t testing.TB, tpl *x509.Certificate) tls.Certificate {
	k := newKey(t)
	tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tpl.NotAfter.IsZero() {
		tpl.NotAfter = time.Now().Add(12 * time.Hour)
	}
	tpl.NotBefore = time.Now().Add(-time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, k.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
}

func (ca *testCA) server(t testing.TB, name string) tls.Certificate {
	return ca.issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, IPAddresses: []net.IP{{127, 0, 0, 1}},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
}

// user issues a certificate like AD CS does, with the UPN as "other name".
func (ca *testCA) user(t testing.TB, upn string) tls.Certificate {
	tag := func(class, tag int, compound bool, b []byte) []byte {
		out, _ := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: b})
		return out
	}
	oid, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3})
	name := tag(2, 0, true, append(oid, tag(2, 0, true, tag(0, asn1.TagUTF8String, false, []byte(upn)))...))
	return ca.issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Test User"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: tag(0, asn1.TagSequence, true, name)}}})
}

func p12(t testing.TB, c tls.Certificate, pass string, cas ...*x509.Certificate) []byte {
	b, err := pkcs12.Modern.Encode(c.PrivateKey, c.Leaf, cas, pass)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---------- server ----------

type testServer struct {
	ln       net.Listener
	method   string
	user     string
	pass     string
	nps      tls.Certificate
	clientCA *x509.CertPool
	hashes   byte // SSTP crypto binding: 1 SHA-1, 2 SHA-256
	npsStyle bool // capabilities negotiation, no EAP header on the identity request
	badMAC   bool // break the PEAP crypto binding, like an attacker in the middle would
	frag     int

	logins, up atomic.Int32
	goodbye    atomic.Int32 // clean disconnects
	mu         sync.Mutex
	conns      []net.Conn
	errs       []string
	silent     atomic.Bool   // stop answering, but keep the connection open
	cutLogins  atomic.Int32  // drop this many connections in the middle of the login
	noBinding  bool          // no PEAP crypto binding, like some RADIUS servers
	approval   time.Duration // wait before the login is accepted, like for an approval on a phone
}

type srvError string

type srvConn struct {
	*testServer
	c     net.Conn
	r     *bufio.Reader
	wmu   sync.Mutex
	cert  []byte
	nonce []byte
	eapID byte
}

func startServer(t testing.TB, s *testServer, sstp tls.Certificate) string {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{sstp}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	if s.hashes == 0 {
		s.hashes = 3
	}
	if s.frag == 0 {
		s.frag = 700
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			go func() {
				defer c.Close()
				defer func() {
					if e := recover(); e != nil && e != io.EOF {
						s.mu.Lock()
						s.errs = append(s.errs, fmt.Sprint(e))
						s.mu.Unlock()
					}
				}()
				(&srvConn{testServer: s, c: c, r: bufio.NewReader(c), cert: sstp.Certificate[0]}).serve()
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); s.dropAll() })
	return ln.Addr().String()
}

func (s *testServer) dropAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
	s.conns = nil
}

func (s *testServer) problems() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.errs, "; ")
}

func check(ok bool, f string, a ...any) {
	if !ok {
		panic(srvError(fmt.Sprintf(f, a...)))
	}
}

func be16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

func (c *srvConn) send(control bool, body []byte) {
	h := []byte{0x10, 0, 0, 0}
	if control {
		h[1] = 1
	}
	binary.BigEndian.PutUint16(h[2:], uint16(4+len(body)))
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.c.Write(append(h, body...))
}

func (c *srvConn) recv() (control bool, body []byte) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(c.r, h); err != nil {
		panic(io.EOF) // the client left, not a protocol error
	}
	check(h[0] == 0x10, "SSTP version %x", h[0])
	body = make([]byte, be16(h[2:])&0xfff-4)
	io.ReadFull(c.r, body)
	return h[1] == 1, body
}

func (c *srvConn) ppp(proto int, body []byte) {
	c.send(false, append([]byte{0xff, 3, byte(proto >> 8), byte(proto)}, body...))
}

func eapHdr(code, id byte, body []byte) []byte {
	return append([]byte{code, id, byte((len(body) + 4) >> 8), byte(len(body) + 4)}, body...)
}

// recvPPP returns the next packet of a protocol, without its padding.
func (c *srvConn) recvPPP(want int) []byte {
	for {
		ctl, b := c.recv()
		check(!ctl, "unexpected SSTP control message %x", b)
		check(len(b) >= 8 && b[0] == 0xff && b[1] == 3, "bad PPP frame %x", b)
		if be16(b[2:]) == want {
			return b[4:]
		}
	}
}

func (c *srvConn) serve() {
	req := ""
	for !strings.HasSuffix(req, "\r\n\r\n") {
		l, err := c.r.ReadString('\n')
		if err != nil {
			return
		}
		req += l
	}
	check(strings.HasPrefix(req, "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"), "request %q", req)
	check(strings.Contains(req, "Content-Length: 18446744073709551615\r\n"), "request %q", req)
	io.WriteString(c.c, "HTTP/1.1 200\r\nContent-Length: 18446744073709551615\r\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n")

	ctl, b := c.recv()
	check(ctl && bytes.Equal(b, []byte{0, 1, 0, 1, 0, 1, 0, 6, 0, 1}), "call connect request %x", b)
	c.nonce = make([]byte, 32)
	rand.Read(c.nonce)
	c.send(true, append([]byte{0, 2, 0, 1, 0, 4, 0, 40, 0, 0, 0, c.hashes}, c.nonce...))

	c.lcp()
	c.logins.Add(1)
	msk := c.login()
	if msk == nil { // rejected
		c.ppp(0xc227, []byte{4, c.eapID, 0, 4})
		return
	}
	c.ppp(0xc227, []byte{3, c.eapID, 0, 4})
	ctl, b = c.recv()
	check(ctl, "expected Call Connected, got PPP %x", b)
	c.checkBinding(b, msk)
	c.ipcp()
	c.up.Add(1)
	c.traffic()
}

func (c *srvConn) lcp() {
	common := []byte{1, 4, 5, 0xdc /* MRU 1500 */, 5, 6, 1, 2, 3, 4}
	first := append(append([]byte{}, common...), 3, 5, 0xc2, 0x23, 0x81, 7, 2, 8, 2, 13, 3, 6, 17, 4, 6, 78) // MS-CHAPv2, compression, callback, multilink
	c.ppp(0xc021, eapHdr(1, 1, first))
	step, client := 1, false
	for step != 0 || !client {
		p := c.recvPPP(0xc021)
		switch {
		case p[0] == 1:
			c.ppp(0xc021, eapHdr(2, p[1], p[4:be16(p[2:])]))
			client = true
		case p[0] == 4 && step == 1:
			check(p[1] == 1 && bytes.Equal(p[4:], []byte{7, 2, 8, 2, 13, 3, 6, 17, 4, 6, 78}), "LCP reject %x", p)
			c.ppp(0xc021, eapHdr(1, 2, append(append([]byte{}, common...), 3, 5, 0xc2, 0x23, 0x81)))
			step = 2
		case p[0] == 3 && step == 2:
			check(bytes.Equal(p[4:], []byte{3, 4, 0xc2, 0x27}), "client should ask for EAP: %x", p)
			c.ppp(0xc021, eapHdr(1, 3, append(append([]byte{}, common...), 3, 4, 0xc2, 0x27)))
			step = 3
		case p[0] == 2 && step == 3 && p[1] == 3:
			step = 0
		default:
			check(false, "LCP step %d: %x", step, p)
		}
	}
}

// eap sends a request (type and data) and returns the type and data of the answer.
func (c *srvConn) eap(body []byte) []byte {
	c.eapID++
	req := eapHdr(1, c.eapID, body)
	c.ppp(0xc227, req)
	p := c.recvPPP(0xc227)
	if c.eapID == 3 { // a repeated request must get the same answer and must not disturb the login
		c.ppp(0xc227, req)
		check(bytes.Equal(p, c.recvPPP(0xc227)), "different answer to a repeated request")
	}
	check(p[0] == 2 && p[1] == c.eapID && be16(p[2:]) == len(p), "EAP answer %x", p)
	return p[4:]
}

type srvTLS struct {
	mc      *memConn
	tc      *tls.Conn
	errc    chan error
	started bool
	done    bool
}

// step gives the client's flight to the TLS server and returns the next flight.
func (x *srvTLS) step(in []byte) ([]byte, error) {
	x.mc.in.Write(in)
	if !x.started {
		x.started = true
		go func() { x.errc <- x.tc.Handshake() }()
	} else {
		x.mc.feed <- struct{}{}
	}
	var err error
	select {
	case <-x.mc.want:
	case err = <-x.errc:
		x.done, x.mc.nonblock = err == nil, true
	}
	return x.take(), err
}

func (x *srvTLS) take() []byte {
	b := append([]byte(nil), x.mc.out.Bytes()...)
	x.mc.out.Reset()
	return b
}

func (x *srvTLS) msk() []byte {
	st := x.tc.ConnectionState()
	k, err := st.ExportKeyingMaterial("client EAP encryption", nil, 128)
	check(err == nil, "export: %v", err)
	return k[:64]
}

// flight sends TLS data in fragments and returns the client's next flight.
func flight(ex func([]byte) []byte, typ, flags byte, out []byte, frag int) []byte {
	var r []byte
	for first := true; first || len(out) > 0; first = false {
		n := min(frag, len(out))
		h := []byte{typ, flags}
		if n < len(out) {
			h[1] |= 0x40
			if first {
				h[1] |= 0x80
				h = binary.BigEndian.AppendUint32(h, uint32(len(out)))
			}
		}
		r = ex(append(h, out[:n]...))
		out = out[n:]
		if len(out) > 0 {
			check(bytes.Equal(r, []byte{typ, 0}), "expected an empty fragment answer, got %x", r)
		}
	}
	var in []byte
	for {
		check(len(r) >= 2 && r[0] == typ, "expected EAP type %d, got %x", typ, r[:min(len(r), 8)])
		d := r[2:]
		if r[1]&0x80 != 0 {
			d = d[4:]
		}
		in = append(in, d...)
		if r[1]&0x40 == 0 {
			return in
		}
		r = ex([]byte{typ, 0})
	}
}

// handshake returns nil if the client certificate was refused.
func (c *srvConn) handshake(ex func([]byte) []byte, typ byte, wantCert bool, frag int) *srvTLS {
	conf := &tls.Config{Certificates: []tls.Certificate{c.nps}, MaxVersion: tls.VersionTLS12}
	if wantCert {
		conf.ClientAuth, conf.ClientCAs = tls.RequireAndVerifyClientCert, c.clientCA
	}
	mc := newMemConn()
	x := &srvTLS{mc: mc, tc: tls.Server(mc, conf), errc: make(chan error, 1)}
	in := flight(ex, typ, 0x20, nil, frag)
	for !x.done {
		out, err := x.step(in)
		if err != nil {
			if len(out) > 0 {
				c.lastWords(ex, typ, out)
			}
			return nil
		}
		in = flight(ex, typ, 0, out, frag)
	}
	check(len(in) == 0, "data after the TLS login: %x", in)
	return x
}

// lastWords sends a TLS alert. The client may simply leave after it.
func (c *srvConn) lastWords(ex func([]byte) []byte, typ byte, out []byte) {
	ex(append([]byte{typ, 0}, out...))
}

func (c *srvConn) login() []byte {
	r := c.eap([]byte{1})
	check(string(r) == "\x01"+c.user, "identity %q", r)
	if c.method == MethodTLS {
		r = c.eap([]byte{25, 0x20}) // a wrong offer first
		check(bytes.Equal(r, []byte{3, 13}), "expected a NAK that asks for EAP-TLS, got %x", r)
		x := c.handshake(c.eap, 13, true, c.frag)
		if x == nil {
			return nil
		}
		return x.msk()
	}
	if c.cutLogins.Load() > 0 {
		c.cutLogins.Add(-1)
		panic(io.EOF)
	}
	outer := c.handshake(c.eap, 25, false, c.frag)
	if outer == nil {
		return nil
	}
	inner := func(b []byte) []byte {
		outer.tc.Write(b)
		in := flight(c.eap, 25, 0, outer.take(), c.frag)
		outer.mc.in.Write(in)
		buf := make([]byte, 16384)
		n, err := outer.tc.Read(buf)
		check(err == nil, "inner packet: %v", err)
		return buf[:n]
	}
	var isk []byte
	if c.npsStyle {
		r = inner([]byte{1})
		check(string(r) == "\x01"+c.user, "inner identity %q", r)
		caps := []byte{254, 0, 1, 0x37, 0, 0, 0, 34, 0, 0, 0, 1}
		r = inner(eapHdr(1, 77, caps))
		check(bytes.Equal(r, eapHdr(2, 77, []byte{254, 0, 1, 0x37, 0, 0, 0, 34, 0, 0, 0, 0})), "answer to the capabilities request: %x", r)
	} else {
		r = inner(eapHdr(1, 5, []byte{1}))
		check(string(r) == "\x01"+c.user, "inner identity %q", r)
	}
	if c.method == MethodPEAPTLS {
		x := c.handshake(inner, 13, true, 900)
		if x == nil {
			return nil
		}
		isk = x.msk()[:32]
	} else if isk = c.mschap(inner); isk == nil {
		return nil
	}

	// Result and crypto binding, [MS-PEAP] 3.1.5.5
	prf := func(key, seed []byte, n int) (out []byte) {
		var t []byte
		for i := byte(1); len(out) < n; i++ {
			t = mac(sha1.New, key, t, seed, []byte{i, 0, 0})
			out = append(out, t...)
		}
		return out[:n]
	}
	tk := outer.msk()
	keys := prf(tk[:40], append([]byte("Inner Methods Compound Keys"), isk...), 60)
	ipmk, cmk := keys[:40], keys[40:]
	binding := append([]byte{0, 12, 0, 56, 0, 0, 0, 0}, make([]byte, 52)...)
	rand.Read(binding[8:40])
	copy(binding[40:], mac(sha1.New, cmk, binding[:40], make([]byte, 20), []byte{25}))
	if c.badMAC {
		binding[41] ^= 1
	}
	time.Sleep(c.approval)
	if c.noBinding {
		r = inner(eapHdr(1, 9, []byte{33, 0x80, 3, 0, 2, 0, 1}))
		check(bytes.Equal(r, eapHdr(2, 9, []byte{33, 0x80, 3, 0, 2, 0, 1})), "result %x", r)
		return outer.msk()
	}
	r = inner(eapHdr(1, 9, append([]byte{33, 0x80, 3, 0, 2, 0, 1}, binding...)))
	check(len(r) == 4+1+6+60 && r[0] == 2 && r[1] == 9 && bytes.Equal(r[4:11], []byte{33, 0x80, 3, 0, 2, 0, 1}), "result %x", r)
	a := r[11:]
	check(bytes.Equal(a[:8], []byte{0, 12, 0, 56, 0, 0, 0, 1}), "crypto binding header %x", a[:8])
	check(hmac.Equal(a[40:], mac(sha1.New, cmk, a[:40], make([]byte, 20), []byte{25})), "PEAP compound MAC is wrong")
	return prf(ipmk, []byte("Session Key Generating Function\x00"), 128)[:64]
}

func mac(h func() hash.Hash, key []byte, parts ...[]byte) []byte {
	m := hmac.New(h, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func (c *srvConn) mschap(inner func([]byte) []byte) []byte {
	ch := make([]byte, 16)
	rand.Read(ch)
	r := inner(append(append([]byte{26, 1, 40, 0, 24, 16}, ch...), "NPS"...))
	check(len(r) == 55+len(c.user) && r[1] == 2 && r[2] == 40 && be16(r[3:]) == len(r)-1 && r[5] == 49 && string(r[55:]) == c.user, "MS-CHAPv2 answer %x", r)
	peer, nt := r[6:22], r[30:54]
	if !bytes.Equal(nt, ntResponse(ch, peer, c.user, c.pass)) { // checked against RFC 2759 in TestMSCHAP
		inner(append([]byte{26, 4, 40, 0, 60}, "E=691 R=0 C=00000000000000000000000000000000 V=3 M=Denied"...))
		return nil
	}
	r = inner(append([]byte{26, 3, 41, 0, 50}, authenticatorResponse(ch, peer, nt, c.user, c.pass)+" M=OK"...))
	check(bytes.Equal(r, []byte{26, 3}), "MS-CHAPv2 success answer %x", r)

	// RFC 3079 3.4: the server's receive key, then its send key.
	hh := md4sum(ntHash(c.pass))
	h := sha1.New()
	h.Write(hh)
	h.Write(nt)
	h.Write([]byte("This is the MPPE Master Key"))
	master := h.Sum(nil)[:16]
	key := func(magic string) []byte {
		h := sha1.New()
		h.Write(master)
		h.Write(make([]byte, 40))
		io.WriteString(h, magic)
		h.Write(bytes.Repeat([]byte{0xf2}, 40))
		return h.Sum(nil)[:16]
	}
	return append(key("On the client side, this is the send key; on the server side, it is the receive key."),
		key("On the client side, this is the receive key; on the server side, it is the send key.")...)
}

// checkBinding verifies Call Connected, [MS-SSTP] 3.2.5.2.
func (c *srvConn) checkBinding(b, msk []byte) {
	check(len(b) == 108 && bytes.Equal(b[:8], []byte{0, 4, 0, 1, 0, 3, 0, 104}), "Call Connected %x", b)
	h, size, bit := sha256.New, 32, byte(2)
	if c.hashes&2 == 0 {
		h, size, bit = sha1.New, 20, 1
	}
	check(b[11] == bit, "hash protocol %d", b[11])
	check(bytes.Equal(b[12:44], c.nonce), "nonce")
	hh := h()
	hh.Write(c.cert)
	check(bytes.Equal(b[44:76], append(hh.Sum(nil), make([]byte, 32-size)...)), "certificate hash")
	cmk := mac(h, msk[:32], []byte("SSTP inner method derived CMK"), []byte{byte(size), 0, 1})
	msg := append([]byte{0x10, 1, 0, 112}, b[:76]...)
	check(bytes.Equal(b[76:], append(mac(h, cmk, msg, make([]byte, 32)), make([]byte, 32-size)...)), "SSTP compound MAC is wrong")
}

func (c *srvConn) ipcp() {
	c.ppp(0x80fd, eapHdr(1, 1, []byte{18, 6, 0, 0, 0, 1})) // compression
	c.ppp(0x8057, eapHdr(1, 1, []byte{1, 10, 1, 2, 3, 4, 5, 6, 7, 8}))
	c.ppp(0x8021, eapHdr(1, 1, []byte{2, 6, 0, 45, 15, 1, 3, 6, 198, 18, 0, 1}))
	rejects, server, client := 0, false, false
	for rejects < 2 || !server || !client {
		ctl, f := c.recv()
		check(!ctl, "control message during IPCP %x", f)
		p := f[4:]
		switch proto := be16(f[2:]); {
		case proto == 0xc021 && p[0] == 8:
			check(be16(p[4:]) == 0x80fd || be16(p[4:]) == 0x8057, "protocol reject %x", p)
			rejects++
		case proto == 0x8021 && p[0] == 4:
			check(bytes.Equal(p[4:], []byte{2, 6, 0, 45, 15, 1}), "IPCP reject %x", p)
			c.ppp(0x8021, eapHdr(1, 2, []byte{3, 6, 198, 18, 0, 1}))
		case proto == 0x8021 && p[0] == 2:
			server = true
		case proto == 0x8021 && p[0] == 1:
			switch want := []byte{3, 6, 198, 18, 0, 77, 129, 6, 198, 18, 0, 53}; {
			case bytes.Contains(p, []byte{131, 6}):
				c.ppp(0x8021, eapHdr(4, p[1], []byte{131, 6, 0, 0, 0, 0})) // no second DNS server
			case !bytes.Equal(p[4:], want):
				c.ppp(0x8021, eapHdr(3, p[1], want))
			default:
				c.ppp(0x8021, eapHdr(2, p[1], want))
				client = true
			}
		default:
			check(false, "during IPCP: %x", f)
		}
	}
}

// traffic answers pings and sends UDP packets back.
func (c *srvConn) traffic() {
	c.send(true, []byte{0, 8, 0, 0})                            // SSTP echo request
	c.ppp(0xc021, eapHdr(9, 200, []byte{1, 2, 3, 4, 'h', 'i'})) // LCP echo request
	answers := 0
	for {
		ctl, b := c.recv()
		if c.silent.Load() {
			continue
		}
		if ctl {
			switch b[1] {
			case 9:
				answers++
			case 8:
				c.send(true, []byte{0, 9, 0, 0})
			case 6:
				check(answers == 2, "only %d of 2 echo requests were answered", answers)
				c.send(true, []byte{0, 7, 0, 0})
				c.goodbye.Add(1)
				return
			default:
				check(false, "control message %x", b)
			}
			continue
		}
		p := b[4:]
		switch be16(b[2:]) {
		case 0xc021:
			check(p[0] == 10 && p[1] == 200 && string(p[8:]) == "hi" && !bytes.Equal(p[4:8], []byte{1, 2, 3, 4}), "LCP echo answer %x", p)
			answers++
		case 0x21:
			c.ppp(0x21, reflect(p))
		}
	}
}

// reflect turns a ping into its answer and swaps the addresses and ports of a UDP packet.
func reflect(p []byte) []byte {
	p = append([]byte(nil), p...)
	hl := int(p[0]&15) * 4
	src := append([]byte(nil), p[12:16]...)
	copy(p[12:16], p[16:20])
	copy(p[16:20], src)
	switch {
	case p[9] == 1 && len(p) >= hl+8 && p[hl] == 8:
		p[hl], p[hl+2], p[hl+3] = 0, 0, 0
		binary.BigEndian.PutUint16(p[hl+2:], checksum(p[hl:]))
	case p[9] == 17 && len(p) >= hl+8:
		sp := append([]byte(nil), p[hl:hl+2]...)
		copy(p[hl:], p[hl+2:hl+4])
		copy(p[hl+2:], sp)
		if be16(p[hl:]) == 53 {
			return dnsAnswer(p, hl)
		}
	}
	return p
}

// dnsAnswer answers every question for an IPv4 address with 198.18.0.1. The DNS server 198.18.0.54
// says 198.18.0.2, to see which one was asked.
func dnsAnswer(p []byte, hl int) []byte {
	q := p[hl+8:]
	end := 12
	for end < len(q) && q[end] != 0 {
		end += int(q[end]) + 1
	}
	if end += 5; end > len(q) {
		return p
	}
	a := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end]...)
	if be16(q[end-4:]) == 1 {
		a[7] = 1
		a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 198, 18, 0, 1)
		if p[15] == 54 {
			a[len(a)-1] = 2
		}
	}
	p = append(p[:hl+8], a...)
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint16(p[hl+4:], uint16(8+len(a)))
	p[hl+6], p[hl+7] = 0, 0 // UDP checksum not used
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], checksum(p[:hl]))
	return p
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i < len(b); i += 2 {
		s += uint32(b[i]) << 8
		if i+1 < len(b) {
			s += uint32(b[i+1])
		}
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

const testDomain = "sstp-connect.test"

// profile is an Intune profile that fits this server.
func (l *lab) profile() string {
	h := strings.ToUpper(thumb(l.ca.cert))
	return strings.NewReplacer("INNER", "13", "vpn1.corp.test;VPN One", l.cfg.Server+";Test", "nps2.corp.test", "nps9.corp.test",
		"00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00 11 22 33", h, "<Address>10.0.0.0</Address><PrefixSize>8<", "<Address>198.18.0.0</Address><PrefixSize>16<",
		"10.9.9.9", "198.18.255.1", "10.0.0.53,10.0.0.54", "198.18.0.53", "<DomainName>.corp.test", "<DomainName>."+testDomain,
		"<DnsSuffix>corp.test", "<DnsSuffix>"+testDomain).Replace(profile)
}

// TestServe runs the test server for trying out the finished app. Run it with: make test-server
func TestServe(t *testing.T) {
	dir := os.Getenv("SSTP_SERVE")
	if dir == "" {
		t.Skip("only for: make test-server")
	}
	l := newLab(t, MethodPEAPTLS, nil)
	os.MkdirAll(dir, 0o700)
	for name, b := range map[string][]byte{"test-profile.xml": []byte(l.profile()), "test-user.p12": l.cfg.P12, "test-root.pem": l.ca.pem()} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Printf("\nTest server on %s\nFiles for the app: %s\nCertificate password: secret (only for this test certificate)\nWhen connected, try: ping 198.18.0.1   and   ping intranet.%s   and   ping intranet\nStop with Ctrl-C\n\n", l.cfg.Server, dir, testDomain)
	seen := ""
	for {
		time.Sleep(time.Second)
		if s := fmt.Sprintf("logins %d, connected %d, clean disconnects %d, problems: %q", l.logins.Load(), l.up.Load(), l.goodbye.Load(), l.problems()); s != seen {
			fmt.Println(time.Now().Format("15:04:05"), s)
			seen = s
		}
	}
}
