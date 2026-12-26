package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	eapRequest  = 1
	eapResponse = 2
	eapSuccess  = 3
	eapFailure  = 4

	typeIdentity = 1
	typeNotify   = 2
	typeNak      = 3
	typeTLS      = 13
	typePEAP     = 25
	typeMSCHAPv2 = 26
	typeTLV      = 33
	typeExpanded = 254
)

// Microsoft's Capabilities Negotiation Method: expanded type, vendor 311, method 34 ([MS-PEAP] 2.2.8.3).
var capabilities = []byte{typeExpanded, 0, 1, 0x37, 0, 0, 0, 34}

// fatalError means: do not retry automatically (wrong password, bad certificate ...).
type fatalError struct{ error }

func (f fatalError) Unwrap() error { return f.error }

func fatalf(f string, a ...any) error { return fatalError{fmt.Errorf(f, a...)} }

// ---------- in-memory connection used to run TLS inside EAP ----------

type wouldBlock struct{}

func (wouldBlock) Error() string   { return "no data yet" }
func (wouldBlock) Timeout() bool   { return true }
func (wouldBlock) Temporary() bool { return true }

// memConn hands control back and forth between the EAP state machine and the
// TLS handshake goroutine. Only one side runs at a time.
type memConn struct {
	in, out  bytes.Buffer
	want     chan struct{}
	feed     chan struct{}
	quit     chan struct{}
	nonblock bool
}

func newMemConn() *memConn {
	return &memConn{want: make(chan struct{}), feed: make(chan struct{}), quit: make(chan struct{})}
}
func (m *memConn) Read(p []byte) (int, error) {
	for m.in.Len() == 0 {
		if m.nonblock {
			return 0, wouldBlock{}
		}
		select {
		case m.want <- struct{}{}:
		case <-m.quit:
			return 0, io.EOF
		}
		select {
		case <-m.feed:
		case <-m.quit:
			return 0, io.EOF
		}
	}
	return m.in.Read(p)
}
func (m *memConn) Write(p []byte) (int, error)      { return m.out.Write(p) }
func (m *memConn) Close() error                     { return nil }
func (m *memConn) LocalAddr() net.Addr              { return &net.IPAddr{} }
func (m *memConn) RemoteAddr() net.Addr             { return &net.IPAddr{} }
func (m *memConn) SetDeadline(time.Time) error      { return nil }
func (m *memConn) SetReadDeadline(time.Time) error  { return nil }
func (m *memConn) SetWriteDeadline(time.Time) error { return nil }

// ---------- EAP-TLS framing (shared by EAP-TLS, PEAP and TLS inside PEAP) ----------

type tlsLayer struct {
	mc      *memConn
	tc      *tls.Conn
	errc    chan error
	rx, tx  []byte
	first   bool // next outgoing fragment is the first one of a message
	frag    int
	started bool
	done    bool
	keys    []byte // 128 bytes of exported key material
}

func newTLSLayer(cfg *tls.Config, frag int) *tlsLayer {
	mc := newMemConn()
	return &tlsLayer{mc: mc, tc: tls.Client(mc, cfg), errc: make(chan error, 1), frag: frag}
}

func (t *tlsLayer) close() {
	select {
	case <-t.mc.quit:
	default:
		close(t.mc.quit)
	}
}

func (t *tlsLayer) wait() error {
	select {
	case <-t.mc.want:
		return nil
	case err := <-t.errc:
		if err != nil {
			return fatalError{fmt.Errorf("TLS login failed: %w", err)}
		}
		t.done = true
		t.mc.nonblock = true
		st := t.tc.ConnectionState()
		t.keys, err = st.ExportKeyingMaterial("client EAP encryption", nil, 128)
		if err != nil {
			return fatalf("the login server does not support Extended Master Secret for TLS, which this tool needs: %v", err)
		}
		return nil
	}
}

func (t *tlsLayer) queue() {
	t.tx = append([]byte(nil), t.mc.out.Bytes()...)
	t.mc.out.Reset()
	t.first = true
}

// nextFragment returns flags + data for the next outgoing packet (an empty ACK if nothing is queued).
func (t *tlsLayer) nextFragment() []byte {
	if len(t.tx) == 0 {
		return []byte{0}
	}
	n := min(len(t.tx), t.frag)
	flags := byte(0)
	var hdr []byte
	if n < len(t.tx) {
		flags |= 0x40
		if t.first {
			flags |= 0x80
			hdr = binary.BigEndian.AppendUint32(nil, uint32(len(t.tx)))
		}
	}
	t.first = false
	out := append(append([]byte{flags}, hdr...), t.tx[:n]...)
	t.tx = t.tx[n:]
	return out
}

// process takes flags + data. It returns a reply, or decrypted application data to act on.
func (t *tlsLayer) process(d []byte) (reply, app []byte, err error) {
	if len(d) < 1 {
		return nil, nil, errors.New("short EAP-TLS packet")
	}
	flags, d := d[0], d[1:]
	if flags&0x20 != 0 {
		if t.started {
			return nil, nil, errors.New("server restarted the TLS login")
		}
		t.started = true
		go func() { t.errc <- t.tc.Handshake() }()
		if err := t.wait(); err != nil {
			return nil, nil, err
		}
		t.queue()
		return t.nextFragment(), nil, nil
	}
	if !t.started {
		return nil, nil, errors.New("TLS data before start")
	}
	if flags&0x80 != 0 {
		if len(d) < 4 {
			return nil, nil, errors.New("short EAP-TLS packet")
		}
		d = d[4:]
	}
	if len(d) == 0 && len(t.rx) == 0 {
		return t.nextFragment(), nil, nil // server acknowledged our fragment
	}
	t.rx = append(t.rx, d...)
	if len(t.rx) > 1<<18 {
		return nil, nil, errors.New("TLS message too large")
	}
	if flags&0x40 != 0 {
		return []byte{0}, nil, nil
	}
	t.mc.in.Write(t.rx)
	t.rx = nil
	if !t.done {
		t.mc.feed <- struct{}{}
		if err := t.wait(); err != nil {
			return nil, nil, err
		}
		t.queue()
		if !t.done || t.mc.in.Len() == 0 {
			return t.nextFragment(), nil, nil
		}
	}
	buf := make([]byte, 16384)
	for {
		n, err := t.tc.Read(buf)
		app = append(app, buf[:n]...)
		if err != nil {
			var wb wouldBlock
			if errors.As(err, &wb) {
				break
			}
			return nil, nil, fmt.Errorf("TLS: %w", err)
		}
	}
	if len(app) == 0 {
		return t.nextFragment(), nil, nil
	}
	return nil, app, nil
}

func (t *tlsLayer) send(p []byte) ([]byte, error) {
	if _, err := t.tc.Write(p); err != nil {
		return nil, err
	}
	t.queue()
	return t.nextFragment(), nil
}

// ---------- EAP peer ----------

type eapPeer struct {
	cfg     *Config
	creds   *credentials
	log     func(string, ...any)
	outer   *tlsLayer
	inner   *tlsLayer
	chap    *mschapPeer
	msk     []byte
	ready   bool // our side of the method finished successfully
	lastReq []byte
	last    []byte
}

func newEAPPeer(cfg *Config, creds *credentials, log func(string, ...any)) *eapPeer {
	return &eapPeer{cfg: cfg, creds: creds, log: log}
}

func (e *eapPeer) close() {
	if e.outer != nil {
		e.outer.close()
	}
	if e.inner != nil {
		e.inner.close()
	}
}

func (e *eapPeer) outerType() byte {
	if e.cfg.Method == MethodTLS {
		return typeTLS
	}
	return typePEAP
}

func (e *eapPeer) innerType() byte {
	if e.cfg.Method == MethodPEAPTLS {
		return typeTLS
	}
	return typeMSCHAPv2
}

func eapPacket(code, id byte, body []byte) []byte {
	p := []byte{code, id, 0, 0}
	binary.BigEndian.PutUint16(p[2:], uint16(4+len(body)))
	return append(p, body...)
}

// handle processes one EAP packet. done is true once the server confirmed the login.
func (e *eapPeer) handle(p []byte) (reply []byte, done bool, err error) {
	if len(p) < 4 {
		return nil, false, nil
	}
	n := int(binary.BigEndian.Uint16(p[2:]))
	if n < 4 || n > len(p) {
		return nil, false, nil
	}
	p = p[:n]
	switch p[0] {
	case eapSuccess:
		if !e.ready {
			return nil, false, fatalf("server reported success before the login was complete")
		}
		return nil, true, nil
	case eapFailure:
		return nil, false, fatalf("the server rejected the login (EAP failure). The NPS event log shows the reason")
	case eapRequest:
	default:
		return nil, false, nil
	}
	if len(p) < 5 {
		return nil, false, nil
	}
	if bytes.Equal(p, e.lastReq) { // retransmission
		return e.last, false, nil
	}
	body, err := e.request(p[4], p[5:])
	if err != nil {
		return nil, false, err
	}
	r := eapPacket(eapResponse, p[1], body)
	e.lastReq, e.last = append([]byte(nil), p...), r
	return r, false, nil
}

func (e *eapPeer) request(typ byte, d []byte) ([]byte, error) {
	switch typ {
	case typeIdentity:
		return append([]byte{typeIdentity}, e.creds.identity...), nil
	case typeNotify:
		e.log("Server message: %s", d)
		return []byte{typeNotify}, nil
	case e.outerType():
	default:
		e.log("Server offered EAP type %d, asking for %d", typ, e.outerType())
		return []byte{typeNak, e.outerType()}, nil
	}
	if e.outer == nil {
		withCert := typ == typeTLS
		e.outer = newTLSLayer(e.creds.tlsConfig(e.cfg, withCert), 1200)
	}
	reply, app, err := e.outer.process(d)
	if err != nil {
		return nil, err
	}
	if typ == typeTLS {
		if app != nil {
			return []byte{typeTLS, 0}, nil
		}
		if e.outer.done && !e.ready {
			e.msk, e.ready = e.outer.keys[:64], true
		}
		return append([]byte{typeTLS}, reply...), nil
	}
	if app != nil {
		in, err := e.peapInner(app)
		if err != nil {
			return nil, err
		}
		if reply, err = e.outer.send(in); err != nil {
			return nil, err
		}
	}
	return append([]byte{typePEAP}, reply...), nil // PEAP version 0
}

// peapInner handles one decrypted PEAPv0 message and returns the plaintext reply.
// Inner packets have no EAP header, except the extensions, capabilities and statement of health
// methods ([MS-PEAP] 3.1.5.6). FreeRADIUS also sends it with the identity request.
func (e *eapPeer) peapInner(d []byte) ([]byte, error) {
	if len(d) >= 5 && d[0] == eapRequest && int(binary.BigEndian.Uint16(d[2:])) == len(d) {
		id := d[1]
		d = d[4:]
		if d[0] == typeTLV {
			body, err := e.extensions(d[1:])
			if err != nil {
				return nil, err
			}
			return eapPacket(eapResponse, id, append([]byte{typeTLV}, body...)), nil
		}
		if bytes.HasPrefix(d, capabilities) {
			// NPS asks this after the identity. All bits zero: no fragmentation of inner packets.
			return eapPacket(eapResponse, id, append(append([]byte(nil), capabilities...), 0, 0, 0, 0)), nil
		}
	}
	switch d[0] {
	case typeIdentity:
		return append([]byte{typeIdentity}, e.creds.identity...), nil
	case typeNotify:
		return []byte{typeNotify}, nil
	case e.innerType():
	default:
		e.log("Server offered inner EAP type %d, asking for %d", d[0], e.innerType())
		return []byte{typeNak, e.innerType()}, nil
	}
	if d[0] == typeMSCHAPv2 {
		if e.chap == nil {
			e.chap = &mschapPeer{user: e.creds.identity, pass: e.cfg.Password}
		}
		r, err := e.chap.handle(d[1:])
		if err != nil {
			return nil, err
		}
		return append([]byte{typeMSCHAPv2}, r...), nil
	}
	if e.inner == nil {
		e.inner = newTLSLayer(e.creds.tlsConfig(e.cfg, true), 1000)
	}
	r, _, err := e.inner.process(d[1:])
	if err != nil {
		return nil, err
	}
	if r == nil {
		r = []byte{0}
	}
	return append([]byte{typeTLS}, r...), nil
}

func (e *eapPeer) innerKeys() []byte {
	if e.inner != nil && e.inner.done {
		return e.inner.keys[:32]
	}
	if e.chap != nil && e.chap.ok {
		return e.chap.keys()
	}
	return nil
}

// extensions handles the Result and Cryptobinding TLVs ([MS-PEAP] 2.2.8.1).
func (e *eapPeer) extensions(d []byte) ([]byte, error) {
	result, binding := 0, []byte(nil)
	for len(d) >= 4 {
		t, l := binary.BigEndian.Uint16(d), int(binary.BigEndian.Uint16(d[2:]))
		if len(d) < 4+l {
			return nil, errors.New("bad PEAP TLV")
		}
		switch t & 0x3fff {
		case 3:
			if l == 2 {
				result = int(binary.BigEndian.Uint16(d[4:]))
			}
		case 12:
			if l == 56 {
				binding = append([]byte(nil), d[:60]...)
			}
		}
		d = d[4+l:]
	}
	if result != 1 {
		return nil, fatalf("the server rejected the login inside PEAP. The NPS event log shows the reason")
	}
	isk := e.innerKeys()
	if isk == nil {
		return nil, fatalf("server reported success before the inner login was complete")
	}
	out := []byte{0x80, 3, 0, 2, 0, 1}
	e.msk = e.outer.keys[:64]
	if binding == nil {
		if e.cfg.RequireBinding {
			return nil, fatalf("the login server sent no crypto binding, so somebody could intercept the login. Only if your administrator says that the server does not support it, turn off \"Require crypto binding\"")
		}
		e.log("The login server sent no crypto binding")
	} else {
		tk := e.outer.keys[:60]
		imck := prfPlus(tk[:40], append([]byte("Inner Methods Compound Keys"), isk...), 60)
		ipmk, cmk := imck[:40], imck[40:60]
		mac := func(tlv []byte) []byte {
			z := append([]byte(nil), tlv...)
			clear(z[40:60])
			h := hmac.New(sha1.New, cmk)
			h.Write(z)
			h.Write([]byte{typePEAP})
			return h.Sum(nil)
		}
		if binding[7] != 0 || !hmac.Equal(mac(binding), binding[40:60]) {
			return nil, fatalf("PEAP crypto binding check failed, the connection may be intercepted")
		}
		r := make([]byte, 60)
		copy(r, []byte{0, 12, 0, 56, 0, binding[5], binding[5], 1})
		rand.Read(r[8:40])
		copy(r[40:], mac(r))
		out = append(out, r...)
		e.msk = prfPlus(ipmk, []byte("Session Key Generating Function\x00"), 128)[:64]
	}
	e.ready = true
	return out, nil
}

// prfPlus is PRF+ from [MS-PEAP] 3.1.5.5.2.2.
func prfPlus(key, seed []byte, n int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		h := hmac.New(sha1.New, key)
		h.Write(t)
		h.Write(seed)
		h.Write([]byte{i, 0, 0})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}
