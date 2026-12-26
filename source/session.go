package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	protoIP     = 0x0021
	protoLCP    = 0xc021
	protoEAP    = 0xc227
	protoIPCP   = 0x8021
	maxMTU      = 1400
	confReq     = 1
	confAck     = 2
	confNak     = 3
	confRej     = 4
	termReq     = 5
	termAck     = 6
	protoReject = 8
	echoReq     = 9
	echoRep     = 10
)

type Status struct {
	State  string   `json:"state"` // connecting, connected, retrying, disconnected
	Detail string   `json:"detail,omitempty"`
	IP     string   `json:"ip,omitempty"`
	DNS    []string `json:"dns,omitempty"`
	Log    string   `json:"log,omitempty"`
	Error  string   `json:"error,omitempty"`
	// Things that do not work although the connection is up.
	Warnings []string `json:"warnings,omitempty"`

	Sign *signRequest `json:"sign,omitempty"` // a question from the helper to the agent
}

// ncp is one side of an LCP or IPCP negotiation.
type ncp struct {
	proto       uint16
	id          byte
	opts        map[byte][]byte
	order       []byte
	sent        time.Time
	tries       int
	acked, peer bool
	onPeer      func(opts [][]byte) (code byte, out []byte)
}

type session struct {
	cfg     *Config
	creds   *credentials
	report  func(Status)
	conn    *sstpConn
	lcp     *ncp
	ipcp    *ncp
	eap     *eapPeer
	authed  bool
	mtu     int
	peerIP  netip.Addr
	tun     io.ReadWriteCloser
	undo    func()
	magic   []byte
	rejects byte
	warned  []string

	check <-chan struct{} // the Mac woke up or changed its network
	probe time.Time       // when that was, until the server answers
}

// How long to wait. Shorter in tests.
var (
	setupLimit = time.Minute     // everything except the login
	loginLimit = 3 * time.Minute // the login, which can include an approval on a phone (MFA)
	loginIdle  = 2 * time.Minute // silence during the login
	loginHint  = 8 * time.Second // silence after which the window mentions the phone
	probeLimit = 10 * time.Second
)

// interrupted means that the connection ended during the login, without a clear refusal. That can be a
// server that does not want this login, but also a network that went away.
type interrupted struct{ error }

const maxInterrupted = 5

func (s *session) log(f string, a ...any) { s.report(Status{Log: fmt.Sprintf(f, a...)}) }

func (s *session) warn(f string, a ...any) {
	s.log(f, a...)
	s.warned = append(s.warned, fmt.Sprintf(f, a...))
}

func option(t byte, v []byte) []byte { return append([]byte{t, byte(2 + len(v))}, v...) }

func (s *session) ctrl(proto uint16, code, id byte, body []byte) error {
	return s.conn.data(proto, eapPacket(code, id, body))
}

func (s *session) sendReq(n *ncp) error {
	if n.tries++; n.tries > 10 {
		return errors.New("the server does not answer the PPP negotiation")
	}
	n.id++
	n.sent = time.Now()
	var b []byte
	for _, t := range n.order {
		if v, ok := n.opts[t]; ok {
			b = append(b, option(t, v)...)
		}
	}
	return s.ctrl(n.proto, confReq, n.id, b)
}

func parseOpts(b []byte) ([][]byte, bool) {
	var out [][]byte
	for len(b) > 0 {
		if len(b) < 2 || b[1] < 2 || int(b[1]) > len(b) {
			return nil, false
		}
		out = append(out, b[:b[1]])
		b = b[b[1]:]
	}
	return out, true
}

func (s *session) negotiate(n *ncp, p []byte) error {
	code, id, body := p[0], p[1], p[4:]
	switch code {
	case confReq:
		opts, ok := parseOpts(body)
		if !ok {
			return nil
		}
		rc, out := n.onPeer(opts)
		if rc == confAck {
			out, n.peer = body, true
		}
		return s.ctrl(n.proto, rc, id, out)
	case confAck:
		if id == n.id {
			n.acked = true
		}
	case confNak, confRej:
		if id != n.id {
			return nil
		}
		opts, _ := parseOpts(body)
		for _, o := range opts {
			if _, ours := n.opts[o[0]]; !ours {
				continue
			}
			if code == confRej {
				if n.proto == protoIPCP && o[0] == 3 {
					return errors.New("the server refuses to assign an IP address")
				}
				delete(n.opts, o[0])
			} else if len(o)-2 == len(n.opts[o[0]]) {
				n.opts[o[0]] = append([]byte(nil), o[2:]...)
			}
		}
		return s.sendReq(n)
	}
	return nil
}

func (s *session) lcpPeer(opts [][]byte) (byte, []byte) {
	var rej, nak []byte
	for _, o := range opts {
		switch o[0] {
		case 1: // MRU
			if len(o) == 4 {
				s.mtu = min(maxMTU, max(576, int(binary.BigEndian.Uint16(o[2:]))))
			}
		case 3: // authentication protocol
			if len(o) != 4 || binary.BigEndian.Uint16(o[2:]) != protoEAP {
				s.log("Server asked for another login protocol, asking for EAP")
				nak = append(nak, option(3, []byte{0xc2, 0x27})...)
			}
		case 5: // magic number
		default:
			rej = append(rej, o...)
		}
	}
	if rej != nil {
		return confRej, rej
	}
	if nak != nil {
		return confNak, nak
	}
	return confAck, nil
}

func (s *session) ipcpPeer(opts [][]byte) (byte, []byte) {
	var rej []byte
	for _, o := range opts {
		if o[0] == 3 && len(o) == 6 {
			s.peerIP, _ = netip.AddrFromSlice(o[2:])
		} else {
			rej = append(rej, o...)
		}
	}
	if rej != nil {
		return confRej, rej
	}
	return confAck, nil
}

func (s *session) maybeUp() error {
	if s.tun != nil || !s.ipcp.acked || !s.ipcp.peer {
		return nil
	}
	ip, _ := netip.AddrFromSlice(s.ipcp.opts[3])
	if !ip.IsValid() || ip.IsUnspecified() {
		return errors.New("the server assigned no IP address")
	}
	dns := s.cfg.DNSServers
	if len(dns) == 0 {
		for _, t := range []byte{129, 131} {
			if a, ok := netip.AddrFromSlice(s.ipcp.opts[t]); ok && !a.IsUnspecified() {
				dns = append(dns, a.String())
			}
		}
	}
	tun, name, err := newTun()
	if err != nil {
		return fatalf("cannot create the network interface: %v", err)
	}
	s.tun = tun
	srv, _ := netip.ParseAddrPort(s.conn.c.RemoteAddr().String())
	s.undo, err = setupNet(netSettings{Name: name, IP: ip, Peer: s.peerIP, MTU: s.mtu, Server: srv.Addr(),
		Routes: planRoutes(s.cfg, ip), Exclude: s.cfg.Exclude, Resolvers: planDNS(s.cfg, dns), Proxy: s.cfg.Proxy}, s.log, s.warn)
	if err != nil {
		return fatalf("cannot configure the network: %v", err)
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				return
			}
			if n > 0 && buf[0]>>4 == 4 && s.conn.data(protoIP, buf[:n]) != nil {
				s.conn.c.Close() // ends the session, so that it reconnects
				return
			}
		}
	}()
	s.report(Status{State: "connected", IP: ip.String(), DNS: dns, Detail: "Connected to " + s.cfg.Server, Warnings: s.warned})
	return nil
}

// planDNS says which names go to which servers. The domains for short names come first, because macOS
// tries them in this order.
func planDNS(c *Config, dns []string) []resolver {
	own := map[string][]string{}
	for _, r := range c.DNSRules {
		own[r.Domain] = r.Servers
	}
	var out []resolver
	add := func(domain string, search bool) {
		servers := own[domain]
		if servers == nil {
			servers = dns
		}
		if len(servers) > 0 && !slices.ContainsFunc(out, func(r resolver) bool { return r.Domain == domain }) {
			out = append(out, resolver{DNSRule{domain, servers}, search})
		}
	}
	for _, d := range c.SearchDomains {
		add(d, true)
	}
	for _, d := range c.DNSSuffixes {
		add(d, false)
	}
	for _, r := range c.DNSRules {
		add(r.Domain, false)
	}
	return out
}

// storeCommands writes the DNS and proxy settings in the language of scutil. All values were checked by
// normalize, so they contain no spaces and no line breaks.
func storeCommands(n netSettings) (cmds string, count int) {
	var b strings.Builder
	for i, r := range n.Resolvers {
		fmt.Fprintf(&b, "d.init\nd.add ServerAddresses * %s\nd.add SupplementalMatchDomains * %s\nd.add SearchOrder # %d\n",
			strings.Join(r.Servers, " "), r.Domain, 100000+i)
		if !r.Search {
			b.WriteString("d.add SupplementalMatchDomainsNoSearch # 1\n")
		}
		fmt.Fprintf(&b, "add State:/Network/Service/sstpconnect-dns%d/DNS temporary\n", i)
	}
	count = len(n.Resolvers)
	if n.Proxy != "" {
		b.WriteString("d.init\nd.add SupplementalMatchDomains * \"\"\n")
		if strings.Contains(n.Proxy, "/") {
			fmt.Fprintf(&b, "d.add ProxyAutoConfigEnable # 1\nd.add ProxyAutoConfigURLString %s\n", n.Proxy)
		} else {
			host, port, _ := strings.Cut(n.Proxy, ":")
			for _, p := range []string{"HTTP", "HTTPS"} {
				fmt.Fprintf(&b, "d.add %sEnable # 1\nd.add %sProxy %s\nd.add %sPort # %s\n", p, p, host, p, port)
			}
			b.WriteString("d.add ExcludeSimpleHostnames # 1\nd.add ExceptionsList * *.local 169.254/16\n")
		}
		b.WriteString("add State:/Network/Service/sstpconnect-proxy/Proxies temporary\n")
		count++
	}
	return b.String(), count
}

func planRoutes(c *Config, ip netip.Addr) []string {
	if c.FullTunnel {
		return []string{"0.0.0.0/1", "128.0.0.0/1"}
	}
	var r []string
	for _, x := range c.Routes {
		if x == "0.0.0.0/0" { // the Mac already has a default route, two halves win over it
			r = append(r, "0.0.0.0/1", "128.0.0.0/1")
		} else {
			r = append(r, x)
		}
	}
	if c.ClassRoute { // Windows does this unless DisableClassBasedDefaultRoute is true
		bits := 24
		if a := ip.As4()[0]; a < 128 {
			bits = 8
		} else if a < 192 {
			bits = 16
		}
		p, _ := ip.Prefix(bits)
		r = append(r, p.String())
	}
	return clean(r, func(s string) string { return s })
}

func (s *session) frame(b []byte) error {
	if len(b) >= 2 && b[0] == 0xff && b[1] == 3 {
		b = b[2:]
	}
	if len(b) < 2 {
		return nil
	}
	proto := binary.BigEndian.Uint16(b)
	b = b[2:]
	if proto == protoIP {
		if s.tun != nil && len(b) >= 20 {
			s.tun.Write(b)
		}
		return nil
	}
	if len(b) < 4 {
		return nil
	}
	if n := int(binary.BigEndian.Uint16(b[2:])); n >= 4 && n <= len(b) {
		b = b[:n]
	}
	switch proto {
	case protoLCP:
		switch b[0] {
		case termReq:
			s.ctrl(protoLCP, termAck, b[1], nil)
			if !s.authed {
				return interrupted{errors.New("the server ended the login")}
			}
			return errors.New("the server ended the connection")
		case echoReq:
			if len(b) >= 8 {
				r := append([]byte(nil), b[4:]...)
				copy(r, s.magic)
				return s.ctrl(protoLCP, echoRep, b[1], r)
			}
			return nil
		case protoReject:
			if len(b) >= 6 && binary.BigEndian.Uint16(b[4:]) == protoIPCP {
				return errors.New("the server does not offer IPv4")
			}
			return nil
		}
		return s.negotiate(s.lcp, b)
	case protoEAP:
		if s.authed {
			return nil
		}
		r, done, err := s.eap.handle(b)
		if err != nil {
			return err
		}
		if done {
			s.authed = true
			s.log("Login accepted")
			if err := s.conn.connected(s.eap.msk); err != nil {
				return err
			}
			return s.sendReq(s.ipcp)
		}
		if r != nil {
			return s.conn.data(protoEAP, r)
		}
	case protoIPCP:
		if !s.authed {
			return nil
		}
		if err := s.negotiate(s.ipcp, b); err != nil {
			return err
		}
		return s.maybeUp()
	default:
		s.rejects++ // not the id of our LCP request, its answer may still be on the way
		body := append(binary.BigEndian.AppendUint16(nil, proto), b...)
		return s.ctrl(protoLCP, protoReject, s.rejects, body)
	}
	return nil
}

func statusText(b []byte) string {
	if len(b) >= 16 { // type count | attr header | reserved, attribute id | status
		code := binary.BigEndian.Uint32(b[12:])
		names := map[uint32]string{4: "value not supported", 5: "unaccepted frame", 6: "retry count exceeded",
			7: "invalid frame", 8: "negotiation timeout", 9: "attribute not supported in message",
			10: "required attribute missing", 11: "status info not supported"}
		if n := names[code]; n != "" {
			return " (" + n + ")"
		}
		return fmt.Sprintf(" (status %d)", code)
	}
	return ""
}

// start prepares the PPP state.
func (s *session) start() {
	s.mtu = maxMTU
	s.magic = []byte{0x5a, 0x17, byte(time.Now().UnixNano()), 0x33}
	s.lcp = &ncp{proto: protoLCP, opts: map[byte][]byte{1: {maxMTU >> 8, maxMTU & 0xff}, 5: s.magic}, order: []byte{1, 5}, onPeer: s.lcpPeer}
	z := func() []byte { return make([]byte, 4) }
	s.ipcp = &ncp{proto: protoIPCP, opts: map[byte][]byte{3: z(), 129: z(), 131: z()}, order: []byte{3, 129, 131}, onPeer: s.ipcpPeer}
	s.eap = newEAPPeer(s.cfg, s.creds, s.log)
}

func (s *session) run(ctx context.Context) (wasUp bool, err error) {
	s.report(Status{State: "connecting", Detail: "Connecting to " + s.cfg.Server})
	if s.conn, err = dialSSTP(ctx, s.cfg, s.creds, s.log); err != nil {
		return false, err
	}
	s.start()
	type packet struct {
		ctl bool
		b   []byte
		err error
	}
	in, stop := make(chan packet, 64), make(chan struct{})
	defer func() {
		close(stop)
		if s.undo != nil {
			s.undo()
		}
		if s.tun != nil {
			s.tun.Close()
		}
		s.eap.close()
		s.conn.c.Close()
	}()
	go func() {
		for {
			ctl, b, err := s.conn.read()
			select {
			case in <- packet{ctl, b, err}:
			case <-stop:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	phase, lastRx, echoed, acked, hinted := time.Now(), time.Now(), false, false, false
	for {
		select {
		case <-ctx.Done():
			s.conn.control(msgDisconnect, []byte{0, 2, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0})
			return s.tun != nil, nil
		case <-s.check: // is the connection still there?
			if s.probe.IsZero() {
				s.probe = time.Now()
			}
			if s.authed {
				if err := s.conn.control(msgEchoRequest); err != nil {
					return s.tun != nil, err
				}
			}
		case <-tick.C:
			idle, login := time.Since(lastRx), acked && !s.authed
			switch took := time.Since(phase); {
			case login && (idle > loginIdle || took > loginLimit):
				return false, errors.New("the login took too long")
			case !login && s.tun == nil && took > setupLimit:
				return false, errors.New("the connection setup took too long")
			case login && idle > loginHint && s.eap.last != nil && !hinted:
				hinted = true
				s.report(Status{State: "connecting", Detail: "Waiting for the login server. If you use a second factor, approve the login now"})
			}
			if !s.probe.IsZero() {
				limit := probeLimit
				if login { // the server can be waiting for somebody
					limit *= 3
				}
				if time.Since(s.probe) > limit {
					return s.tun != nil, errors.New("the connection did not survive sleep or a change of the network")
				}
			}
			for _, n := range []*ncp{s.lcp, s.ipcp} {
				if n.tries > 0 && !n.acked && time.Since(n.sent) > 3*time.Second {
					if err := s.sendReq(n); err != nil {
						return s.tun != nil, err
					}
				}
			}
			if !s.authed {
				continue
			}
			if idle > 50*time.Second {
				return s.tun != nil, errors.New("the server no longer answers")
			} else if idle > 30*time.Second && !echoed {
				echoed = true
				if err := s.conn.control(msgEchoRequest); err != nil {
					return s.tun != nil, err
				}
			}
		case p := <-in:
			if p.err != nil {
				if !s.authed && acked {
					return false, interrupted{errors.New("the server closed the connection during login")}
				}
				return s.tun != nil, fmt.Errorf("connection lost: %w", p.err)
			}
			lastRx, echoed = time.Now(), false
			if !s.authed || p.ctl && len(p.b) >= 2 && binary.BigEndian.Uint16(p.b) == msgEchoResponse {
				s.probe = time.Time{} // other packets can be from before the sleep
			}
			if !p.ctl {
				before := s.authed
				if err = s.frame(p.b); s.authed != before {
					phase = time.Now()
				}
			} else if len(p.b) >= 4 {
				switch binary.BigEndian.Uint16(p.b) {
				case msgConnectAck:
					if acked {
						break
					}
					acked, phase = true, time.Now()
					if err = s.conn.parseAck(p.b); err == nil {
						s.log("SSTP connected, logging in as %s", s.creds.identity)
						err = s.sendReq(s.lcp)
					}
				case msgConnectNak:
					err = errors.New("the server refused the SSTP call" + statusText(p.b))
				case msgAbort:
					err = errors.New("the server aborted the connection" + statusText(p.b))
				case msgDisconnect:
					s.conn.control(msgDisconnectAck)
					err = errors.New("the server disconnected" + statusText(p.b))
				case msgEchoRequest:
					err = s.conn.control(msgEchoResponse)
				}
			}
			if err != nil {
				return s.tun != nil, err
			}
		}
	}
}

// runVPN connects and reconnects. It only retries once a connection has worked, so that a
// wrong password or certificate cannot lock an account.
func runVPN(ctx context.Context, cfg *Config, sign signFunc, check <-chan struct{}, report func(Status)) {
	fail := func(err error) { report(Status{State: "disconnected", Error: err.Error()}) }
	if err := cfg.normalize(); err != nil {
		fail(err)
		return
	}
	creds, err := loadCredentials(cfg, sign)
	if err != nil {
		fail(err)
		return
	}
	cleanStaleDNS()
	worked, delay, cut := false, retryDelay, 0
	for {
		s := &session{cfg: cfg, creds: creds, report: report, check: check}
		up, err := s.run(ctx)
		if ctx.Err() != nil {
			report(Status{State: "disconnected"})
			return
		}
		if up {
			worked, delay, cut = true, retryDelay, 0
		}
		var fe fatalError
		var in interrupted
		if errors.As(err, &in) {
			cut++
		} else {
			cut = 0
		}
		if !worked || errors.As(err, &fe) || cut > maxInterrupted {
			fail(err)
			return
		}
		report(Status{State: "retrying", Error: err.Error(), Detail: "Connection lost, trying again"})
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
		case <-check: // the network is back, so do not wait any longer
			delay = retryDelay
			select {
			case <-time.After(delay):
			case <-ctx.Done():
			}
		}
		timer.Stop()
		if ctx.Err() != nil {
			report(Status{State: "disconnected"})
			return
		}
		delay = min(delay*2, time.Minute)
	}
}

const retryDelay = 2 * time.Second

// The system parts, replaced in tests that run without administrator rights.
var (
	newTun   = openTun
	setupNet = configure
)

type netSettings struct {
	Name      string
	IP, Peer  netip.Addr
	MTU       int
	Server    netip.Addr
	Routes    []string
	Exclude   []string
	Resolvers []resolver
	Proxy     string // name:port or the address of a PAC file
}

// resolver is a DNS rule of the running connection. With Search, macOS also tries short names in it.
type resolver struct {
	DNSRule
	Search bool
}

func covers(routes []string, a netip.Addr) bool {
	for _, r := range routes {
		if p, err := netip.ParsePrefix(r); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}
