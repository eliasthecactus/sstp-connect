package main

import (
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	MethodTLS        = "tls"
	MethodPEAPTLS    = "peap-tls"
	MethodPEAPMSCHAP = "peap-mschapv2"
)

// DNSRule sends the names of one domain to their own DNS servers, like a rule in the NRPT of Windows.
type DNSRule struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}

type Config struct {
	Server          string    `json:"server"`
	Method          string    `json:"method"`
	Username        string    `json:"username"`
	ServerNames     []string  `json:"serverNames"`
	RootThumbprints []string  `json:"rootThumbprints"`
	Routes          []string  `json:"routes"`
	Exclude         []string  `json:"exclude"`
	FullTunnel      bool      `json:"fullTunnel"`
	ClassRoute      bool      `json:"classRoute"`
	DNSServers      []string  `json:"dnsServers"`
	DNSSuffixes     []string  `json:"dnsSuffixes"`
	DNSRules        []DNSRule `json:"dnsRules"`       // domains with other servers than DNSServers
	SearchDomains   []string  `json:"searchDomains"`  // are added to short names
	Proxy           string    `json:"proxy"`          // for the Mac while connected: name:port or a PAC file
	RequireBinding  bool      `json:"requireBinding"` // refuse PEAP servers without crypto binding
	AutoConnect     bool      `json:"autoConnect"`    // only used by the app
	Identity        string    `json:"identity"`       // fingerprint of the certificate in the Keychain, only used by the app
	SavePassword    bool      `json:"savePassword"`
	CA              []byte    `json:"ca"`
	CAName          string    `json:"caName"`

	// Never saved to disk. The certificate is either a .p12 file (command line) or a chain
	// whose private key stays in the Keychain (app).
	Certs       [][]byte `json:"certs,omitempty"`
	P12         []byte   `json:"p12,omitempty"`
	P12Password string   `json:"p12Password,omitempty"`
	Password    string   `json:"password,omitempty"`

	// The HTTPS proxy on the way to the VPN server, name:port. Only on Linux, where the helper cannot
	// see the settings of the user. Never saved.
	Via string `json:"via,omitempty"`
}

// defaultConfig are the settings before anything is imported or changed.
func defaultConfig() Config {
	return Config{Method: MethodPEAPTLS, ClassRoute: true, RequireBinding: true}
}

var domainRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)*$`)
var hostRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
var proxyRe = regexp.MustCompile(`^[A-Za-z0-9.-]+:[0-9]{1,5}$`)
var pacRe = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9._~/?=&%+,;:@-]*$`)

// tidy removes what nobody sees, but what comes along when text is copied, for example out of the
// certificate window of Windows.
func tidy(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, s))
}

// splitNames separates names at commas and semicolons, but not inside the brackets of a regular
// expression such as nps\d{1,2}.
func splitNames(in []string) []string {
	var out []string
	for _, s := range in {
		depth, start, escaped := 0, 0, false
		for i, r := range s {
			switch {
			case escaped:
				escaped = false
			case r == '\\':
				escaped = true
			case strings.ContainsRune("([{", r):
				depth++
			case strings.ContainsRune(")]}", r):
				depth--
			case (r == ',' || r == ';') && depth <= 0:
				out = append(out, s[start:i])
				start = i + 1
			}
		}
		out = append(out, s[start:])
	}
	return out
}

func clean(in []string, f func(string) string) []string {
	out, seen := []string{}, map[string]bool{}
	for _, s := range in {
		if s = f(tidy(s)); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// addRule adds servers for a domain. Profiles often have two rules for one domain, with and without
// a dot in front.
func addRule(rules []DNSRule, domain string, servers []string) []DNSRule {
	for i := range rules {
		if rules[i].Domain == domain {
			rules[i].Servers = clean(append(rules[i].Servers, servers...), strings.TrimSpace)
			return rules
		}
	}
	return append(rules, DNSRule{domain, clean(servers, strings.TrimSpace)})
}

// normalize validates everything that later reaches commands or file names.
func (c *Config) normalize() error {
	c.Server = strings.TrimSuffix(strings.TrimPrefix(tidy(c.Server), "https://"), "/")
	if !hostRe.MatchString(c.Server) {
		return errors.New("enter a valid VPN server name")
	}
	switch c.Method {
	case MethodTLS, MethodPEAPTLS, MethodPEAPMSCHAP:
	default:
		return errors.New("choose a login type")
	}
	same := func(s string) string { return s }
	lower := func(s string) string { return strings.Trim(strings.ToLower(s), ".") }
	c.ServerNames = clean(splitNames(c.ServerNames), same)
	c.RootThumbprints = clean(c.RootThumbprints, func(s string) string {
		return strings.ToLower(strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) || r == ':' || r == '-' {
				return -1
			}
			return r
		}, s))
	})
	for _, t := range c.RootThumbprints {
		if b, err := hex.DecodeString(t); err != nil || len(b) != 20 {
			return fmt.Errorf("%q is not a SHA-1 thumbprint", t)
		}
	}
	c.DNSSuffixes = clean(c.DNSSuffixes, lower)
	c.SearchDomains = clean(c.SearchDomains, lower)
	c.DNSServers = clean(c.DNSServers, same)
	rules := []DNSRule{}
	for _, r := range c.DNSRules {
		d, servers := lower(tidy(r.Domain)), clean(r.Servers, same)
		switch {
		case d == "" && len(servers) == 0: // an empty line in the window
			continue
		case d == "":
			return fmt.Errorf("enter the domain for the DNS server %s", servers[0])
		case len(servers) == 0:
			return fmt.Errorf("enter a DNS server for the domain %s", d)
		}
		rules = addRule(rules, d, servers)
	}
	c.DNSRules = rules
	domains, servers := slices.Concat(c.DNSSuffixes, c.SearchDomains), slices.Clone(c.DNSServers)
	for _, r := range rules {
		domains, servers = append(domains, r.Domain), append(servers, r.Servers...)
	}
	for _, s := range domains {
		if !domainRe.MatchString(s) {
			return fmt.Errorf("%q is not a valid domain", s)
		}
	}
	for _, s := range servers {
		if a, err := netip.ParseAddr(s); err != nil || !a.Is4() {
			return fmt.Errorf("%q is not a valid IPv4 DNS server", s)
		}
	}
	c.DNSSuffixes = slices.DeleteFunc(c.DNSSuffixes, func(s string) bool { // its own rule wins
		return slices.ContainsFunc(rules, func(r DNSRule) bool { return r.Domain == s })
	})
	for _, l := range []*[]string{&c.Routes, &c.Exclude} {
		*l = clean(*l, same)
		for i, r := range *l {
			if !strings.Contains(r, "/") {
				r += "/32"
			}
			p, err := netip.ParsePrefix(r)
			if err != nil || !p.Addr().Is4() {
				return fmt.Errorf("%q is not a valid IPv4 route, use for example 10.0.0.0/8", (*l)[i])
			}
			(*l)[i] = p.Masked().String()
		}
	}
	if c.Via != "" && !proxyRe.MatchString(c.Via) {
		return fmt.Errorf("%q is not a valid proxy", c.Via)
	}
	c.Proxy = tidy(c.Proxy)
	if short := strings.TrimSuffix(strings.TrimPrefix(c.Proxy, "http://"), "/"); proxyRe.MatchString(short) {
		c.Proxy = short
	} else if c.Proxy != "" && !pacRe.MatchString(c.Proxy) {
		return fmt.Errorf("%q is not a valid proxy, use for example proxy.example.com:8080 or the address of a PAC file", c.Proxy)
	}
	return nil
}

type node struct {
	name string
	text string
	kids []*node
}

func parseXML(s string) (*node, error) {
	d := xml.NewDecoder(strings.NewReader(s))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	root := &node{}
	stack := []*node{root}
	for {
		t, err := d.Token()
		if err == io.EOF {
			return root, nil
		}
		if err != nil {
			return nil, err
		}
		top := stack[len(stack)-1]
		switch t := t.(type) {
		case xml.StartElement:
			n := &node{name: t.Name.Local}
			top.kids = append(top.kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			top.text += string(t)
		}
	}
}

func (n *node) all(name string) []*node {
	var out []*node
	for _, k := range n.kids {
		if strings.EqualFold(k.name, name) {
			out = append(out, k)
		}
		out = append(out, k.all(name)...)
	}
	return out
}

func (n *node) get(name string) string {
	if a := n.all(name); len(a) > 0 {
		return strings.TrimSpace(a[0].text)
	}
	return ""
}

func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ',' })
}

func between(s, tag string) (string, bool) {
	i, j := strings.Index(s, "<"+tag), strings.LastIndex(s, "</"+tag+">")
	if i < 0 || j < i {
		return "", false
	}
	return s[i : j+len(tag)+3], true
}

// importXML reads a ProfileXML as used by Intune (custom OMA-URI), or only the EAP XML of an Intune VPN profile.
func importXML(b []byte, c *Config) (notes []string, err error) {
	s := string(b)
	if len(b) > 2 && (b[0] == 0xff && b[1] == 0xfe) { // UTF-16 LE, common on Windows
		r := make([]rune, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			r = append(r, rune(b[i])|rune(b[i+1])<<8)
		}
		s = string(r)
	}
	var part string
	var ok, full bool
	for range 3 { // the XML can be escaped inside SyncML
		if part, ok = between(s, "VPNProfile"); ok {
			full = true
			break
		}
		if part, ok = between(s, "EapHostConfig"); ok {
			break
		}
		s = html.UnescapeString(s)
	}
	if !ok {
		return nil, errors.New("this file contains neither a VPNProfile nor an EapHostConfig")
	}
	root, err := parseXML(part)
	if err != nil {
		return nil, fmt.Errorf("the XML is damaged: %w", err)
	}
	if full {
		if strings.EqualFold(root.get("DeviceTunnel"), "true") {
			return nil, errors.New("this is the device tunnel profile (IKEv2, Windows only). Use the user tunnel profile")
		}
		if v := split(root.get("Servers")); len(v) > 0 {
			c.Server = strings.TrimSpace(v[0])
		}
		if p := root.get("NativeProtocolType"); strings.EqualFold(p, "IKEv2") {
			notes = append(notes, "The profile says IKEv2. This tool connects with SSTP on port 443, so the server must allow that too.")
		}
		c.FullTunnel = strings.EqualFold(root.get("RoutingPolicyType"), "ForceTunnel")
		c.ClassRoute = !strings.EqualFold(root.get("DisableClassBasedDefaultRoute"), "true")
		c.Routes, c.Exclude, c.DNSSuffixes, c.DNSServers, c.DNSRules, c.SearchDomains, c.Proxy = nil, nil, nil, nil, nil, nil, ""
		for _, r := range root.all("Route") {
			addr := r.get("Address")
			if strings.Contains(addr, ":") {
				notes = append(notes, "IPv6 route "+addr+" was skipped.")
				continue
			}
			p := addr + "/" + r.get("PrefixSize")
			if strings.EqualFold(r.get("ExclusionRoute"), "true") {
				c.Exclude = append(c.Exclude, p)
			} else {
				c.Routes = append(c.Routes, p)
			}
		}
		c.DNSSuffixes = append(c.DNSSuffixes, split(root.get("DnsSuffix"))...)
		c.SearchDomains = split(root.get("DnsSuffix"))
		for _, p := range root.all("Proxy") {
			if c.Proxy = p.get("AutoConfigUrl"); c.Proxy == "" {
				c.Proxy = p.get("Server")
			}
		}
		var rules []DNSRule
		for _, d := range root.all("DomainNameInformation") {
			if d.get("WebProxyServers") != "" {
				notes = append(notes, "The proxy only for "+d.get("DomainName")+" was skipped.")
			}
			var srv []string
			v6 := false
			for _, a := range split(d.get("DnsServers")) {
				if strings.Contains(a, ":") {
					v6 = true
					notes = append(notes, "IPv6 DNS server "+strings.TrimSpace(a)+" was skipped.")
				} else {
					srv = append(srv, a)
				}
			}
			if len(srv) == 0 && !v6 {
				notes = append(notes, "DNS exception for "+d.get("DomainName")+" was skipped.")
				continue
			}
			if dn := strings.ToLower(strings.Trim(strings.TrimSpace(d.get("DomainName")), ".")); dn != "" {
				rules = addRule(rules, dn, srv)
			} else {
				c.DNSServers = clean(append(c.DNSServers, srv...), strings.TrimSpace)
				notes = append(notes, "The DNS rule for all names is only used for the internal domains.")
			}
		}
		// Usually all domains have the same servers. Only the others need a rule of their own.
		if c.DNSServers == nil {
			same := true
			var first []string
			for _, r := range rules {
				if len(r.Servers) > 0 {
					if first == nil {
						first = r.Servers
					}
					same = same && slices.Equal(r.Servers, first)
				}
			}
			if same {
				c.DNSServers = first
			}
		}
		for _, r := range rules {
			if len(r.Servers) == 0 || slices.Equal(r.Servers, c.DNSServers) {
				c.DNSSuffixes = append(c.DNSSuffixes, r.Domain)
			} else {
				c.DNSRules = append(c.DNSRules, r)
			}
		}
	}
	eaps := root.all("EapHostConfig")
	if len(eaps) == 0 {
		notes = append(notes, "The profile has no EAP settings, choose the login type by hand.")
	} else {
		eap := eaps[0]
		var types []string
		for _, t := range eap.all("Type") {
			types = append(types, strings.TrimSpace(t.text))
		}
		inner := ""
		if len(types) > 0 {
			for _, t := range types[1:] {
				if t == "13" || t == "26" {
					inner = t
				}
			}
			switch {
			case types[0] == "13":
				c.Method = MethodTLS
			case types[0] == "25" && inner == "13":
				c.Method = MethodPEAPTLS
			case types[0] == "25" && inner == "26":
				c.Method = MethodPEAPMSCHAP
			default:
				notes = append(notes, "Unknown login type in the profile ("+strings.Join(types, ", ")+"), choose it by hand.")
			}
		}
		c.ServerNames, c.RootThumbprints = nil, nil
		for _, n := range eap.all("ServerNames") {
			c.ServerNames = append(c.ServerNames, strings.Split(n.text, ";")...)
		}
		for _, n := range eap.all("TrustedRootCA") {
			c.RootThumbprints = append(c.RootThumbprints, n.text)
		}
		if v := eap.get("RequireCryptoBinding"); v != "" {
			c.RequireBinding = strings.EqualFold(v, "true")
		}
	}
	if c.Server != "" && c.Method != "" {
		if err := c.normalize(); err != nil { // one wrong value must not lose all the others
			notes = append(notes, "Please correct this before you connect: "+err.Error()+".")
		}
	}
	return notes, nil
}
