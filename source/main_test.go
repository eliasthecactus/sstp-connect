package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const profile = `<VPNProfile><RememberCredentials>true</RememberCredentials><AlwaysOn>true</AlwaysOn>
<DnsSuffix>corp.test</DnsSuffix><TrustedNetworkDetection>corp.test</TrustedNetworkDetection>
<NativeProfile><Servers>vpn1.corp.test;VPN One</Servers><RoutingPolicyType>SplitTunnel</RoutingPolicyType><NativeProtocolType>Automatic</NativeProtocolType>
<Authentication><UserMethod>Eap</UserMethod><Eap><Configuration>
<EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig"><EapMethod><Type xmlns="http://www.microsoft.com/provisioning/EapCommon">25</Type><VendorId>0</VendorId></EapMethod>
<Config><Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>25</Type><EapType><ServerValidation><DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation><ServerNames>nps1.corp.test;nps2.corp.test</ServerNames><TrustedRootCA>00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00 11 22 33 </TrustedRootCA></ServerValidation>
<Eap><Type>INNER</Type><EapType><ServerValidation><ServerNames>nps1.corp.test</ServerNames></ServerValidation></EapType></Eap></EapType></Eap></Config></EapHostConfig>
</Configuration></Eap></Authentication><DisableClassBasedDefaultRoute>true</DisableClassBasedDefaultRoute></NativeProfile>
<Route><Address>10.0.0.0</Address><PrefixSize>8</PrefixSize></Route><Route><Address>10.9.9.9</Address><PrefixSize>32</PrefixSize><ExclusionRoute>true</ExclusionRoute></Route>
<DomainNameInformation><DomainName>.corp.test</DomainName><DnsServers>10.0.0.53,10.0.0.54</DnsServers></DomainNameInformation></VPNProfile>`

func TestImport(t *testing.T) {
	p := strings.Replace(profile, "INNER", "13", 1)
	utf16 := []byte{0xff, 0xfe}
	for _, b := range []byte(p) {
		utf16 = append(utf16, b, 0)
	}
	eap, _ := between(p, "EapHostConfig")
	for name, x := range map[string]string{"plain": p, "bom": "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-16\"?>" + p, "syncml": "<Data>" + html.EscapeString(p) + "</Data>", "utf16": string(utf16)} {
		var c Config
		if _, err := importXML([]byte(x), &c); err != nil {
			t.Fatal(name, err)
		}
		j, _ := json.Marshal(c)
		want := `{"server":"vpn1.corp.test","method":"peap-tls","username":"","serverNames":["nps1.corp.test","nps2.corp.test"],"rootThumbprints":["00112233445566778899aabbccddeeff00112233"],"routes":["10.0.0.0/8"],"exclude":["10.9.9.9/32"],"fullTunnel":false,"classRoute":false,"dnsServers":["10.0.0.53","10.0.0.54"],"dnsSuffixes":["corp.test"],"dnsRules":[],"searchDomains":["corp.test"],"proxy":"","requireBinding":false,"autoConnect":false,"identity":"","savePassword":false,"ca":null,"caName":""}`
		if string(j) != want {
			t.Fatalf("%s\n%s", name, j)
		}
	}
	c := Config{Server: "keep.test"}
	if _, err := importXML([]byte(strings.Replace(eap, ">13<", ">26<", 1)), &c); err != nil || c.Method != MethodPEAPMSCHAP || c.Server != "keep.test" {
		t.Fatal(err, c)
	}
	x := strings.Replace(strings.Replace(p, "10.0.0.53,", "10.0.0.53, fd00::53,", 1), "<Route>", "<Route><Address>fd00::</Address><PrefixSize>8</PrefixSize></Route><Route>", 1)
	c = Config{}
	notes, err := importXML([]byte(x), &c)
	if err != nil || strings.Join(c.DNSServers, " ") != "10.0.0.53 10.0.0.54" || strings.Join(c.Routes, " ") != "10.0.0.0/8" ||
		strings.Join(notes, " ") != "IPv6 route fd00:: was skipped. IPv6 DNS server fd00::53 was skipped." {
		t.Fatal(err, c, notes)
	}
	if _, err := importXML([]byte("<VPNProfile><DeviceTunnel>true</DeviceTunnel></VPNProfile>"), &c); err == nil {
		t.Fatal("device tunnel accepted")
	}
}

func TestImportCommand(t *testing.T) {
	dir := t.TempDir()
	xml, ca := filepath.Join(dir, "profile.xml"), filepath.Join(dir, "ca.pem")
	os.WriteFile(xml, []byte(strings.Replace(profile, "INNER", "13", 1)), 0o600)
	os.WriteFile(ca, newCA(t, "Corp Root CA").pem(), 0o600)
	var out, hints bytes.Buffer
	if err := runImport(xml, ca, &out, &hints); err != nil || hints.Len() > 0 {
		t.Fatal(err, hints.String())
	}
	var c Config
	if err := json.Unmarshal(out.Bytes(), &c); err != nil || c.Server != "vpn1.corp.test" || c.CAName != "Corp Root CA" || c.normalize() != nil {
		t.Fatal(err, out.String())
	}
	if err := runImport(xml, xml, &out, &hints); err == nil || !strings.Contains(err.Error(), "is not a certificate") {
		t.Error(err)
	}
}

func TestImportDetails(t *testing.T) {
	p := strings.Replace(profile, "INNER", "13", 1)
	read := func(x string) (Config, string) {
		t.Helper()
		var c Config
		notes, err := importXML([]byte(x), &c)
		if err != nil {
			t.Fatal(err)
		}
		return c, strings.Join(notes, " ")
	}
	proxy := func(s string) string {
		return strings.Replace(p, "</VPNProfile>", "<Proxy>"+s+"</Proxy></VPNProfile>", 1)
	}
	if c, notes := read(proxy("<Manual><Server>proxy.corp.test:8080</Server></Manual>")); c.Proxy != "proxy.corp.test:8080" || c.Server != "vpn1.corp.test" || notes != "" {
		t.Error(c.Proxy, c.Server, notes)
	}
	if c, notes := read(proxy("<AutoConfigUrl>http://pac.corp.test/proxy.pac?a=1</AutoConfigUrl>")); c.Proxy != "http://pac.corp.test/proxy.pac?a=1" || notes != "" {
		t.Error(c.Proxy, notes)
	}
	// One wrong value: everything else is still there.
	if c, notes := read(proxy("<Manual><Server>a proxy</Server></Manual>")); c.Server != "vpn1.corp.test" || c.Method != MethodPEAPTLS || !strings.Contains(notes, "not a valid proxy") {
		t.Error(c, notes)
	}
	if c, notes := read(strings.Replace(p, "<TrustedRootCA>", "<TrustedRootCA>\u200e", 1)); notes != "" || strings.Join(c.RootThumbprints, "") != "00112233445566778899aabbccddeeff00112233" {
		t.Error("invisible character: ", c.RootThumbprints, notes)
	}
	for v, want := range map[string]bool{"true": true, "false": false} {
		if c, _ := read(strings.Replace(p, "<Eap><Type>13", "<RequireCryptoBinding>"+v+"</RequireCryptoBinding><Eap><Type>13", 1)); c.RequireBinding != want {
			t.Error("RequireCryptoBinding", v)
		}
	}
}

func TestSplitNames(t *testing.T) {
	for in, want := range map[string]string{
		`a.test,b.test; c.test`:  `a.test|b.test| c.test`,
		`nps\d{1,2}\.corp\.test`: `nps\d{1,2}\.corp\.test`,
		`nps[1,2].test,x.test`:   `nps[1,2].test|x.test`,
		`a\(b,c`:                 `a\(b|c`,
		``:                       ``,
	} {
		if got := strings.Join(splitNames([]string{in}), "|"); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	c := Config{Server: "a.b", Method: MethodTLS, ServerNames: []string{`nps\d{1,2}\.corp\.test, x.test`}}
	if err := c.normalize(); err != nil || len(c.ServerNames) != 2 || !nameMatches(c.ServerNames[0], "nps12.corp.test") {
		t.Error(err, c.ServerNames)
	}
}

// Rules for domains with other DNS servers, like in the NRPT of Windows.
func TestImportDNSRules(t *testing.T) {
	rule := func(domain, servers string) string {
		return "<DomainNameInformation><DomainName>" + domain + "</DomainName><DnsServers>" + servers + "</DnsServers></DomainNameInformation>"
	}
	head, _, _ := strings.Cut(strings.Replace(profile, "INNER", "13", 1), "<DomainNameInformation>")
	for name, x := range map[string]struct {
		rules, suffixes, servers, own string
		notes                         int
	}{
		"same servers":  {rule(".corp.test", "10.0.0.53") + rule(".lab.test", "10.0.0.53"), "corp.test lab.test", "10.0.0.53", "", 0},
		"other servers": {rule(".corp.test", "10.0.0.53") + rule(".Lab.corp.test", "10.9.0.53, 10.9.0.54"), "", "", "corp.test=10.0.0.53 lab.corp.test=10.9.0.53,10.9.0.54", 0},
		"twice":         {rule(".corp.test", "10.0.0.53") + rule("corp.test", "10.0.0.53") + rule("lab.test", "10.9.0.53"), "", "", "corp.test=10.0.0.53 lab.test=10.9.0.53", 0},
		"all names":     {rule(".", "10.0.0.53") + rule(".lab.test", "10.9.0.53"), "corp.test", "10.0.0.53", "lab.test=10.9.0.53", 1},
		"exception":     {rule(".corp.test", "10.0.0.53") + rule("vpn.corp.test", ""), "corp.test", "10.0.0.53", "", 1},
	} {
		c := Config{DNSRules: []DNSRule{{"old.test", []string{"10.1.1.1"}}}}
		notes, err := importXML([]byte(head+x.rules+"</VPNProfile>"), &c)
		var own []string
		for _, r := range c.DNSRules {
			own = append(own, r.Domain+"="+strings.Join(r.Servers, ","))
		}
		if err != nil || len(notes) != x.notes || strings.Join(c.DNSSuffixes, " ") != x.suffixes || strings.Join(c.DNSServers, " ") != x.servers || strings.Join(own, " ") != x.own {
			t.Errorf("%s: %v %v\nsuffixes %v, servers %v, rules %v", name, err, notes, c.DNSSuffixes, c.DNSServers, own)
		}
	}
}

func TestRejectsUnsafeInput(t *testing.T) {
	for _, f := range []func(*Config){
		func(c *Config) { c.DNSSuffixes = []string{"../../etc/x"} },
		func(c *Config) { c.Routes = []string{"-foo"} },
		func(c *Config) { c.DNSServers = []string{"1.1.1.1\nx"} },
		func(c *Config) { c.Server = "a b" },
		func(c *Config) { c.DNSRules = []DNSRule{{"../../etc/x", []string{"10.0.0.1"}}} },
		func(c *Config) { c.DNSRules = []DNSRule{{"a.test", []string{"1.1.1.1\nx"}}} },
		func(c *Config) { c.DNSRules = []DNSRule{{"a.test", nil}} },
		func(c *Config) { c.DNSRules = []DNSRule{{"", []string{"10.0.0.1"}}} },
		func(c *Config) { c.SearchDomains = []string{"a.test\nremove State:/x"} },
		func(c *Config) { c.Proxy = "proxy.test:80\nremove State:/x" },
		func(c *Config) { c.Proxy = "http://a.test/x.pac\nremove State:/x" },
		func(c *Config) { c.Proxy = "http://a.test/x.pac \"y\"" },
		func(c *Config) { c.Proxy = "proxy.test" },
	} {
		c := Config{Server: "a.b", Method: MethodTLS}
		f(&c)
		if c.normalize() == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}

// Vectors: RFC 2759 section 9.2 and RFC 3079 section 3.5.3.
func TestMSCHAP(t *testing.T) {
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	a, p := h("5B5D7C7D7B3F2F3E3C2C602132262628"), h("21402324255E262A28295F2B3A337C7E")
	nt := ntResponse(a, p, "User", "clientPass")
	if !bytes.Equal(nt, h("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")) {
		t.Fatalf("%x", nt)
	}
	if r := authenticatorResponse(a, p, nt, "User", "clientPass"); r != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Fatal(r)
	}
	m := mschapPeer{pass: "clientPass", ntResp: nt}
	if k := m.keys(); !bytes.Equal(k[16:], h("8B7CDC149B993A1BA118CB153F56DCCB")) {
		t.Fatalf("%x", k)
	}
}

// Success packets sent too early must not count as a login.
func TestEarlySuccess(t *testing.T) {
	e := newEAPPeer(&Config{Method: MethodTLS}, &credentials{}, t.Logf)
	if _, done, err := e.handle([]byte{3, 1, 0, 4}); done || err == nil {
		t.Fatal("accepted")
	}
}
