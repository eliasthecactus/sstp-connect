package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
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
		want := `{"server":"vpn1.corp.test","method":"peap-tls","username":"","serverNames":["nps1.corp.test","nps2.corp.test"],"rootThumbprints":["00112233445566778899aabbccddeeff00112233"],"routes":["10.0.0.0/8"],"exclude":["10.9.9.9/32"],"fullTunnel":false,"classRoute":false,"dnsServers":["10.0.0.53","10.0.0.54"],"dnsSuffixes":["corp.test"],"p12":null,"p12Name":"","ca":null,"caName":""}`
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

func TestRejectsUnsafeInput(t *testing.T) {
	for _, f := range []func(*Config){
		func(c *Config) { c.DNSSuffixes = []string{"../../etc/x"} },
		func(c *Config) { c.Routes = []string{"-foo"} },
		func(c *Config) { c.DNSServers = []string{"1.1.1.1\nx"} },
		func(c *Config) { c.Server = "a b" },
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

func TestUI(t *testing.T) {
	bin := t.TempDir() + "/sc"
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	startHelper = func(s string) error { return exec.Command(bin, "helper", s).Run() }
	u := &ui{dir: t.TempDir(), token: "tok", st: Status{State: "disconnected"}}
	s := httptest.NewServer(u.handler())
	defer s.Close()
	u.host = strings.TrimPrefix(s.URL, "http://")
	do := func(m, p, body, tok string) (int, string) {
		r, _ := http.NewRequest(m, s.URL+p, strings.NewReader(body))
		r.Header.Set("X-Token", tok)
		x, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(x.Body)
		return x.StatusCode, string(b)
	}
	if c, _ := do("GET", "/api/config", "", "bad"); c != 403 {
		t.Fatal("token not checked")
	}
	if c, _ := do("GET", "/", "", "tok"); c != 403 {
		t.Fatal("page without token")
	}
	c, b := do("POST", "/api/connect", `{"server":"127.0.0.1:1","method":"peap-mschapv2","username":"u","password":"SECRET","p12Password":"SECRET"}`, "tok")
	if c != 200 || strings.Contains(b, "SECRET") {
		t.Fatal(c, b)
	}
	for i := 0; ; i++ {
		time.Sleep(100 * time.Millisecond)
		_, b = do("GET", "/api/state", "", "tok")
		if strings.Contains(b, `"busy":false`) {
			break
		}
		if i > 50 {
			t.Fatal(b)
		}
	}
	if !strings.Contains(b, "cannot reach 127.0.0.1:1") {
		t.Fatal(b)
	}
	if f, _ := os.ReadFile(u.dir + "/config.json"); len(f) == 0 || bytes.Contains(f, []byte("SECRET")) {
		t.Fatal("password on disk or nothing saved")
	}
}
