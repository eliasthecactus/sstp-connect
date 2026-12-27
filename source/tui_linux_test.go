package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
)

// typist uses the settings window like a person: it reads the screen and presses keys.
type typist struct {
	t      *testing.T
	w      *window
	screen tcell.SimulationScreen
	ended  chan error
}

func openSettings(t *testing.T, width, height int) *typist {
	t.Helper()
	p := &typist{t: t, w: newSettings(), screen: tcell.NewSimulationScreen("UTF-8"), ended: make(chan error, 1)}
	if err := p.screen.Init(); err != nil {
		t.Fatal(err)
	}
	p.w.app.SetScreen(p.screen)
	p.screen.SetSize(width, height)
	r, s, err := openService(true, p.w.news)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.close)
	p.w.r = r
	p.w.use(s, true)
	p.w.open(0)
	go func() { p.ended <- p.w.app.Run() }()
	return p
}

func (p *typist) text() string {
	var b strings.Builder
	p.w.app.QueueUpdate(func() {
		cells, width, _ := p.screen.GetContents()
		for i, c := range cells {
			if i > 0 && i%width == 0 {
				b.WriteByte('\n')
			}
			if len(c.Runes) == 0 {
				b.WriteByte(' ')
			} else {
				b.WriteString(string(c.Runes))
			}
		}
	})
	return b.String()
}

// picture saves the screen for docs/screens.py, if somebody wants pictures.
func (p *typist) picture(name string) {
	dir := os.Getenv("SSTP_PICTURES")
	if dir == "" {
		return
	}
	type cell struct {
		Text                     string
		Color                    int32
		Bold, Underline, Reverse bool
	}
	var out [][]cell
	p.w.app.QueueUpdate(func() {
		cells, width, _ := p.screen.GetContents()
		for i, c := range cells {
			if i%width == 0 {
				out = append(out, nil)
			}
			fg, _, attr := c.Style.Decompose()
			color := int32(-1)
			if fg != tcell.ColorDefault {
				color = fg.Hex()
			}
			out[len(out)-1] = append(out[len(out)-1], cell{string(c.Runes), color, attr&tcell.AttrBold != 0, attr&tcell.AttrUnderline != 0, attr&tcell.AttrReverse != 0})
		}
	})
	b, _ := json.Marshal(out)
	if err := os.WriteFile(filepath.Join(dir, name+".json"), b, 0o644); err != nil {
		p.t.Error(err)
	}
}

func (p *typist) sees(want ...string) string {
	p.t.Helper()
	for i := 0; ; i++ {
		s := p.text()
		missing := slices.IndexFunc(want, func(x string) bool { return !strings.Contains(s, x) })
		if missing < 0 {
			return s
		}
		if i == 100 {
			p.t.Fatalf("%q is not on the screen:\n%s", want[missing], s)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// press waits until the window has handled the keys.
func (p *typist) press(keys ...tcell.Key) {
	for _, k := range keys {
		p.event(tcell.NewEventKey(k, 0, tcell.ModNone))
	}
}

func (p *typist) event(e *tcell.EventKey) {
	p.w.app.QueueEvent(e)
	time.Sleep(3 * time.Millisecond) // events and updates come through different channels
	p.w.app.QueueUpdate(func() {})
}

func (p *typist) write(s string) {
	for _, r := range s {
		if r == '\n' {
			p.press(tcell.KeyEnter)
		} else {
			p.event(tcell.NewEventKey(tcell.KeyRune, r, tcell.ModNone))
		}
	}
}

// goTo presses Tab until the field with this label or the button with this text has the focus.
func (p *typist) goTo(label string) {
	p.t.Helper()
	for range 60 {
		found := false
		p.w.app.QueueUpdate(func() {
			at, _ := p.w.form.GetFocusedItemIndex()
			if at < 0 {
				return
			}
			switch i := p.w.form.GetFormItem(at).(type) {
			case *push:
				found = i.text == label
			case item:
				_, y, _, _ := i.GetRect()
				cells, width, _ := p.screen.GetContents()
				line := ""
				for _, c := range cells[y*width : (y+1)*width] {
					line += string(c.Runes)
				}
				found = i.GetLabel() == label || i.GetLabel() == "" && strings.Contains(line, label)
			}
		})
		if found {
			return
		}
		p.press(tcell.KeyTab)
	}
	p.t.Fatalf("no field %q:\n%s", label, p.text())
}

func (p *typist) fill(label, text string) {
	p.t.Helper()
	p.goTo(label)
	p.press(tcell.KeyEnd)
	p.write(text)
}

func (p *typist) close() {
	p.t.Helper()
	p.w.app.QueueEvent(tcell.NewEventKey(tcell.KeyCtrlQ, 0, tcell.ModNone))
	select {
	case err := <-p.ended:
		if err != nil {
			p.t.Error(err)
		}
	case <-time.After(5 * time.Second):
		p.t.Fatal("the window does not close")
	}
}

func (d *desk) config() (c Config) {
	b, err := os.ReadFile(filepath.Join(d.dir, "config.json"))
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		d.t.Fatal(err)
	}
	return c
}

// Everything by hand, with a certificate.
func TestWindow(t *testing.T) {
	withKeyring := os.Getenv("SSTP_KEYRING") != ""
	l := newLab(t, MethodPEAPTLS, nil)
	withoutNet(t)
	d := newDesk(t)
	files := t.TempDir()
	os.WriteFile(filepath.Join(files, "me.p12"), l.cfg.P12, 0o600)
	os.WriteFile(filepath.Join(files, "root.pem"), l.ca.pem(), 0o600)
	os.WriteFile(filepath.Join(files, "notes.doc"), nil, 0o600)

	p := openSettings(t, 80, 44)
	p.sees("Disconnected", "Not set up yet", "vpn.example.com", "Certificate inside PEAP", "None", "^K Connect")
	p.press(tcell.KeyCtrlK)
	p.sees("Enter a valid VPN server name")
	p.fill("VPN server", l.cfg.Server)
	p.press(tcell.KeyCtrlK)
	p.sees("Choose a certificate")

	p.goTo("Import .p12…")
	p.press(tcell.KeyEnter)
	p.sees("Your certificate with its private key")
	p.press(tcell.KeyCtrlU)
	p.write(files + "/")
	if s := p.sees("/me.p12"); strings.Contains(s, "notes.doc") {
		t.Error(s)
	}
	p.picture("file")
	p.press(tcell.KeyDown, tcell.KeyEnter) // out of the list
	p.press(tcell.KeyEnter)
	p.sees("Password of the certificate file me.p12")
	p.write("secret\n")
	s := p.sees("Test User (Corp Root CA)", "Valid until", "You can delete the")
	if strings.Contains(s, "needs its password") == withKeyring {
		t.Error(s)
	}

	p.goTo("Choose…")
	p.press(tcell.KeyEnter)
	p.sees("Certificate of the internal root CA")
	p.press(tcell.KeyCtrlU)
	p.write("'" + files + "/root.pem' ") // dropped on the terminal
	p.press(tcell.KeyEnter)
	p.sees("Internal root CA    Corp Root CA")
	p.fill("Server names", strings.Join(l.cfg.ServerNames, "\n")+"\nother.test")
	p.sees("other.test")
	p.picture("login")

	p.press(tcell.KeyF3)
	p.fill("Through the VPN", "10.1.0.0/16\n10.2.0.0/16\n10.3.0.0/16")
	p.sees("10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16")
	p.picture("network")
	p.fill("Not through the VPN", "10.2.7.0/24, 10.2.8.0/24")
	p.fill("Internal domains", "corp.test")
	p.fill("Other DNS servers", "lab.test = 10.0.0.53, 10.0.0.54\nbad")
	p.press(tcell.KeyCtrlK)
	p.sees("Enter a DNS server for the domain bad")
	p.press(tcell.KeyCtrlU, tcell.KeyBackspace2)

	p.press(tcell.KeyCtrlK)
	if !withKeyring {
		p.sees("Password of the certificate Test User")
		p.write("secret\n")
	}
	p.sees("● Connected", "198.18.0.77", "Disconnect to change the settings", "the VPN stays")
	p.picture("connected")
	before := p.text()
	p.press(tcell.KeyTab, tcell.KeyTab)
	p.write("x")
	if p.text() != before {
		t.Error("the settings can be changed while connected")
	}
	p.press(tcell.KeyF5)
	p.sees("Login accepted")
	p.close()

	c := d.config()
	if fmt.Sprint(c.Routes, c.Exclude, c.DNSRules, c.ServerNames) != fmt.Sprint([]string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"}, []string{"10.2.7.0/24", "10.2.8.0/24"},
		[]DNSRule{{"lab.test", []string{"10.0.0.53", "10.0.0.54"}}}, append(slices.Clone(l.cfg.ServerNames), "other.test")) || c.CAName != "Corp Root CA" {
		t.Errorf("%+v", c)
	}

	p = openSettings(t, 80, 24) // still connected, in a small terminal
	p.sees("● Connected", "198.18.0.77")
	p.press(tcell.KeyCtrlK)
	p.sees("○ Disconnected", l.cfg.Server)
	p.goTo("Remove") // the certificate
	p.press(tcell.KeyEnter)
	p.sees("Remove the certificate", "Its private")
	p.press(tcell.KeyTab, tcell.KeyEnter)
	p.sees("Not on this computer")
	p.fill("User name", "someone")
	p.close()
	if c := d.config(); c.Username != "someone" {
		t.Error("a change was lost: ", c.Username)
	}
	d.secretsOnDisk("secret")
}

// With a password, and the parts that depend on other settings.
func TestWindowPassword(t *testing.T) {
	l := newLab(t, MethodPEAPMSCHAP, nil)
	withoutNet(t)
	d := newDesk(t)
	files := t.TempDir()
	os.WriteFile(filepath.Join(files, "profile.xml"), []byte(l.profile()), 0o600)
	b, _ := json.Marshal(view(l.cfg))
	os.WriteFile(filepath.Join(d.dir, "config.json"), b, 0o600)

	p := openSettings(t, 80, 36)
	p.sees(l.cfg.Server, "User name and password", testUser)
	p.goTo("Login")
	p.press(tcell.KeyEnter)
	p.sees("Certificate (EAP-TLS)")
	p.press(tcell.KeyUp, tcell.KeyEnter)
	if s := p.sees("Import .p12"); strings.Contains(s, "Require crypto binding") {
		t.Error("EAP-TLS has no crypto binding:\n", s)
	}
	p.press(tcell.KeyEnter)
	p.press(tcell.KeyDown, tcell.KeyEnter)
	p.sees("Require crypto binding", "Password")
	p.press(tcell.KeyCtrlK)
	p.sees("VPN password of " + testUser)
	p.press(tcell.KeyEscape)
	p.fill("Password", "wrong")
	if s := p.sees("•••••"); strings.Contains(s, "wrong") {
		t.Error("the password is visible")
	}
	p.press(tcell.KeyCtrlK)
	p.sees("○ Disconnected", "Wrong user name or password")
	p.goTo("Password")
	p.press(tcell.KeyCtrlU)
	p.write(testPass)
	p.press(tcell.KeyCtrlK)
	p.sees("● Connected")
	p.press(tcell.KeyCtrlK)
	p.sees("○ Disconnected")

	p.press(tcell.KeyCtrlT)
	p.goTo("Send all traffic")
	p.write(" ")
	for i := 0; strings.Contains(p.text(), "network of the assigned address"); i++ {
		if i == 30 {
			t.Fatal("routes do not matter if everything goes through the VPN")
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.sees("[x] Send all traffic", "Not through the VPN")
	p.press(tcell.KeyCtrlT)
	p.sees("Start at login", "Installed. Connecting needs no", "Development build")
	p.picture("general")
	p.press(tcell.KeyCtrlO)
	p.sees("ProfileXML")
	p.press(tcell.KeyCtrlU)
	p.write(files + "/profile.xml")
	p.press(tcell.KeyEnter)
	p.sees("Loaded profile.xml.")
	p.close()
	if c := d.config(); c.Method != MethodPEAPTLS || !slices.Equal(c.DNSSuffixes, []string{testDomain}) || c.FullTunnel {
		t.Errorf("%+v", c)
	}
	d.secretsOnDisk(testPass)
}

func TestPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	os.MkdirAll(filepath.Join(home, "certs"), 0o700)
	for _, n := range []string{"certs/a b.p12", "certs/c.PFX", "certs/d.txt", "certs/.hidden.p12"} {
		os.WriteFile(filepath.Join(home, n), nil, 0o600)
	}
	want := filepath.Join(home, "certs/a b.p12")
	for _, in := range []string{"~/certs/a b.p12", want, "'" + want + "'", `"` + want + `" `, strings.ReplaceAll(want, " ", `\ `), "file://" + want} {
		if got := fullPath(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if got := shortPath(want); got != "~/certs/a b.p12" {
		t.Error(got)
	}
	kinds := []string{".p12", ".pfx"}
	for in, want := range map[string]string{"~/": "~/certs/", "~/c": "~/certs/", "~/certs/": "~/certs/a b.p12,~/certs/c.PFX", "~/certs/.": "~/certs/.hidden.p12", "~/x/": "", "": ""} {
		if got := strings.Join(filesFor(in, kinds), ","); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
