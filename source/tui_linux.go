package main

// The settings window in the terminal. It has the same tabs as the app on macOS, and it only shows and
// changes what the background service knows. Closing it does not disconnect.

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type window struct {
	app      *tview.Application
	r        *remote
	s        serviceState // s.Config also has the changes that are not saved yet
	saved    Config
	password string
	problem  string
	note     string
	working  bool // a request is running
	restart  bool // the program was updated
	closing  bool
	tab      int

	pages  *tview.Pages // main, and above it a dialog
	main   *tview.Flex
	top    *tview.Flex
	header *tview.TextView
	button *tview.Button
	tabs   []*tview.Button
	body   *tview.Pages
	form   *tview.Form
	log    *tview.TextView
	footer *tview.TextView
}

var tabNames = []string{"Login", "Network", "General", "Log"}

// The colours are those of the terminal, so that the window fits a dark and a light one.
var (
	plain   = tcell.StyleDefault
	field   = plain.Underline(true)
	focused = plain.Reverse(true)
	hint    = plain.Foreground(tcell.ColorGray)
)

func init() {
	tview.Styles = tview.Theme{TertiaryTextColor: tcell.ColorGray} // all others are the default of the terminal
}

// ---------- parts of the forms ----------

// item keeps our styles. The form would replace them with its own colours.
type item struct {
	tview.FormItem
	style func()
}

func (i item) SetFormAttributes(labelWidth int, label, background, text, fieldBackground tcell.Color) tview.FormItem {
	i.FormItem.SetFormAttributes(labelWidth, label, background, text, fieldBackground)
	i.style()
	return i
}

// push is a button between the fields. A form of tview has buttons only at its end.
type push struct {
	*tview.Button
	text     string
	indent   int
	finished func(tcell.Key)
}

func (p *push) GetLabel() string    { return "" }
func (p *push) GetFieldWidth() int  { return 0 }
func (p *push) GetFieldHeight() int { return 1 }
func (p *push) SetFormAttributes(labelWidth int, _, _, _, _ tcell.Color) tview.FormItem {
	p.indent = labelWidth
	return p
}
func (p *push) SetRect(x, y, width, height int) {
	p.Button.SetRect(x+p.indent, y, min(len([]rune(p.text))+2, max(0, width-p.indent)), height)
}
func (p *push) SetFinishedFunc(f func(tcell.Key)) tview.FormItem {
	p.finished = f
	p.SetExitFunc(f)
	return p
}
func (p *push) SetDisabled(disabled bool) tview.FormItem {
	p.Button.SetDisabled(disabled)
	return p
}
func (p *push) Focus(delegate func(tview.Primitive)) {
	if p.IsDisabled() && p.finished != nil {
		p.finished(-1) // go on to the next one
		return
	}
	p.Button.Focus(delegate)
}

func newButton(label string, do func()) *tview.Button {
	return tview.NewButton(tview.Escape("[" + label + "]")).SetSelectedFunc(do).SetStyle(plain.Bold(true)).SetActivatedStyle(focused.Bold(true)).SetDisabledStyle(hint)
}

func (w *window) add(i tview.FormItem) { w.form.AddFormItem(i) }

func (w *window) heading(text string) {
	if w.form.GetFormItemCount() > 0 {
		w.info("", "")
	}
	w.info("[::b]"+text, "")
}

// info is a text that cannot be changed.
func (w *window) info(label, text string) {
	const width = 50 // fits next to the labels in a terminal with 80 columns
	rows := max(1, len(tview.WordWrap(text, width)))
	if label == "" { // an explanation
		text = "[gray]" + text
	}
	w.add(tview.NewTextView().SetLabel(label).SetDynamicColors(true).SetText(text).SetWordWrap(true).SetSize(rows, width).SetScrollable(false))
}

func (w *window) push(label string, off bool, do func()) {
	w.add((&push{Button: newButton(label, do), text: label}).SetDisabled(off))
}

func (w *window) input(label, empty string, value *string) *tview.InputField {
	f := tview.NewInputField().SetLabel(label).SetText(*value).SetPlaceholder(empty).SetPlaceholderStyle(hint).SetChangedFunc(func(t string) { *value = t })
	f.SetDisabled(w.busy())
	w.add(item{f, func() { f.SetFieldStyle(field); f.SetPlaceholderStyle(hint.Underline(true)) }})
	return f
}

// lines is a field with one entry per line. It grows with its text.
func (w *window) lines(label, empty, text string, changed func([]string)) {
	const most = 8
	f := tview.NewTextArea().SetLabel(label).SetPlaceholder(empty).SetWrap(false)
	size := func() { f.SetSize(min(most, 1+strings.Count(f.GetText(), "\n")), 0) }
	f.SetText(text, false)
	size()
	f.SetChangedFunc(func() {
		size()
		var out []string
		if t := f.GetText(); t != "" {
			out = strings.Split(t, "\n")
		}
		changed(out)
	})
	f.SetDisabled(w.busy())
	w.add(item{f, func() {
		f.SetTextStyle(field).SetPlaceholderStyle(hint.Underline(true)).SetSelectedStyle(focused)
		if strings.Count(f.GetText(), "\n") < most {
			f.SetOffset(0, 0)
		}
	}})
}

func (w *window) list(label, empty string, value *[]string, separators string) {
	w.lines(label, empty, strings.Join(*value, "\n"), func(l []string) {
		*value = strings.FieldsFunc(strings.Join(l, "\n"), func(r rune) bool { return strings.ContainsRune(separators, r) })
	})
}

func (w *window) check(text string, on, off bool, changed func(bool)) {
	c := tview.NewCheckbox().SetChecked(on).SetChangedFunc(changed).
		SetCheckedString(tview.Escape("[x] " + text)).SetUncheckedString(tview.Escape("[ ] " + text))
	c.SetDisabled(off)
	w.add(item{c, func() { c.SetCheckedStyle(plain).SetUncheckedStyle(plain).SetActivatedStyle(focused) }})
}

func (w *window) choice(label string, options []string, current int, changed func(int)) {
	d := tview.NewDropDown().SetLabel(label).SetUseStyleTags(false).SetTextOptions(" ", " ", "", " ▾", "").
		SetListStyles(focused, plain.Bold(true).Underline(true)).SetFocusedStyle(focused).SetDisabledStyle(field).SetPrefixStyle(focused)
	d.SetOptions(options, nil).SetCurrentOption(current)
	d.SetSelectedFunc(func(_ string, i int) {
		if i != current && i >= 0 {
			changed(i)
			w.later(w.build) // not now, the list is still open
		}
	})
	d.SetDisabled(w.busy())
	w.add(item{d, func() { d.SetFieldStyle(field) }})
}

// ---------- the tabs ----------

func (w *window) busy() bool { return w.s.Status.State != "disconnected" }

// later runs f after the current key or click was handled.
func (w *window) later(f func()) { go w.app.QueueUpdateDraw(f) }

// build fills the form of the current tab again, because other fields can be needed.
func (w *window) build() {
	at, _ := w.form.GetFocusedItemIndex()
	had := w.form.HasFocus()
	w.form.Clear(true)
	switch tabNames[w.tab] {
	case "Login":
		w.locked()
		w.login()
	case "Network":
		w.locked()
		w.network()
	case "General":
		w.general()
	}
	if w.busy() && tabNames[w.tab] != "General" { // to reach the end in a small terminal, all else is disabled
		w.info("", "")
		w.push("Back to the top", false, func() { w.form.SetFocus(0); w.app.SetFocus(w.form) })
	}
	if at >= 0 && at < w.form.GetFormItemCount() {
		w.form.SetFocus(at)
	}
	if had {
		w.app.SetFocus(w.form)
	}
	w.show()
}

// locked is the reason why nothing can be changed. The form needs a part that is not disabled.
func (w *window) locked() {
	if w.busy() {
		w.push("Disconnect to change the settings", false, w.toggle)
	}
}

func (w *window) login() {
	c, off := &w.s.Config, w.busy()
	if off {
		w.info("", "")
	}
	w.input("VPN server", "vpn.example.com", &c.Server)
	methods := []string{MethodPEAPTLS, MethodTLS, MethodPEAPMSCHAP}
	w.choice("Login", []string{"Certificate inside PEAP", "Certificate (EAP-TLS)", "User name and password"}, slices.Index(methods, c.Method), func(i int) { c.Method = methods[i] })
	if c.Method == MethodPEAPMSCHAP {
		w.input("User name", "me@corp.example.com", &c.Username)
		w.input("Password", "asked when connecting", &w.password).SetMaskCharacter('•')
		if w.s.Keyring {
			w.check("Save the password in the keyring", c.SavePassword, off, func(on bool) { c.SavePassword = on })
		} else {
			w.info("", "This computer has no keyring, so the password is needed for each connection.")
		}
	} else {
		w.certificate()
		w.input("User name", "from the certificate", &c.Username)
	}

	w.heading("Login server (NPS)")
	w.list("Server names", "nps.example.com", &c.ServerNames, "\n") // a comma can be part of a regular expression
	w.list("Root CA thumbprints", "optional", &c.RootThumbprints, "\n,;")
	name := c.CAName
	if name == "" {
		name = "none, needed if this computer does not trust it"
	}
	w.info("Internal root CA", tview.Escape(name))
	w.push("Choose…", off, func() {
		w.file("Certificate of the internal root CA", []string{".cer", ".crt", ".pem", ".der"}, w.importCA)
	})
	if c.CAName != "" {
		w.push("Remove", off, func() { c.CA, c.CAName = nil, ""; w.later(w.build) })
	}
	if c.Method != MethodTLS {
		w.check("Require crypto binding", c.RequireBinding, off, func(on bool) { c.RequireBinding = on })
	}
	w.heading("Intune")
	w.push("Load Intune Profile…", off, w.loadProfile)
}

func (w *window) certificate() {
	c, off := &w.s.Config, w.busy()
	var names []string
	for _, i := range w.s.Identities {
		n := i.Name
		if i.Issuer != "" && i.Issuer != i.Name {
			n += " (" + i.Issuer + ")"
		}
		names = append(names, n)
	}
	at := slices.IndexFunc(w.s.Identities, func(i identity) bool { return i.ID == c.Identity })
	missing := at < 0
	if missing {
		n := "None"
		if c.Identity != "" {
			n = "Not on this computer"
		}
		names, at = append(names, n), len(names)
	}
	w.choice("Certificate", names, at, func(i int) {
		if i < len(w.s.Identities) {
			c.Identity = w.s.Identities[i].ID
		}
	})
	if !missing {
		i := w.s.Identities[at]
		text := "Valid until " + i.Expires.Format("2006-01-02")
		if i.expired() {
			text = "Expired on " + i.Expires.Format("2006-01-02")
		}
		if i.Locked {
			text += ", needs its password for each connection"
		}
		w.info("", text)
	}
	w.push("Import .p12…", off, func() {
		w.file("Your certificate with its private key", []string{".p12", ".pfx"}, func(path string, data []byte) { w.importCertificate(path, data, "") })
	})
	if !missing {
		i := w.s.Identities[at]
		w.push("Remove", off, func() {
			w.confirm("Remove the certificate "+i.Name+"? Its private key is deleted from this computer.", "Remove", func() {
				w.ask(request{Cmd: "removeCertificate", Name: i.ID}, nil, w.refresh)
			})
		})
	}
}

func (w *window) network() {
	c, off := &w.s.Config, w.busy()
	const any = "\n,;"
	w.heading("Routes")
	w.check("Send all traffic through the VPN", c.FullTunnel, off, func(on bool) { c.FullTunnel = on; w.later(w.build) })
	if !c.FullTunnel {
		w.list("Through the VPN", "10.0.0.0/8", &c.Routes, any)
		w.check("Also the network of the assigned address", c.ClassRoute, off, func(on bool) { c.ClassRoute = on })
	}
	w.list("Not through the VPN", "none", &c.Exclude, any)
	w.heading("DNS")
	w.list("Internal domains", "corp.example.com", &c.DNSSuffixes, any)
	w.list("DNS servers", "from the VPN server", &c.DNSServers, any)
	w.list("Domains for short names", "corp.example.com", &c.SearchDomains, any)
	w.info("", "With corp.example.com, the name intranet also finds intranet.corp.example.com.")
	w.lines("Other DNS servers", "lab.example.com = 10.0.0.53", rulesText(c.DNSRules), func(l []string) { c.DNSRules = parseRules(l) })
	w.info("", "For single domains, one per line. If several fit a name, the longest one counts.")
	w.heading("Proxy")
	w.input("Proxy while connected", "none", &c.Proxy)
	w.info("", "For example proxy.example.com:8080, or the address of a PAC file.")
}

func rulesText(rules []DNSRule) string {
	var l []string
	for _, r := range rules {
		l = append(l, r.Domain+" = "+strings.Join(r.Servers, ", "))
	}
	return strings.Join(l, "\n")
}

func parseRules(lines []string) []DNSRule {
	var out []DNSRule
	for _, l := range lines {
		domain, servers, _ := strings.Cut(l, "=")
		r := DNSRule{Domain: strings.TrimSpace(domain), Servers: strings.FieldsFunc(servers, func(r rune) bool { return strings.ContainsRune(",; \t", r) })}
		if r.Domain != "" || len(r.Servers) > 0 {
			out = append(out, r)
		}
	}
	return out
}

func (w *window) general() {
	c := &w.s.Config
	w.heading("Start")
	w.check("Start at login", w.s.Autostart, false, func(on bool) { w.ask(request{Cmd: "autostart", Now: on}, nil, w.refresh) })
	w.check("Connect when it starts", c.AutoConnect, false, func(on bool) { c.AutoConnect = on; w.save(nil) })
	if !w.s.Keyring {
		w.info("", "This computer has no keyring. Without the password, it cannot connect by itself.")
	}
	w.heading("Administrator rights")
	if w.s.Helper {
		w.info("Helper", "Installed. Connecting needs no administrator password. After an update, you are asked for it once.")
	} else {
		w.info("Helper", "Not installed yet. You are asked for the administrator password at the next connection, and then not any more.")
	}
	w.push("Remove…", !w.s.Helper || w.busy(), func() {
		w.confirm("Remove the helper? The next connection installs it again.", "Remove", func() {
			w.terminal(func() error { return asRoot("uninstall") })
			w.refresh()
		})
	})
	w.heading("Version")
	switch {
	case w.s.Latest != "":
		w.info("Installed", w.s.Version+", version "+tview.Escape(w.s.Latest)+" is available")
		w.info("What is new", tview.Escape(w.s.Page))
		w.push("Update", w.busy(), w.update)
	case w.s.Version == "dev":
		w.info("Installed", "Development build")
	default:
		w.info("Installed", w.s.Version)
		w.push("Check for Updates", !w.s.Updates, func() {
			var v struct{ Latest, Page string }
			w.ask(request{Cmd: "checkUpdate", Now: true}, &v, func() {
				if w.s.Latest, w.s.Page = v.Latest, v.Page; v.Latest == "" {
					w.note = "SSTP Connect " + w.s.Version + " is the newest version."
				}
				w.build()
			})
		})
	}
}

// ---------- the frame ----------

func newSettings() *window {
	w := &window{app: tview.NewApplication(), pages: tview.NewPages(), body: tview.NewPages(), form: tview.NewForm(), log: tview.NewTextView(),
		header: tview.NewTextView(), footer: tview.NewTextView(), top: tview.NewFlex(), main: tview.NewFlex().SetDirection(tview.FlexRow)}
	w.form.SetItemPadding(0).SetCancelFunc(func() {}).SetBorderPadding(0, 0, 2, 2)
	w.log.SetBorderPadding(0, 0, 2, 1)
	w.header.SetDynamicColors(true).SetWordWrap(true).SetScrollable(false).SetBorderPadding(0, 0, 2, 2)
	w.footer.SetTextStyle(hint).SetScrollable(false).SetBorderPadding(0, 0, 2, 0)
	w.button = newButton("Connect", w.toggle)
	w.top.AddItem(w.header, 0, 1, false).AddItem(tview.NewFlex().SetDirection(tview.FlexRow).AddItem(w.button, 1, 0, false).AddItem(nil, 0, 1, false), 14, 0, false).AddItem(nil, 2, 0, false)
	bar := tview.NewFlex().AddItem(nil, 1, 0, false)
	for i, n := range tabNames {
		b := tview.NewButton(n).SetSelectedFunc(func() { w.open(i) }).SetActivatedStyle(focused.Bold(true))
		w.tabs = append(w.tabs, b)
		bar.AddItem(b, len(n)+4, 0, false)
	}
	w.body.AddPage("form", w.form, true, true).AddPage("log", w.log, true, false)
	w.main.AddItem(nil, 1, 0, false).AddItem(w.top, 2, 0, false).AddItem(nil, 1, 0, false).AddItem(bar, 1, 0, false).AddItem(nil, 1, 0, false).
		AddItem(w.body, 0, 1, true).AddItem(nil, 1, 0, false).AddItem(w.footer, 1, 0, false)
	w.pages.AddPage("main", w.main, true, true)
	w.app.SetRoot(w.pages, true).EnableMouse(true).EnablePaste(true).SetInputCapture(w.key)
	w.app.SetBeforeDrawFunc(func(s tcell.Screen) bool {
		width, height := s.Size()
		n := 0
		for _, l := range strings.Split(w.header.GetText(true), "\n") {
			n += max(1, len(tview.WordWrap(l, max(10, width-20))))
		}
		w.main.ResizeItem(w.top, min(n, max(2, height/2)), 0)
		return false
	})
	return w
}

// use takes over the state of the service. Changes that are not saved stay.
func (w *window) use(s serviceState, first bool) {
	if !first {
		s.Config = w.s.Config
	} else {
		w.saved = s.Config
	}
	w.s = s
	w.log.SetText("")
	for _, l := range s.Log {
		fmt.Fprintln(w.log, l)
	}
	w.log.ScrollToEnd()
}

func (w *window) open(tab int) {
	w.tab = tab
	w.form.SetFocus(0)
	if tabNames[tab] == "Log" {
		w.body.SwitchToPage("log")
		w.app.SetFocus(w.log)
	} else {
		w.body.SwitchToPage("form")
		w.app.SetFocus(w.form)
	}
	w.build()
}

// show brings everything around the forms up to date.
func (w *window) show() {
	st := w.s.Status
	color, mark := map[string]string{"connected": "green", "connecting": "yellow", "retrying": "yellow"}[st.State], "●"
	if color == "" {
		color, mark = "-", "○"
	}
	text := fmt.Sprintf("[%s::b]%s %s[-::-]\n", color, mark, title(st))
	switch {
	case st.State == "connected":
		text += tview.Escape(st.IP)
		if len(st.DNS) > 0 {
			text += "  DNS " + tview.Escape(strings.Join(st.DNS, ", "))
		}
	case st.Detail != "":
		text += tview.Escape(st.Detail)
	case w.s.Config.Server == "":
		text += "Not set up yet"
	default:
		text += tview.Escape(w.s.Config.Server)
	}
	if w.problem != "" {
		text += "\n[red]" + tview.Escape(w.problem) + "[-]"
	}
	for _, l := range st.Warnings {
		text += "\n[yellow]" + tview.Escape(l) + "[-]"
	}
	if w.note != "" {
		text += "\n" + tview.Escape(w.note)
	}
	if w.s.Latest != "" && tabNames[w.tab] != "General" {
		text += "\nVersion " + tview.Escape(w.s.Latest) + " is available, see General."
	}
	w.header.SetText(text)
	action := map[string]string{"connected": "Disconnect", "connecting": "Cancel", "retrying": "Cancel"}[st.State]
	if action == "" {
		action = "Connect"
	}
	w.button.SetLabel(tview.Escape("[" + action + "]")).SetDisabled(w.working)
	for i, b := range w.tabs {
		b.SetStyle(plain)
		if i == w.tab {
			b.SetStyle(focused.Bold(true))
		}
	}
	keys := "^K " + action + "   ^T Next Tab   ^O Load Profile   ^Q Close"
	if w.busy() {
		keys = "^K " + action + "   ^T Next Tab   ^Q Close, the VPN stays"
	}
	if tabNames[w.tab] == "Log" {
		keys += "   Copy: sstpconnect log"
	}
	w.footer.SetText(keys)
}

func (w *window) key(e *tcell.EventKey) *tcell.EventKey {
	switch e.Key() {
	case tcell.KeyCtrlQ, tcell.KeyCtrlC:
		w.close()
		return nil
	}
	if w.pages.HasPage("dialog") {
		return e
	}
	switch k := e.Key(); k {
	case tcell.KeyCtrlK:
		w.toggle()
	case tcell.KeyCtrlO:
		if !w.busy() {
			w.loadProfile()
		}
	case tcell.KeyCtrlT:
		w.open((w.tab + 1) % len(tabNames))
	case tcell.KeyF2, tcell.KeyF3, tcell.KeyF4, tcell.KeyF5:
		w.open(int(k - tcell.KeyF2))
	case tcell.KeyUp, tcell.KeyDown:
		return w.move(e)
	default:
		return e
	}
	return nil
}

// move goes to the next field with the arrow keys, if the field itself has no use for them.
func (w *window) move(e *tcell.EventKey) *tcell.EventKey {
	up := e.Key() == tcell.KeyUp
	if i, ok := w.app.GetFocus().(item); ok {
		switch f := i.FormItem.(type) {
		case *tview.TextArea:
			row, _, _, _ := f.GetCursor()
			if up && row > 0 || !up && row < strings.Count(f.GetText(), "\n") {
				return e
			}
		case *tview.DropDown:
			if f.IsOpen() {
				return e
			}
		}
	} else if _, ok := w.app.GetFocus().(*push); !ok {
		return e
	}
	if up {
		return tcell.NewEventKey(tcell.KeyBacktab, 0, tcell.ModNone)
	}
	return tcell.NewEventKey(tcell.KeyTab, 0, tcell.ModNone)
}

// ---------- dialogs ----------

func (w *window) dialog(p tview.Primitive, width, height int) {
	middle := tview.NewFlex().SetDirection(tview.FlexRow).AddItem(nil, 0, 1, false).AddItem(p, height, 0, true).AddItem(nil, 0, 1, false)
	w.pages.AddPage("dialog", tview.NewFlex().AddItem(nil, 0, 1, false).AddItem(middle, width, 0, true).AddItem(nil, 0, 1, false), true, true)
	w.app.SetFocus(p)
}

func (w *window) closeDialog() {
	w.pages.RemovePage("dialog")
	if tabNames[w.tab] == "Log" {
		w.app.SetFocus(w.log)
	} else {
		w.app.SetFocus(w.form)
	}
}

// question shows a text and one field. done gets what was typed.
func (w *window) question(text, ok string, f *tview.InputField, done func(string)) {
	const width = 70
	form := tview.NewForm().SetItemPadding(0).SetCancelFunc(w.closeDialog)
	form.SetBorder(true).SetBorderPadding(1, 1, 2, 2)
	rows := len(tview.WordWrap(text, width-6))
	form.AddFormItem(tview.NewTextView().SetText(tview.Escape(text)).SetTextStyle(plain).SetWordWrap(true).SetSize(rows, 0).SetScrollable(false))
	form.AddFormItem(tview.NewTextView().SetSize(1, 0).SetScrollable(false))
	form.AddFormItem(item{f, func() { f.SetFieldStyle(field) }})
	finish := func() { w.closeDialog(); done(f.GetText()) }
	form.AddButton(tview.Escape("["+ok+"]"), finish).AddButton(tview.Escape("[Cancel]"), w.closeDialog)
	form.SetButtonStyle(plain.Bold(true)).SetButtonActivatedStyle(focused.Bold(true))
	f.SetInputCapture(func(e *tcell.EventKey) *tcell.EventKey {
		if e.Key() == tcell.KeyEnter && f.GetText() != "" && !isFolder(f.GetText()) {
			w.later(finish)
			return nil
		}
		return e
	})
	w.dialog(form, width, rows+8)
}

func (w *window) askPassword(text string, done func(string)) {
	w.question(text, "OK", tview.NewInputField().SetMaskCharacter('•'), func(p string) {
		if p != "" {
			done(p)
		}
	})
}

func (w *window) confirm(text, yes string, do func()) {
	m := tview.NewModal().SetText(tview.Escape(text)).AddButtons([]string{tview.Escape("[Cancel]"), tview.Escape("[" + yes + "]")}).SetButtonStyle(plain.Bold(true)).SetButtonActivatedStyle(focused.Bold(true)).
		SetDoneFunc(func(i int, _ string) {
			w.closeDialog()
			if i == 1 {
				do()
			}
		})
	w.pages.AddPage("dialog", m, true, true)
	w.app.SetFocus(m)
}

// file asks for a file and reads it.
func (w *window) file(text string, kinds []string, use func(path string, data []byte)) {
	dir, err := os.Getwd()
	if err != nil {
		dir = "~"
	}
	f := tview.NewInputField().SetText(strings.TrimSuffix(shortPath(dir), "/") + "/")
	f.SetAutocompleteStyles(tcell.ColorDefault, focused, plain.Bold(true).Underline(true)).SetAutocompleteUseTags(false)
	f.SetAutocompleteFunc(func(t string) []string { return filesFor(t, kinds) })
	f.SetAutocompletedFunc(func(t string, _, source int) bool {
		if source == tview.AutocompletedNavigate {
			return false
		}
		f.SetText(t)
		return !isFolder(t)
	})
	w.question(text+" ("+strings.Join(kinds, ", ")+")", "Open", f, func(path string) {
		path = fullPath(path)
		w.problem, w.note = "", ""
		data, err := readFile(path)
		if err != nil {
			w.fail(err)
			return
		}
		use(path, data)
	})
}

func readFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 4<<20 {
		return nil, errors.New(filepath.Base(path) + " is not a certificate or profile")
	}
	return os.ReadFile(path)
}

// fullPath understands ~ and what terminals insert for a file that is dropped on them.
func fullPath(t string) string {
	t = strings.TrimSpace(t)
	if len(t) > 1 && (t[0] == '\'' || t[0] == '"') && t[len(t)-1] == t[0] {
		t = t[1 : len(t)-1]
	}
	t = strings.TrimPrefix(t, "file://")
	if home, err := os.UserHomeDir(); err == nil && (t == "~" || strings.HasPrefix(t, "~/")) {
		t = home + t[1:]
	}
	if _, err := os.Stat(t); err != nil {
		if u := strings.ReplaceAll(t, `\`, ""); u != t {
			return u
		}
	}
	return t
}

func shortPath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "/" && (p == home || strings.HasPrefix(p, home+"/")) {
		return "~" + p[len(home):]
	}
	return p
}

func isFolder(t string) bool {
	st, err := os.Stat(fullPath(t))
	return err == nil && st.IsDir()
}

// filesFor lists the folders and the files of these kinds that begin with a path.
func filesFor(t string, kinds []string) (out []string) {
	dir, start := filepath.Split(t)
	if dir == "" {
		return nil
	}
	entries, _ := os.ReadDir(fullPath(dir))
	for _, e := range entries {
		n := e.Name()
		if !strings.HasPrefix(strings.ToLower(n), strings.ToLower(start)) || strings.HasPrefix(n, ".") && !strings.HasPrefix(start, ".") {
			continue
		}
		if isFolder(filepath.Join(dir, n)) {
			out = append(out, dir+n+"/")
		} else if slices.Contains(kinds, strings.ToLower(filepath.Ext(n))) {
			out = append(out, dir+n)
		}
	}
	// The files first, they are what is wanted.
	slices.SortStableFunc(out, func(a, b string) int { return strings.Count(a, "/") - strings.Count(b, "/") })
	if len(out) == 1 && out[0] == t {
		return nil
	}
	return out[:min(len(out), 12)]
}

// ---------- what the window does ----------

func (w *window) fail(err error) {
	w.problem = ""
	if err != nil {
		t := err.Error()
		w.problem = strings.ToUpper(t[:1]) + t[1:]
	}
	w.show()
}

// do runs f in the background and done afterwards, back in the window.
func (w *window) do(f func(*remote) error, done func(error)) {
	if w.working {
		return
	}
	w.working = true
	w.show()
	r := w.r
	go func() {
		err := f(r)
		w.app.QueueUpdateDraw(func() {
			w.working = false
			done(err)
			w.show()
		})
	}()
}

// ask sends a request. ok runs if it worked, otherwise the window shows the problem.
func (w *window) ask(q request, result any, ok func()) {
	w.problem, w.note = "", ""
	w.do(func(r *remote) error { return r.ask(q, result) }, func(err error) {
		w.fail(err)
		if ok != nil && (err == nil || q.Cmd == "autostart") {
			ok()
		}
	})
}

// refresh asks for the certificates and everything else that can have changed.
func (w *window) refresh() {
	var s serviceState
	w.do(func(r *remote) error { return r.ask(request{Cmd: "load", Window: true}, &s) }, func(err error) {
		if err != nil {
			w.fail(err)
			return
		}
		w.use(s, false)
		w.build()
	})
}

func (w *window) toggle() {
	if w.working {
		return
	}
	if w.busy() {
		w.ask(request{Cmd: "disconnect"}, nil, nil)
		return
	}
	w.connect(w.password)
}

func (w *window) connect(password string) {
	w.problem, w.note = "", ""
	var c Config
	q := connectRequest(w.s.Config, password)
	w.do(func(r *remote) error { return r.ask(q, &c) }, func(err error) {
		switch {
		case err == nil:
			w.s.Config, w.saved = c, c
			w.build()
		case errors.As(err, &needPassword{}):
			w.askPassword(err.Error(), w.connect)
		case err.Error() == errNoHelper.Error() && !helperInstalled():
			if w.terminal(installHelper) {
				w.s.Helper = true
				w.later(func() { w.connect(password) })
			}
		default:
			w.fail(err)
		}
	})
}

// terminal gives the terminal to another program, for example sudo.
func (w *window) terminal(f func() error) bool {
	var err error
	w.app.Suspend(func() { fmt.Println(); err = f() })
	w.fail(err)
	return err == nil
}

func (w *window) save(then func()) {
	c := w.s.Config
	if string(jsonLine(c)) == string(jsonLine(w.saved)) {
		if then != nil {
			then()
		}
		return
	}
	w.do(func(r *remote) error { return r.ask(request{Cmd: "save", Config: &c}, nil) }, func(err error) {
		if err != nil {
			w.fail(err)
			return
		}
		w.saved = c
		if then != nil {
			then()
		}
	})
}

// close keeps the changes, also unfinished ones, like the window on macOS. The second time it gives up.
func (w *window) close() {
	if w.closing || w.working {
		w.app.Stop()
		return
	}
	w.closing = true
	w.save(w.app.Stop)
}

func (w *window) loadProfile() {
	w.file("ProfileXML of the user tunnel, or the EAP XML", []string{".xml", ".txt"}, func(path string, data []byte) {
		var v struct {
			Config Config
			Notes  []string
		}
		c := w.s.Config
		w.ask(request{Cmd: "import", Config: &c, Data: data}, &v, func() {
			w.s.Config = v.Config
			w.note = strings.Join(append([]string{"Loaded " + filepath.Base(path) + "."}, v.Notes...), " ")
			w.build()
		})
	})
}

func (w *window) importCA(path string, data []byte) {
	var name string
	w.ask(request{Cmd: "checkCA", Data: data}, &name, func() {
		if name == "" {
			name = filepath.Base(path)
		}
		w.s.Config.CA, w.s.Config.CAName = data, name
		w.build()
	})
}

func (w *window) importCertificate(path string, data []byte, password string) {
	var i importedCertificate
	w.do(func(r *remote) error {
		return r.ask(request{Cmd: "importCertificate", Data: data, Password: password}, &i)
	}, func(err error) {
		if errors.As(err, &needPassword{}) {
			w.askPassword(err.Error()+" "+filepath.Base(path), func(p string) { w.importCertificate(path, data, p) })
			return
		}
		w.fail(err)
		if err == nil {
			useCertificate(&w.s.Config, i, path)
			w.note = i.Note
			w.later(w.refresh)
		}
	})
}

func (w *window) update() {
	w.save(func() {
		w.note = "Updating…"
		w.do(func(r *remote) error { return r.ask(request{Cmd: "update"}, nil) }, func(err error) {
			w.note = ""
			w.fail(err)
			if err == nil {
				w.restart = true
				w.app.Stop()
			}
		})
	})
}

// news shows a message of the service.
func (w *window) news(a answer) {
	w.app.QueueUpdateDraw(func() {
		if a.Log != "" {
			fmt.Fprintln(w.log, a.Log)
		}
		if a.Status == nil {
			return
		}
		before := w.busy()
		w.s.Status = *a.Status
		if w.busy() {
			w.problem = ""
		} else if a.Status.Error != "" {
			w.fail(errors.New(a.Status.Error))
		}
		if w.busy() != before {
			w.build()
		}
		w.show()
	})
}

// watch connects again if the service has stopped, for example after a crash.
func (w *window) watch(r *remote) {
	<-r.ended
	time.Sleep(time.Second)
	n, s, err := openService(true, w.news)
	w.app.QueueUpdateDraw(func() {
		if err != nil {
			w.fail(err)
			return
		}
		w.r = n
		w.use(s, false)
		w.build()
		go w.watch(n)
	})
}

func runWindow() error {
	if _, err := tcell.NewScreen(); err != nil && os.Getenv("TERM") != "dumb" {
		os.Setenv("TERM", "xterm-256color") // an unknown one, almost all understand the same
	}
	if _, err := tcell.NewScreen(); err != nil {
		return errors.New("this terminal cannot show the settings. The commands work here, for example sstpconnect up")
	}
	w := newSettings()
	r, s, err := openService(true, w.news)
	if err != nil {
		return err
	}
	w.r = r
	w.use(s, true)
	w.open(0)
	go w.watch(r)
	end := make(chan os.Signal, 1)
	signal.Notify(end, syscall.SIGTERM, syscall.SIGHUP)
	go func() { <-end; w.app.QueueUpdate(w.close) }()
	if err := w.app.Run(); err != nil {
		return err
	}
	if w.restart { // with the new version
		exe, err := installedPath()
		if err != nil {
			return err
		}
		return syscall.Exec(exe, []string{exe}, os.Environ())
	}
	if w.busy() {
		fmt.Println("The VPN stays connected. To end it: sstpconnect down")
	}
	return nil
}
