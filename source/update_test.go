//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func must(t testing.TB, name string, args ...string) string {
	t.Helper()
	b, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// updateKeys makes a key pair with the same commands as "make update-key".
func updateKeys(t testing.TB) (private, public string) {
	d := t.TempDir()
	private, public = filepath.Join(d, "k.pem"), filepath.Join(d, "k.pub")
	must(t, "/usr/bin/openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", private)
	must(t, "/usr/bin/openssl", "ec", "-in", private, "-pubout", "-out", public)
	return private, public
}

// fakeApp makes a signed app bundle that does nothing.
func fakeApp(t testing.TB, dir, version string) string {
	app := filepath.Join(dir, appName)
	os.MkdirAll(app+"/Contents/MacOS", 0o755)
	b, err := os.ReadFile("../packaging/Info.plist")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(app+"/Contents/Info.plist", bytes.ReplaceAll(b, []byte("VERSION"), []byte(version)), 0o644)
	for _, name := range []string{"sstpconnect", "SSTP Connect"} {
		must(t, "/bin/cp", "/usr/bin/true", app+"/Contents/MacOS/"+name)
		must(t, "/usr/bin/codesign", "--force", "--sign", "-", app+"/Contents/MacOS/"+name)
	}
	must(t, "/usr/bin/codesign", "--force", "--sign", "-", app)
	return app
}

func appVersion(app string) string {
	return strings.TrimSpace(out("/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", app+"/Contents/Info.plist"))
}

type fakeRelease struct {
	version       string
	zip, sig, pub []byte
}

func (f *fakeRelease) serve(t testing.TB) string {
	name := "SSTP-Connect-" + f.version + ".zip"
	var s *httptest.Server
	s = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		down := "/o/r/releases/download/v" + f.version + "/" + name
		switch p := r.URL.Path; {
		case p == "/repos/o/r/releases/latest":
			a := []map[string]string{{"name": name, "browser_download_url": s.URL + down}}
			if f.sig != nil {
				a = append(a, map[string]string{"name": name + ".sig", "browser_download_url": s.URL + down + ".sig"})
			}
			json.NewEncoder(w).Encode(map[string]any{"tag_name": "v" + f.version, "assets": a})
		case p == "/o/r/releases/latest":
			http.Redirect(w, r, "/o/r/releases/tag/v"+f.version, http.StatusFound)
		case p == "/o/r/releases/tag/v"+f.version:
			io.WriteString(w, "page")
		case p == down:
			w.Write(f.zip)
		case p == down+".sig" && f.sig != nil:
			w.Write(f.sig)
		case p == "/o/r/main/source/update_key.pub":
			w.Write(f.pub)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func newRelease(t testing.TB, version, content string) *fakeRelease {
	private, public := updateKeys(t)
	d := t.TempDir()
	zip := filepath.Join(d, "a.zip")
	must(t, "/usr/bin/ditto", "-c", "-k", "--keepParent", fakeApp(t, d, content), zip)
	must(t, "/usr/bin/openssl", "dgst", "-sha256", "-sign", private, "-out", zip+".sig", zip)
	f := &fakeRelease{version: version}
	f.zip, _ = os.ReadFile(zip)
	f.sig, _ = os.ReadFile(zip + ".sig")
	f.pub, _ = os.ReadFile(public)
	return f
}

var updateCases = map[string]struct {
	change func(*testing.T, *fakeRelease)
	inApp  string // expected message in the app
	script string // and in the install script
}{
	"good":            {nil, "", "Updated SSTP Connect from 0.3.0 to 0.10.0."},
	"changed file":    {func(_ *testing.T, f *fakeRelease) { f.zip[len(f.zip)/2] ^= 1 }, "signature of the update is wrong", "signature is wrong"},
	"foreign key":     {func(t *testing.T, f *fakeRelease) { f.sig = newRelease(t, "0.10.0", "0.10.0").sig }, "signature of the update is wrong", "signature is wrong"},
	"empty signature": {func(_ *testing.T, f *fakeRelease) { f.sig = []byte{} }, "signature of the update is wrong", "signature is wrong"},
	"not signed":      {func(_ *testing.T, f *fakeRelease) { f.sig = nil }, "has no signed app", "the release is not signed"},
	"old in disguise": {func(t *testing.T, f *fakeRelease) { *f = *newRelease(t, "0.10.0", "0.1.0") }, "contains 0.1.0", "contains another version"},
}

func onlyApp(t *testing.T, dir, version string) {
	t.Helper()
	e, _ := os.ReadDir(dir)
	if len(e) != 1 || appVersion(filepath.Join(dir, appName)) != version {
		t.Fatalf("version %q, files %v", appVersion(filepath.Join(dir, appName)), e)
	}
	must(t, "/usr/bin/codesign", "--verify", "--strict", filepath.Join(dir, appName))
}

func TestUpdate(t *testing.T) {
	defer func(v, r, a string, k []byte) { version, repo, apiBase, updateKey = v, r, a, k }(version, repo, apiBase, updateKey)
	version, repo = "0.3.0", "o/r"
	for name, x := range updateCases {
		t.Run(name, func(t *testing.T) {
			f := newRelease(t, "0.10.0", "0.10.0")
			updateKey = f.pub
			if x.change != nil {
				pub := f.pub
				x.change(t, f)
				if name != "old in disguise" { // that one is signed with the right key
					f.pub = pub
				}
				updateKey = f.pub
			}
			apiBase = f.serve(t)
			dir := t.TempDir()
			app := fakeApp(t, dir, "0.3.0")
			r, err := latestRelease(context.Background())
			if err != nil || !newer(r.Version, version) {
				t.Fatal(r, err)
			}
			err = installUpdate(context.Background(), r, app)
			if x.inApp == "" {
				if err != nil {
					t.Fatal(err)
				}
				onlyApp(t, dir, "0.10.0")
				return
			}
			if err == nil || !strings.Contains(err.Error(), x.inApp) {
				t.Fatalf("got %v, want %q", err, x.inApp)
			}
			onlyApp(t, dir, "0.3.0")
		})
	}
	apiBase = (&fakeRelease{version: "1.0"}).serve(t)
	if _, err := latestRelease(context.Background()); err == nil || !strings.Contains(err.Error(), "no valid version") {
		t.Error(err)
	}
	repo = "o/none"
	if _, err := latestRelease(context.Background()); err == nil || !strings.Contains(err.Error(), "must be public") {
		t.Error(err)
	}
	apiBase = "https://api.github.com"
	if _, err := fetch(context.Background(), "http://127.0.0.1/x", 10); err == nil || !strings.Contains(err.Error(), "insecure") {
		t.Error(err)
	}
}

func TestInstallScript(t *testing.T) {
	run := func(f *fakeRelease, dir string) string {
		c := exec.Command("/bin/sh", "../install.sh")
		c.Env = append(os.Environ(), "REPO=o/r", "APP_DIR="+dir, "SSTP_TEST_URL="+f.serve(t), "PATH=/usr/bin:/bin:/usr/sbin:/sbin")
		b, err := c.CombinedOutput()
		if (err != nil) != strings.Contains(string(b), "ERROR:") {
			t.Fatalf("%v, but: %s", err, b)
		}
		return string(b)
	}
	for name, x := range updateCases {
		t.Run(name, func(t *testing.T) {
			f := newRelease(t, "0.10.0", "0.10.0")
			if x.change != nil {
				x.change(t, f)
			}
			dir := t.TempDir()
			fakeApp(t, dir, "0.3.0")
			if o := run(f, dir); !strings.Contains(o, x.script) {
				t.Fatalf("got %s, want %q", o, x.script)
			}
			if x.inApp == "" {
				onlyApp(t, dir, "0.10.0")
				if o := run(f, dir); !strings.Contains(o, "0.10.0 is already installed") {
					t.Fatal(o)
				}
			} else {
				onlyApp(t, dir, "0.3.0")
			}
		})
	}
	dir := t.TempDir()
	if o := run(newRelease(t, "0.10.0", "0.10.0"), dir); !strings.Contains(o, "Installed SSTP Connect 0.10.0") {
		t.Fatal(o)
	}
	onlyApp(t, dir, "0.10.0")
}

func TestNewer(t *testing.T) {
	for _, x := range []struct {
		a, b string
		want bool
	}{{"0.3.1", "0.3.0", true}, {"0.10.0", "0.9.9", true}, {"1.0.0", "0.99.99", true}, {"0.3.0", "0.3.0", false}, {"0.2.9", "0.3.0", false},
		{"1.0.0-rc1", "0.3.0", false}, {"", "0.3.0", false}, {"1.0.0", "dev", false}} {
		if newer(x.a, x.b) != x.want {
			t.Errorf("%+v", x)
		}
	}
}
