package main

// Updates from GitHub releases. Part of this program runs as root, so a release is only installed
// if it is signed with the update key. The public half is built into the app, so a release file
// that was swapped or uploaded by somebody without the private half is refused.

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Set by the Makefile.
var (
	version = "dev"
	repo    = ""
	apiBase = "https://api.github.com"
)

//go:embed update_key.pub
var updateKey []byte

const (
	appName      = "SSTP Connect.app"
	maxUpdate    = 100 << 20
	installHint  = "use the install script instead, see the README"
	updateUA     = "sstp-connect"
	assetPattern = "SSTP-Connect-%s.zip"
)

type release struct {
	Version  string
	Page     string
	zip, sig string
}

var versionRe = regexp.MustCompile(`^(\d{1,6})\.(\d{1,6})\.(\d{1,6})$`)

// newer reports whether version a is higher than b. Anything that is not x.y.z is never newer.
func newer(a, b string) bool {
	x, y := versionRe.FindStringSubmatch(a), versionRe.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}

func parseUpdateKey(b []byte) (*ecdsa.PublicKey, error) {
	if bl, _ := pem.Decode(b); bl != nil {
		if k, err := x509.ParsePKIXPublicKey(bl.Bytes); err == nil {
			if k, ok := k.(*ecdsa.PublicKey); ok {
				return k, nil
			}
		}
	}
	return nil, errors.New("this build has no update key")
}

// updatesReady is an error for builds that cannot update themselves.
func updatesReady() error {
	if !versionRe.MatchString(version) || repo == "" {
		return errors.New("this is a development build without updates")
	}
	_, err := parseUpdateKey(updateKey)
	return err
}

func fetch(ctx context.Context, link string, limit int64) ([]byte, error) {
	base, _ := url.Parse(apiBase)
	safe := func(u *url.URL) error {
		if u.Scheme != base.Scheme { // https, also after a redirect
			return errors.New("refused an insecure download address")
		}
		return nil
	}
	u, err := url.Parse(link)
	if err == nil {
		err = safe(u)
	}
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", link, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", updateUA)
	c := &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("too many redirects")
		}
		return safe(r.URL)
	}}
	r, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach GitHub: %w", err)
	}
	defer r.Body.Close()
	switch r.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.New("no release found on GitHub. The repository must be public for updates")
	case http.StatusForbidden, http.StatusTooManyRequests:
		return nil, errors.New("GitHub refuses more requests for now, try again in an hour")
	default:
		return nil, errors.New("GitHub answered: " + r.Status)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("the download is too large")
	}
	return b, err
}

func latestRelease(ctx context.Context) (*release, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	b, err := fetch(ctx, apiBase+"/repos/"+repo+"/releases/latest", 1<<20)
	if err != nil {
		return nil, err
	}
	var j struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, errors.New("GitHub sent an answer that cannot be read")
	}
	r := &release{Version: strings.TrimPrefix(j.Tag, "v")}
	if !versionRe.MatchString(r.Version) {
		return nil, fmt.Errorf("the newest release has no valid version (%q)", j.Tag)
	}
	r.Page = "https://github.com/" + repo + "/releases/tag/v" + r.Version
	name := fmt.Sprintf(assetPattern, r.Version)
	for _, a := range j.Assets {
		switch a.Name {
		case name:
			r.zip = a.URL
		case name + ".sig":
			r.sig = a.URL
		}
	}
	return r, nil
}

// checkSignature accepts what "openssl dgst -sha256 -sign" writes.
func checkSignature(key, data, sig []byte) error {
	k, err := parseUpdateKey(key)
	if err != nil {
		return err
	}
	h := sha256.Sum256(data)
	if !ecdsa.VerifyASN1(k, h[:], sig) {
		return errors.New("the signature of the update is wrong, nothing was installed")
	}
	return nil
}

// bundlePath returns the app that contains the running program.
func bundlePath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	app := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if !strings.HasSuffix(app, ".app") {
		return "", errors.New("the program does not run from an app, " + installHint)
	}
	if strings.Contains(app, "/AppTranslocation/") {
		return "", errors.New("move SSTP Connect to the Applications folder first")
	}
	return app, nil
}

// installUpdate downloads and checks a release and puts it in place of the app.
func installUpdate(ctx context.Context, r *release, app string) error {
	if r.zip == "" || r.sig == "" {
		return fmt.Errorf("release %s has no signed app", r.Version)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	sig, err := fetch(ctx, r.sig, 1<<10)
	if err != nil {
		return err
	}
	data, err := fetch(ctx, r.zip, maxUpdate)
	if err != nil {
		return err
	}
	if err := checkSignature(updateKey, data, sig); err != nil {
		return err
	}
	// Next to the app, so that the exchange is a rename on the same disk.
	tmp, err := os.MkdirTemp(filepath.Dir(app), ".sstp-connect-update-")
	if err != nil {
		return fmt.Errorf("no permission to change %s, %s", filepath.Dir(app), installHint)
	}
	defer os.RemoveAll(tmp)
	file, fresh, old := filepath.Join(tmp, "update.zip"), filepath.Join(tmp, "new", appName), filepath.Join(tmp, "old.app")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return err
	}
	run := func(name string, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("the update is damaged: %s", strings.TrimSpace(string(out)))
		}
		return strings.TrimSpace(string(out)), nil
	}
	if _, err := run("/usr/bin/ditto", "-x", "-k", file, filepath.Dir(fresh)); err != nil {
		return err
	}
	// An old release that is offered under a new number has a valid signature too.
	v, err := run("/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", filepath.Join(fresh, "Contents/Info.plist"))
	if err != nil {
		return err
	}
	if v != r.Version {
		return fmt.Errorf("the release says %s but contains %s, nothing was installed", r.Version, v)
	}
	if _, err := run("/usr/bin/codesign", "--verify", "--strict", fresh); err != nil {
		return err
	}
	if err := os.Rename(app, old); err != nil {
		return fmt.Errorf("cannot replace the app (%v), %s", err, installHint)
	}
	if err := os.Rename(fresh, app); err != nil {
		if back := os.Rename(old, app); back != nil {
			return fmt.Errorf("cannot install the update (%v) and cannot restore the app (%v), %s", err, back, installHint)
		}
		return fmt.Errorf("cannot install the update (%v), the app is unchanged", err)
	}
	return nil
}

func runUpdate() error {
	if err := updatesReady(); err != nil {
		return err
	}
	r, err := latestRelease(context.Background())
	if err != nil {
		return err
	}
	if !newer(r.Version, version) {
		fmt.Println("SSTP Connect", version, "is up to date")
		return nil
	}
	if runtime.GOOS != "darwin" {
		fmt.Println("Version", r.Version, "is available:", r.Page)
		return nil
	}
	app, err := bundlePath()
	if err != nil {
		return err
	}
	fmt.Println("Updating from", version, "to", r.Version)
	if err := installUpdate(context.Background(), r, app); err != nil {
		return err
	}
	fmt.Println("Done. If SSTP Connect is open, quit it and open it again.")
	return nil
}
