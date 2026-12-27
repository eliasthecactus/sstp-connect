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
	"regexp"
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
	maxUpdate   = 100 << 20
	installHint = "use the install script instead, see the README"
	updateUA    = "sstp-connect"
)

type release struct {
	Version   string
	Page      string
	file, sig string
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
	name := assetName(r.Version)
	for _, a := range j.Assets {
		switch a.Name {
		case name:
			r.file = a.URL
		case name + ".sig":
			r.sig = a.URL
		}
	}
	return r, nil
}

// download loads a release and checks its signature.
func (r *release) download(ctx context.Context) ([]byte, error) {
	if r.file == "" || r.sig == "" {
		return nil, fmt.Errorf("release %s has no signed app for this computer", r.Version)
	}
	sig, err := fetch(ctx, r.sig, 1<<10)
	if err != nil {
		return nil, err
	}
	data, err := fetch(ctx, r.file, maxUpdate)
	if err != nil {
		return nil, err
	}
	return data, checkSignature(updateKey, data, sig)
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
	app, err := installedPath()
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
