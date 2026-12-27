package main

// Certificates and passwords of the user. The secrets are in the keyring of the desktop (GNOME Keyring,
// KWallet), which is unlocked by the login. Without a keyring, for example on a server, the private key
// stays in a .p12 file that is encrypted with the password of the user.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// identity is a certificate with its private key, as the window shows it.
type identity struct {
	ID      string    `json:"id"` // SHA-256 of the certificate
	Name    string    `json:"name"`
	Issuer  string    `json:"issuer"`
	Expires time.Time `json:"expires"`
	Locked  bool      `json:"locked"` // needs its password for each connection
}

func (i identity) expired() bool { return time.Now().After(i.Expires) }

// needPassword is an error that a password can solve.
type needPassword struct{ text string }

func (e needPassword) Error() string { return e.text }

// keystore is the folder with the certificates. They are public, only the keys are secret.
type keystore struct{ dir string }

func (k keystore) path(id, kind string) string {
	return filepath.Join(k.dir, filepath.Base(id)+kind)
}

func (k keystore) chain(id string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(k.path(id, ".pem"))
	if err != nil {
		return nil, errors.New("choose a certificate")
	}
	c, err := parseCerts(b)
	if err == nil && len(c) == 0 {
		err = errors.New("the file of the certificate is empty")
	}
	return c, err
}

func (k keystore) list() []identity {
	out := []identity{}
	files, _ := filepath.Glob(filepath.Join(k.dir, "*.pem"))
	for _, f := range files {
		id := strings.TrimSuffix(filepath.Base(f), ".pem")
		c, err := k.chain(id)
		if err != nil {
			continue
		}
		name := c[0].Subject.CommonName
		if name == "" {
			name = certIdentity(c[0])
		}
		_, err = os.Stat(k.path(id, ".p12"))
		out = append(out, identity{id, name, c[0].Issuer.CommonName, c[0].NotAfter, err == nil})
	}
	slices.SortFunc(out, func(a, b identity) int { // the expired ones last
		if a.expired() != b.expired() {
			if a.expired() {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

func certificateItem(id string) map[string]string {
	return map[string]string{"application": "sstpconnect", "certificate": id}
}

func passwordItem(c *Config) map[string]string {
	return map[string]string{"application": "sstpconnect", "account": c.Username + "@" + c.Server}
}

// add stores the certificate of a .p12 file.
func (k keystore) add(cr *credentials, password string) error {
	if err := os.MkdirAll(k.dir, 0o700); err != nil {
		return err
	}
	leaf := cr.cert.Leaf
	id := fingerprint(leaf)
	ring, err := openKeyring()
	switch {
	case err == nil:
		defer ring.close()
		der, err := x509.MarshalPKCS8PrivateKey(cr.cert.PrivateKey)
		if err != nil {
			return err
		}
		if err := ring.set("SSTP Connect: "+leaf.Subject.CommonName, certificateItem(id), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
			return err
		}
		os.Remove(k.path(id, ".p12"))
	case errors.Is(err, errNoKeyring):
		if password == "" {
			return errors.New("this computer has no keyring, so the key needs a password. Export the certificate again with one")
		}
		b, err := pkcs12.Modern.Encode(cr.cert.PrivateKey, leaf, cr.between(), password)
		if err != nil {
			return err
		}
		if err := os.WriteFile(k.path(id, ".p12"), b, 0o600); err != nil {
			return err
		}
	default:
		return err
	}
	var chain []byte
	for _, c := range append([]*x509.Certificate{leaf}, cr.between()...) {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return os.WriteFile(k.path(id, ".pem"), chain, 0o600)
}

func (k keystore) remove(id string) error {
	if _, err := os.Stat(k.path(id, ".p12")); err != nil {
		ring, err := openKeyring()
		if err != nil {
			return err
		}
		defer ring.close()
		if err := ring.remove(certificateItem(id)); err != nil {
			return err
		}
	}
	os.Remove(k.path(id, ".p12"))
	return os.Remove(k.path(id, ".pem"))
}

// open returns the private key and the certificates for a login.
func (k keystore) open(id, password string) (crypto.Signer, [][]byte, error) {
	chain, err := k.chain(id)
	if err != nil {
		return nil, nil, err
	}
	var key any
	if b, err := os.ReadFile(k.path(id, ".p12")); err == nil {
		name := chain[0].Subject.CommonName
		if password == "" {
			return nil, nil, needPassword{"Password of the certificate " + name}
		}
		if key, _, _, err = pkcs12.DecodeChain(b, password); errors.Is(err, pkcs12.ErrIncorrectPassword) {
			return nil, nil, needPassword{"That was wrong. Password of the certificate " + name}
		} else if err != nil {
			return nil, nil, err
		}
	} else {
		ring, err := openKeyring()
		if errors.Is(err, errNoKeyring) {
			return nil, nil, errors.New("the key is in the keyring, which is locked. Log in to the desktop first, or import the certificate again")
		}
		if err != nil {
			return nil, nil, err
		}
		defer ring.close()
		b, err := ring.get(certificateItem(id))
		if err != nil {
			return nil, nil, err
		}
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, nil, errors.New("the private key is not in the keyring any more. Import the certificate again")
		}
		if key, err = x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
			return nil, nil, err
		}
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("keys of type %T are not supported", key)
	}
	var certs [][]byte
	for _, c := range chain {
		certs = append(certs, c.Raw)
	}
	return signer, certs, nil
}

// signDigest signs for the TLS login. The names of the schemes are those of remoteKey.
func signDigest(key crypto.Signer, scheme string, digest []byte) ([]byte, error) {
	kind, name, _ := strings.Cut(scheme, "-")
	hash, ok := map[string]crypto.Hash{"sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}[name]
	if !ok {
		return nil, errors.New("unknown signature type " + scheme)
	}
	switch key.(type) {
	case *rsa.PrivateKey:
		if kind == "pss" {
			return key.Sign(rand.Reader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash})
		}
		if kind == "pkcs1" {
			return key.Sign(rand.Reader, digest, hash)
		}
	case *ecdsa.PrivateKey:
		if kind == "ecdsa" {
			return key.Sign(rand.Reader, digest, hash)
		}
	}
	return nil, errors.New("the key does not fit the signature type " + scheme)
}

// ---------- the Secret Service of freedesktop.org ----------

const (
	secretName   = "org.freedesktop.secrets"
	secretPath   = "/org/freedesktop/secrets"
	secretIface  = "org.freedesktop.Secret."
	promptLimit  = 2 * time.Minute
	keyringLimit = 25 * time.Second
)

var errNoKeyring = errors.New("this computer has no keyring for passwords")

type keyring struct {
	bus     *dbus.Conn
	session dbus.ObjectPath
}

type secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// openKeyring returns errNoKeyring if there is none, or if it is locked and nobody can be asked.
func openKeyring() (*keyring, error) {
	bus, err := sessionBus()
	if err != nil {
		return nil, errNoKeyring
	}
	k := &keyring{bus: bus}
	// Without a desktop, a question would start a keyring that nobody can unlock.
	if runs := false; !hasDisplay() && (bus.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, secretName).Store(&runs) != nil || !runs) {
		bus.Close()
		return nil, errNoKeyring
	}
	var none dbus.Variant
	if err := k.call(secretPath, "Service.OpenSession", "plain", dbus.MakeVariant("")).Store(&none, &k.session); err != nil {
		bus.Close()
		return nil, errNoKeyring
	}
	if !hasDisplay() {
		c, err := k.collection()
		if err == nil && c != "/" {
			var locked dbus.Variant
			locked, err = bus.Object(secretName, c).GetProperty(secretIface + "Collection.Locked")
			if err == nil && locked.Value() == false {
				return k, nil
			}
		}
		bus.Close()
		return nil, errNoKeyring
	}
	return k, nil
}

func hasDisplay() bool { return os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DISPLAY") != "" }

func (k *keyring) close() { k.bus.Close() }

func (k *keyring) call(path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	c := k.bus.Object(secretName, path).Go(secretIface+method, 0, make(chan *dbus.Call, 1), args...)
	select {
	case <-c.Done:
	case <-time.After(keyringLimit):
		return &dbus.Call{Err: errors.New("the keyring does not answer")}
	}
	return c
}

func (k *keyring) collection() (c dbus.ObjectPath, err error) {
	err = k.call(secretPath, "Service.ReadAlias", "default").Store(&c)
	return c, err
}

// ask lets the keyring ask the user, for example for its password.
func (k *keyring) ask(prompt dbus.ObjectPath) (dbus.Variant, error) {
	var none dbus.Variant
	if prompt == "/" {
		return none, nil
	}
	signals := make(chan *dbus.Signal, 10)
	k.bus.Signal(signals)
	defer k.bus.RemoveSignal(signals)
	if err := k.bus.AddMatchSignal(dbus.WithMatchObjectPath(prompt), dbus.WithMatchInterface(secretIface+"Prompt")); err != nil {
		return none, err
	}
	if err := k.call(prompt, "Prompt.Prompt", "").Err; err != nil {
		return none, err
	}
	limit := time.After(promptLimit)
	for {
		select {
		case s := <-signals:
			if s == nil {
				return none, errors.New("the keyring has stopped")
			}
			if s.Path != prompt || len(s.Body) != 2 {
				continue
			}
			if dismissed, _ := s.Body[0].(bool); dismissed {
				return none, errors.New("access to the keyring was refused")
			}
			v, _ := s.Body[1].(dbus.Variant)
			return v, nil
		case <-limit:
			return none, errors.New("the keyring was not unlocked in time")
		}
	}
}

func (k *keyring) unlock(paths ...dbus.ObjectPath) error {
	var open []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := k.call(secretPath, "Service.Unlock", paths).Store(&open, &prompt); err != nil {
		return err
	}
	_, err := k.ask(prompt)
	return err
}

func (k *keyring) find(attributes map[string]string) ([]dbus.ObjectPath, error) {
	var open, locked []dbus.ObjectPath
	if err := k.call(secretPath, "Service.SearchItems", attributes).Store(&open, &locked); err != nil {
		return nil, err
	}
	if len(locked) > 0 {
		if err := k.unlock(locked...); err != nil {
			return nil, err
		}
	}
	return append(open, locked...), nil
}

// get returns nil if there is no such secret.
func (k *keyring) get(attributes map[string]string) ([]byte, error) {
	items, err := k.find(attributes)
	if err != nil || len(items) == 0 {
		return nil, err
	}
	var s secret
	err = k.call(items[0], "Item.GetSecret", k.session).Store(&s)
	return s.Value, err
}

func (k *keyring) set(label string, attributes map[string]string, value []byte) error {
	c, err := k.collection()
	if err != nil {
		return err
	}
	var prompt dbus.ObjectPath
	if c == "/" { // the first secret of this user
		if err := k.call(secretPath, "Service.CreateCollection", map[string]dbus.Variant{secretIface + "Collection.Label": dbus.MakeVariant("Login")}, "default").Store(&c, &prompt); err != nil {
			return err
		}
		v, err := k.ask(prompt)
		if err != nil {
			return err
		}
		if p, ok := v.Value().(dbus.ObjectPath); ok && c == "/" {
			c = p
		}
	} else if err := k.unlock(c); err != nil {
		return err
	}
	var item dbus.ObjectPath
	properties := map[string]dbus.Variant{secretIface + "Item.Label": dbus.MakeVariant(label), secretIface + "Item.Attributes": dbus.MakeVariant(attributes)}
	if err := k.call(c, "Collection.CreateItem", properties, secret{k.session, []byte{}, value, "text/plain"}, true).Store(&item, &prompt); err != nil {
		return err
	}
	_, err = k.ask(prompt)
	return err
}

func (k *keyring) remove(attributes map[string]string) error {
	items, err := k.find(attributes)
	if err != nil {
		return err
	}
	for _, i := range items {
		var prompt dbus.ObjectPath
		if err := k.call(i, "Item.Delete").Store(&prompt); err != nil {
			return err
		}
		if _, err := k.ask(prompt); err != nil {
			return err
		}
	}
	return nil
}
