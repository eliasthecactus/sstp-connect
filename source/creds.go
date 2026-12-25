package main

import (
	"crypto"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

type credentials struct {
	identity string
	cert     *tls.Certificate
	roots    *x509.CertPool
	p12Roots []*x509.Certificate // root CAs that were in the .p12 file
}

func parseCerts(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := b
	for {
		var bl *pem.Block
		bl, rest = pem.Decode(rest)
		if bl == nil {
			break
		}
		if bl.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(bl.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) > 0 {
		return out, nil
	}
	return x509.ParseCertificates(b)
}

// loadCredentials prepares the login. sign is used if the private key is in the Keychain.
func loadCredentials(c *Config, sign signFunc) (*credentials, error) {
	cr := &credentials{identity: strings.TrimSpace(c.Username)}
	var err error
	if cr.roots, err = x509.SystemCertPool(); err != nil {
		cr.roots = x509.NewCertPool()
	}
	if len(c.CA) > 0 {
		cas, err := parseCerts(c.CA)
		if err != nil || len(cas) == 0 {
			return nil, fatalf("the root CA file is not a certificate")
		}
		for _, ca := range cas {
			cr.roots.AddCert(ca)
		}
	}
	if c.Method == MethodPEAPMSCHAP {
		if cr.identity == "" || c.Password == "" {
			return nil, fatalf("user name and password are required for this login type")
		}
		return cr, nil
	}
	var key any
	var leaf *x509.Certificate
	var chain []*x509.Certificate
	switch {
	case len(c.Certs) > 0:
		for _, b := range c.Certs {
			x, err := x509.ParseCertificate(b)
			if err != nil {
				return nil, fatalf("cannot read the certificate from the Keychain: %v", err)
			}
			chain = append(chain, x)
		}
		leaf, chain = chain[0], chain[1:]
		key = &remoteKey{leaf.PublicKey, sign}
	case len(c.P12) > 0:
		key, leaf, chain, err = pkcs12.DecodeChain(c.P12, c.P12Password)
		if errors.Is(err, pkcs12.ErrIncorrectPassword) {
			return nil, fatalf("wrong password for the certificate file")
		}
		if err != nil {
			return nil, fatalf("cannot read the certificate file, it must be a .p12/.pfx that includes the private key: %v", err)
		}
		if leaf, chain = matchKey(key, leaf, chain); leaf == nil {
			return nil, fatalf("the certificate file contains no certificate that belongs to its private key")
		}
	default:
		return nil, fatalf("choose a certificate")
	}
	if now := time.Now(); now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return nil, fatalf("your certificate is not valid now (valid %s to %s)", leaf.NotBefore.Format("02.01.2006"), leaf.NotAfter.Format("02.01.2006"))
	}
	tc := &tls.Certificate{PrivateKey: key, Leaf: leaf, Certificate: [][]byte{leaf.Raw}}
	for _, ca := range chain {
		if string(ca.RawIssuer) == string(ca.RawSubject) {
			cr.roots.AddCert(ca)
			cr.p12Roots = append(cr.p12Roots, ca)
		} else {
			tc.Certificate = append(tc.Certificate, ca.Raw)
		}
	}
	cr.cert = tc
	if cr.identity == "" {
		cr.identity = certIdentity(leaf)
	}
	if cr.identity == "" {
		return nil, fatalf("the certificate contains no user name (UPN), enter the user name by hand")
	}
	return cr, nil
}

// matchKey finds the certificate that belongs to the key. The order inside a .p12 is not
// defined, and some exports put the CA certificates first.
func matchKey(key any, first *x509.Certificate, rest []*x509.Certificate) (*x509.Certificate, []*x509.Certificate) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return nil, nil
	}
	var leaf *x509.Certificate
	var chain []*x509.Certificate
	for _, c := range append([]*x509.Certificate{first}, rest...) {
		if leaf == nil && pub.Equal(c.PublicKey) {
			leaf = c
		} else {
			chain = append(chain, c)
		}
	}
	return leaf, chain
}

// certIdentity returns the UPN from the certificate, like Windows does.
func certIdentity(c *x509.Certificate) string {
	upn := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
			continue
		}
		for rest := seq.Bytes; len(rest) > 0; {
			var v asn1.RawValue
			var err error
			if rest, err = asn1.Unmarshal(rest, &v); err != nil {
				break
			}
			if v.Class != asn1.ClassContextSpecific || v.Tag != 0 {
				continue
			}
			var id asn1.ObjectIdentifier
			r, err := asn1.Unmarshal(v.Bytes, &id)
			if err != nil || !id.Equal(upn) {
				continue
			}
			var wrap, s asn1.RawValue
			if _, err := asn1.Unmarshal(r, &wrap); err == nil {
				if _, err := asn1.Unmarshal(wrap.Bytes, &s); err == nil {
					return string(s.Bytes)
				}
			}
		}
	}
	if len(c.EmailAddresses) > 0 {
		return c.EmailAddresses[0]
	}
	return ""
}

func thumb(c *x509.Certificate) string {
	h := sha1.Sum(c.Raw)
	return hex.EncodeToString(h[:])
}

func nameMatches(pattern, name string) bool {
	if strings.EqualFold(pattern, name) {
		return true
	}
	if strings.ContainsAny(pattern, `*+?^$\|()[]`) { // Windows allows regular expressions here
		re, err := regexp.Compile(`(?i)^(?:` + pattern + `)$`)
		return err == nil && re.MatchString(name)
	}
	return false
}

// tlsConfig is used for the login to NPS (not for the outer SSTP connection).
func (cr *credentials) tlsConfig(c *Config, withCert bool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12, // EAP key derivation for TLS 1.3 differs (RFC 9190)
		// EAP has no host name to check, so the full check is done in VerifyConnection.
		InsecureSkipVerify: true,
		VerifyConnection:   func(st tls.ConnectionState) error { return cr.verifyNPS(c, st.PeerCertificates) },
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if withCert && cr.cert != nil {
				return cr.cert, nil
			}
			return &tls.Certificate{}, nil
		},
	}
}

func (cr *credentials) verifyNPS(c *Config, certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return errors.New("login server sent no certificate")
	}
	leaf := certs[0]
	names := append([]string(nil), leaf.DNSNames...)
	if leaf.Subject.CommonName != "" {
		names = append(names, leaf.Subject.CommonName)
	}
	if len(names) == 0 {
		return errors.New("the login server certificate contains no name")
	}
	inter := x509.NewCertPool()
	for _, i := range certs[1:] {
		inter.AddCert(i)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: cr.roots, Intermediates: inter})
	if err != nil {
		return fmt.Errorf("the login server certificate (%s, issued by %s) is not trusted, choose your internal root CA: %w",
			strings.Join(names, ", "), leaf.Issuer.CommonName, err)
	}
	if len(c.ServerNames) == 0 && len(c.RootThumbprints) == 0 {
		return fmt.Errorf("no login server name is set. This server calls itself %q (issued by %s). If that is your NPS, enter this name under \"Server names\"",
			names[0], leaf.Issuer.CommonName)
	}
	if len(c.ServerNames) > 0 {
		ok := false
		for _, p := range c.ServerNames {
			for _, n := range names {
				ok = ok || nameMatches(p, n)
			}
		}
		if !ok {
			return fmt.Errorf("the login server is %s, but only %s is allowed", strings.Join(names, ", "), strings.Join(c.ServerNames, ", "))
		}
	}
	if len(c.RootThumbprints) > 0 {
		for _, ch := range chains {
			for _, x := range ch {
				for _, t := range c.RootThumbprints {
					if t == thumb(x) {
						return nil
					}
				}
			}
		}
		return errors.New("the login server certificate does not come from the root CA named in the profile")
	}
	return nil
}
