package main

// The private key stays in the Keychain of the user, but the TLS login runs in the helper, as root.
// So the helper asks for each signature: helper -> agent -> app -> Keychain.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

type signRequest struct {
	ID     int    `json:"id"`
	Scheme string `json:"scheme"` // for example pss-sha256
	Digest []byte `json:"digest"`
}

type signAnswer struct {
	ID    int    `json:"id"`
	Sig   []byte `json:"sig"`
	Error string `json:"error,omitempty"`
}

type signFunc func(scheme string, digest []byte) ([]byte, error)

// remoteKey is a private key that somebody else holds.
type remoteKey struct {
	public crypto.PublicKey
	sign   signFunc
}

func (k *remoteKey) Public() crypto.PublicKey { return k.public }

func (k *remoteKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k.sign == nil {
		return nil, errors.New("the private key is not available")
	}
	kind := ""
	switch k.public.(type) {
	case *rsa.PublicKey:
		kind = "pkcs1"
		if _, ok := opts.(*rsa.PSSOptions); ok {
			kind = "pss"
		}
	case *ecdsa.PublicKey:
		kind = "ecdsa"
	default:
		return nil, fmt.Errorf("keys of type %T are not supported", k.public)
	}
	hash, ok := map[crypto.Hash]string{crypto.SHA256: "sha256", crypto.SHA384: "sha384", crypto.SHA512: "sha512"}[opts.HashFunc()]
	if !ok {
		return nil, errors.New("the server asks for an outdated signature type")
	}
	return k.sign(kind+"-"+hash, digest)
}

// signDesk matches answers to the signatures that were asked for.
type signDesk struct {
	mu   sync.Mutex
	next int
	open map[int]chan signAnswer
	ask  func(signRequest)
	done <-chan struct{} // closed when the user disconnects
}

func (d *signDesk) sign(scheme string, digest []byte) ([]byte, error) {
	ch := make(chan signAnswer, 1)
	d.mu.Lock()
	if d.open == nil {
		d.open = map[int]chan signAnswer{}
	}
	d.next++
	id := d.next
	d.open[id] = ch
	d.mu.Unlock()
	defer func() { d.mu.Lock(); delete(d.open, id); d.mu.Unlock() }()
	d.ask(signRequest{id, scheme, digest})
	select {
	case a := <-ch:
		if a.Error != "" {
			return nil, errors.New(a.Error)
		}
		return a.Sig, nil
	case <-d.done:
		return nil, errors.New("disconnected")
	case <-time.After(45 * time.Second):
		return nil, errors.New("the Keychain did not answer")
	}
}

func (d *signDesk) answer(a signAnswer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ch := d.open[a.ID]; ch != nil {
		ch <- a
		delete(d.open, a.ID)
	}
}
