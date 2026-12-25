package main

import (
	"bytes"
	"crypto/des"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// EAP-MSCHAPv2 peer (RFC 2759, RFC 3079).
type mschapPeer struct {
	user, pass string
	ntResp     []byte
	authResp   string
	ok         bool
}

func ntHash(pass string) []byte {
	h := md4.New()
	for _, c := range utf16.Encode([]rune(pass)) {
		h.Write([]byte{byte(c), byte(c >> 8)})
	}
	return h.Sum(nil)
}

func md4sum(b []byte) []byte { h := md4.New(); h.Write(b); return h.Sum(nil) }

func sha(parts ...[]byte) []byte {
	h := sha1.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func desEnc(k7, in []byte) []byte {
	k := make([]byte, 8)
	var v uint64
	for _, b := range k7 {
		v = v<<8 | uint64(b)
	}
	for i := range k {
		k[i] = byte(v>>(49-7*i)) << 1
	}
	c, _ := des.NewCipher(k)
	out := make([]byte, 8)
	c.Encrypt(out, in)
	return out
}

func bareUser(u string) string {
	if i := strings.LastIndex(u, `\`); i >= 0 {
		return u[i+1:]
	}
	return u
}

func ntResponse(authCh, peerCh []byte, user, pass string) []byte {
	ch := sha(peerCh, authCh, []byte(bareUser(user)))[:8]
	z := make([]byte, 21)
	copy(z, ntHash(pass))
	return append(append(desEnc(z[:7], ch), desEnc(z[7:14], ch)...), desEnc(z[14:], ch)...)
}

func authenticatorResponse(authCh, peerCh, ntResp []byte, user, pass string) string {
	d := sha(md4sum(ntHash(pass)), ntResp, []byte("Magic server to client signing constant"))
	ch := sha(peerCh, authCh, []byte(bareUser(user)))[:8]
	d = sha(d, ch, []byte("Pad to make it do more than one iteration"))
	return "S=" + strings.ToUpper(hex.EncodeToString(d))
}

func (m *mschapPeer) handle(d []byte) ([]byte, error) {
	if len(d) < 1 {
		return nil, errors.New("short MSCHAPv2 packet")
	}
	switch d[0] {
	case 1: // challenge
		if len(d) < 21 || d[4] != 16 {
			return nil, errors.New("bad MSCHAPv2 challenge")
		}
		if m.ntResp != nil {
			return nil, fatalf("wrong user name or password")
		}
		authCh, peerCh := d[5:21], make([]byte, 16)
		rand.Read(peerCh)
		m.ntResp = ntResponse(authCh, peerCh, m.user, m.pass)
		m.authResp = authenticatorResponse(authCh, peerCh, m.ntResp, m.user, m.pass)
		r := []byte{2, d[1], 0, 0, 49}
		r = append(append(r, peerCh...), make([]byte, 8)...)
		r = append(append(r, m.ntResp...), 0)
		r = append(r, m.user...)
		binary.BigEndian.PutUint16(r[2:], uint16(len(r)))
		return r, nil
	case 3: // success
		if m.ntResp == nil || len(d) < 4 || !bytes.HasPrefix(bytes.ToUpper(d[4:]), []byte(m.authResp)) {
			return nil, fatalf("the server could not prove that it knows the password")
		}
		m.ok = true
		return []byte{3}, nil
	case 4:
		msg := ""
		if len(d) > 4 {
			msg = string(d[4:])
		}
		switch {
		case strings.Contains(msg, "E=648"):
			return nil, fatalf("the password has expired, change it first")
		case strings.Contains(msg, "E=647"):
			return nil, fatalf("the account is disabled")
		case strings.Contains(msg, "E=649"):
			return nil, fatalf("the account has no dial-in permission")
		}
		return nil, fatalf("wrong user name or password (%s)", msg)
	}
	return nil, errors.New("unknown MSCHAPv2 message")
}

// keys returns the client's MasterSendKey | MasterReceiveKey.
func (m *mschapPeer) keys() []byte {
	mk := sha(md4sum(ntHash(m.pass)), m.ntResp, []byte("This is the MPPE Master Key"))[:16]
	pad1, pad2 := make([]byte, 40), bytes.Repeat([]byte{0xf2}, 40)
	send := []byte("On the client side, this is the send key; on the server side, it is the receive key.")
	recv := []byte("On the client side, this is the receive key; on the server side, it is the send key.")
	return append(sha(mk, pad1, send, pad2)[:16], sha(mk, pad1, recv, pad2)[:16]...)
}
