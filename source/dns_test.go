package main

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func question(name ...string) []byte {
	q := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range name {
		q = append(append(q, byte(len(l))), l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func TestServersFor(t *testing.T) {
	rules := []resolver{{DNSRule{"corp.test", []string{"a"}}, true}, {DNSRule{"lab.corp.test", []string{"b"}}, false}}
	for name, want := range map[string]string{"corp.test": "a", "x.corp.test": "a", "lab.corp.test": "b", "x.y.lab.corp.test": "b", "xlab.corp.test": "a", "mycorp.test": "", "": ""} {
		got := ""
		if s := serversFor(rules, name); len(s) > 0 {
			got = s[0]
		}
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if n := questionName(question("Srv", "LAB", "corp", "test")); n != "srv.lab.corp.test" {
		t.Error(n)
	}
	for _, q := range [][]byte{nil, make([]byte, 12), append(make([]byte, 12), 5, 'a'), append(make([]byte, 12), 0xc0, 12)} {
		if n := questionName(q); n != "" {
			t.Errorf("%x: %q", q, n)
		}
	}
}

// dnsServer answers every message with its own number at the end, over UDP and TCP.
func dnsServer(t *testing.T, number byte) string {
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", u.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close(); l.Close() })
	go func() {
		buf := make([]byte, 1000)
		for {
			n, from, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			u.WriteTo(append(buf[:n:n], number), from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if q, err := readDNS(c); err == nil {
				writeDNS(c, append(q, number))
			}
			c.Close()
		}
	}()
	return u.LocalAddr().String()
}

func TestForwarder(t *testing.T) {
	servers := map[string]string{"10.0.0.53": dnsServer(t, 1), "10.9.0.54": dnsServer(t, 2)}
	old := dialDNS
	defer func() { dialDNS = old }()
	dialDNS = func(network, server string) (net.Conn, error) {
		if servers[server] == "" {
			return nil, errors.New("no answer")
		}
		return net.Dial(network, servers[server])
	}
	addr, stop, err := startForwarder(netip.MustParseAddr("127.0.0.1"), []resolver{
		{DNSRule{"corp.test", []string{"10.0.0.53"}}, true},
		{DNSRule{"lab.corp.test", []string{"10.9.0.53", "10.9.0.54"}}, false}, // the first one is broken
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp4", "tcp4"} {
		c, err := net.Dial(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		// Both questions over the same connection.
		for number, q := range map[byte][]byte{1: question("www", "corp", "test"), 2: question("www", "lab", "corp", "test")} {
			var a []byte
			if network == "tcp4" {
				err = writeDNS(c, q)
				if err == nil {
					a, err = readDNS(c)
				}
			} else {
				c.Write(q)
				a = make([]byte, 1000)
				var n int
				n, err = c.Read(a)
				a = a[:n]
			}
			if err != nil || len(a) != len(q)+1 || a[len(q)] != number || binary.BigEndian.Uint16(a) != 0xabcd {
				t.Errorf("%s, server %d: %x %v", network, number, a, err)
			}
		}
		c.Close()
	}
	stop()
	if c, err := net.Dial("tcp4", addr); err == nil {
		c.Close()
		t.Error("still listens")
	}
}
