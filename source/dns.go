package main

// systemd-resolved asks the same servers for all domains of an interface. If the domains of the VPN
// have different servers, it asks this forwarder instead, which picks the servers by the name.

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const dnsLimit = 3 * time.Second // for one server, then the next one is asked

// dialDNS is replaced in tests.
var dialDNS = func(network, server string) (net.Conn, error) {
	return net.DialTimeout(network, net.JoinHostPort(server, "53"), dnsLimit)
}

// startForwarder listens on the address of this computer in the VPN, on a free port.
func startForwarder(ip netip.Addr, rules []resolver) (addr string, stop func(), err error) {
	u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		return "", nil, err
	}
	addr = u.LocalAddr().String()
	t, err := net.Listen("tcp4", addr)
	if err != nil {
		u.Close()
		return "", nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := u.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if from.Addr().Unmap() != ip { // only for this computer, not for others in the VPN
				continue
			}
			q := slices.Clone(buf[:n])
			go func() {
				if a := forward("udp4", rules, q); a != nil {
					u.WriteToUDPAddrPort(a, from)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := t.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if from, err := netip.ParseAddrPort(c.RemoteAddr().String()); err != nil || from.Addr() != ip {
					return
				}
				for {
					c.SetDeadline(time.Now().Add(10 * time.Second))
					q, err := readDNS(c)
					if err != nil {
						return
					}
					a := forward("tcp4", rules, q)
					if a == nil || writeDNS(c, a) != nil {
						return
					}
				}
			}()
		}
	}()
	return addr, func() { u.Close(); t.Close() }, nil
}

// forward returns the answer of the first server that gives one.
func forward(network string, rules []resolver, q []byte) []byte {
	for _, s := range serversFor(rules, questionName(q)) {
		if a, err := askDNS(network, s, q); err == nil {
			return a
		}
	}
	return nil
}

// serversFor picks the rule with the longest domain that fits.
func serversFor(rules []resolver, name string) (servers []string) {
	longest := 0
	for _, r := range rules {
		if len(r.Domain) > longest && (name == r.Domain || strings.HasSuffix(name, "."+r.Domain)) {
			longest, servers = len(r.Domain), r.Servers
		}
	}
	return servers
}

// questionName returns the name that a DNS message asks for, in lower case.
func questionName(q []byte) string {
	var labels []string
	for i := 12; i < len(q) && q[i] != 0; {
		end := i + 1 + int(q[i])
		if q[i] > 63 || end > len(q) {
			return ""
		}
		labels = append(labels, string(q[i+1:end]))
		i = end
	}
	return strings.ToLower(strings.Join(labels, "."))
}

func askDNS(network, server string, q []byte) ([]byte, error) {
	c, err := dialDNS(network, server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dnsLimit))
	if network == "tcp4" {
		if err := writeDNS(c, q); err != nil {
			return nil, err
		}
		return readDNS(c)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	return buf[:n], err
}

// Over TCP, the length stands in front of every message.

func readDNS(c net.Conn) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeDNS(c net.Conn, b []byte) error {
	_, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}
