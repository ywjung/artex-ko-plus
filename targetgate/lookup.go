package targetgate

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const typeSVCB, typeHTTPS = dnsmessage.Type(64), dnsmessage.Type(65) // with addresses in them, as hints

// lookup is what the name servers said about a name.
type lookup struct {
	addrs   []netip.Addr
	aliases []string // the names on the way to the addresses
	at      time.Time
}

// lookup asks for a name, once a minute at most.
func (g *Gate) lookup(ctx context.Context, host string) lookup {
	g.mu.Lock()
	known, ok := g.names[host]
	g.mu.Unlock()
	if ok && time.Since(known.at) < lookupTTL {
		return known
	}
	addrs, aliases, err := g.look(ctx, host)
	found := lookup{addrs, aliases, time.Now()}
	if err != nil && ctx.Err() != nil {
		return found // ran out of time: do not remember it as unknown
	}
	g.mu.Lock()
	if len(g.names) > 4096 {
		g.names = map[string]lookup{}
	}
	g.names[host] = found
	g.mu.Unlock()
	return found
}

// look resolves a name and listens to the answers: they tell the names on the way to an
// address, which package net keeps to itself.
func look(ctx context.Context, host string) (addrs []netip.Addr, aliases []string, err error) {
	var mu sync.Mutex
	var heard lookup
	hear := func(answer []byte) {
		addrs, aliases := ReadAnswer(answer)
		mu.Lock()
		defer mu.Unlock()
		heard.addrs, heard.aliases = append(heard.addrs, addrs...), append(heard.aliases, aliases...)
	}
	dial := net.DefaultResolver.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if packets, ok := c.(*net.UDPConn); ok {
			return heardPackets{packets, hear}, nil
		}
		return &heardStream{Conn: c, hear: hear}, nil
	}}
	addrs, err = r.LookupNetIP(ctx, "ip", host)
	mu.Lock()
	if err != nil && len(heard.addrs) > 0 { // the server kept silent about the other kind of address
		addrs, err = slices.Clone(heard.addrs), nil
	}
	aliases = slices.Clone(heard.aliases)
	mu.Unlock()
	// The system may know more: the name servers of a VPN, or the names of this network.
	if ctx.Err() == nil && (err != nil || runtime.GOOS != "linux") {
		if more, moreErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host); moreErr == nil {
			addrs, err = append(addrs, more...), nil
		}
	}
	return addrs, aliases, err
}

// ReadAnswer tells where an answer of a name server leads, and the names it goes through
// on the way. One without an address leads nowhere yet: a program that goes on asks for
// the next name.
func ReadAnswer(answer []byte) (addrs []netip.Addr, aliases []string) {
	var p dnsmessage.Parser
	if _, err := p.Start(answer); err != nil || p.SkipAllQuestions() != nil {
		return nil, nil
	}
	leads := false
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		switch h.Type {
		case dnsmessage.TypeCNAME:
			if r, err := p.CNAMEResource(); err == nil {
				aliases = append(aliases, strings.TrimSuffix(r.CNAME.String(), "."))
				continue
			}
		case dnsmessage.TypeA:
			leads = true
			if r, err := p.AResource(); err == nil {
				addrs = append(addrs, netip.AddrFrom4(r.A))
				continue
			}
		case dnsmessage.TypeAAAA:
			leads = true
			if r, err := p.AAAAResource(); err == nil {
				addrs = append(addrs, netip.AddrFrom16(r.AAAA))
				continue
			}
		case typeSVCB, typeHTTPS:
			leads = true
		}
		if p.SkipAnswer() != nil {
			break
		}
	}
	if !leads {
		return nil, nil
	}
	return addrs, aliases
}

// heardPackets passes on every answer that is read from it.
type heardPackets struct {
	*net.UDPConn
	hear func(answer []byte)
}

func (c heardPackets) Read(b []byte) (int, error) {
	n, err := c.UDPConn.Read(b)
	if err == nil {
		c.hear(b[:n])
	}
	return n, err
}

// heardStream does the same where the answer comes in pieces, after its length.
type heardStream struct {
	net.Conn
	hear func(answer []byte)
	got  []byte
}

func (c *heardStream) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.got = append(c.got, b[:n]...)
	if len(c.got) > 2 && len(c.got) == 2+int(binary.BigEndian.Uint16(c.got)) {
		c.hear(c.got[2:])
		c.got = nil
	}
	return n, err
}
