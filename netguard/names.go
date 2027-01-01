package netguard

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/targetgate"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsPort      = 53
	upstreamWait = 3 * time.Second
	idleWait     = 30 * time.Second
	maxQueries   = 256 // at once, of one run
)

// systemResolvers are the name servers programs in here ask, and the domains they put
// behind a name. Only those of IPv4, the only ones the firewall leads to a resolver of ours.
func systemResolvers(file string) (servers []netip.Addr, search []string) {
	text, _ := os.ReadFile(file)
	for line := range strings.Lines(string(text)) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() {
				servers = append(servers, a)
			}
		case "domain", "search": // the last line counts
			search = nil
			for _, domain := range f[1:] {
				if domain = strings.ToLower(strings.Trim(domain, ".")); domain != "" {
					search = append(search, domain)
				}
			}
		}
	}
	return servers, search
}

// resolver answers the name lookups of one run. It hands them on as they are, except for
// names that are on the block list or lead to one that is.
type resolver struct {
	udp       *net.UDPConn
	tcp       *net.TCPListener
	port      int
	upstreams []string
	refuse    refuseFunc
	slots     chan struct{}
}

// refuseFunc says whether a name must not be looked up. It is asked again with the names
// the answer leads on to.
type refuseFunc func(name string, aliases []string) bool

// newResolver hands lookups on to upstreams, "address:port" each.
func newResolver(upstreams []string, refuse refuseFunc) (*resolver, error) {
	r := &resolver{upstreams: upstreams, refuse: refuse, slots: make(chan struct{}, maxQueries)}
	var err error
	for range 10 { // the port that is free for one may be taken for the other
		if r.tcp, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			return nil, err
		}
		r.port = r.tcp.Addr().(*net.TCPAddr).Port
		if r.udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: r.port}); err == nil {
			go r.serveUDP()
			go r.serveTCP()
			return r, nil
		}
		_ = r.tcp.Close()
	}
	return nil, err
}

func (r *resolver) close() {
	if r != nil {
		_ = r.udp.Close()
		_ = r.tcp.Close()
	}
}

func (r *resolver) serveUDP() {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := r.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case r.slots <- struct{}{}:
		default:
			continue // like a busy name server
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			defer func() { <-r.slots }()
			if answer := r.answer(query, askUDP); answer != nil {
				_, _ = r.udp.WriteToUDPAddrPort(answer, from)
			}
		}()
	}
}

func (r *resolver) serveTCP() {
	for {
		conn, err := r.tcp.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case r.slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { <-r.slots }()
			defer conn.Close()
			for {
				_ = conn.SetDeadline(time.Now().Add(idleWait))
				query, err := readMessage(conn)
				if err != nil {
					return
				}
				answer := r.answer(query, askTCP)
				if answer == nil || writeMessage(conn, answer) != nil {
					return
				}
			}
		}()
	}
}

// answer is nil for what is no query.
func (r *resolver) answer(query []byte, ask func(server string, query []byte) ([]byte, error)) []byte {
	var p dnsmessage.Parser
	header, err := p.Start(query)
	if err != nil || header.Response {
		return nil
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return nil
	}
	refused := func(aliases []string) bool {
		return slices.ContainsFunc(questions, func(q dnsmessage.Question) bool { return r.refuse(plain(q.Name), aliases) })
	}
	if refused(nil) {
		return failure(header, questions, dnsmessage.RCodeRefused)
	}
	for _, server := range r.upstreams {
		answer, err := ask(server, query)
		if err != nil {
			continue
		}
		if _, names := targetgate.ReadAnswer(answer); len(names) > 0 && refused(names) {
			return failure(header, questions, dnsmessage.RCodeRefused)
		}
		return answer
	}
	return failure(header, questions, dnsmessage.RCodeServerFailure)
}

func plain(name dnsmessage.Name) string { return strings.TrimSuffix(name.String(), ".") }

func failure(query dnsmessage.Header, questions []dnsmessage.Question, code dnsmessage.RCode) []byte {
	m := dnsmessage.Message{Questions: questions, Header: dnsmessage.Header{
		ID: query.ID, Response: true, OpCode: query.OpCode, RecursionDesired: query.RecursionDesired, RecursionAvailable: true, RCode: code,
	}}
	answer, _ := m.Pack()
	return answer
}

func askUDP(server string, query []byte) ([]byte, error) {
	conn, err := net.Dial("udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(upstreamWait))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && buf[0] == query[0] && buf[1] == query[1] {
			return buf[:n], nil
		}
	}
}

func askTCP(server string, query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", server, upstreamWait)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(upstreamWait))
	if err := writeMessage(conn, query); err != nil {
		return nil, err
	}
	return readMessage(conn)
}

func readMessage(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, message)
	return message, err
}

func writeMessage(w io.Writer, message []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...))
	return err
}
