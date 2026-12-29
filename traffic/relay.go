package traffic

import (
	"io"
	"net"
	"strings"
	"sync"
)

// Relay opens a second way into the recording proxy, for the programs of one task. The
// proxy serves every task at once; what comes in here is judged by the block rules of
// that task too. netguard leads the programs here. The returned function closes it.
func (t *Traffic) Relay(taskID int64) (port int, stop func(), err error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			go t.relay(client, taskID)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() { _ = l.Close() }, nil
}

func (t *Traffic) relay(client net.Conn, taskID int64) {
	defer client.Close()
	proxy, err := net.Dial("tcp", strings.TrimPrefix(t.ProxyAddr(), "http://"))
	if err != nil {
		return
	}
	defer proxy.Close()
	// The proxy sees the address this connection comes from. Noted before the first byte.
	from := proxy.LocalAddr().String()
	t.tasks.Store(from, taskID)
	defer t.tasks.Delete(from)
	var wg sync.WaitGroup
	wg.Go(func() { pass(proxy, client) })
	wg.Go(func() { pass(client, proxy) })
	wg.Wait()
}

// pass copies one direction and hands its end on, so that the other can still finish.
func pass(to, from net.Conn) {
	_, err := io.Copy(to, from)
	if half, ok := to.(*net.TCPConn); ok && err == nil {
		_ = half.CloseWrite()
		return
	}
	_ = to.Close()
	_ = from.Close()
}

// taskOf is the task whose programs the connection from address comes from, 0 when it is
// not known.
func (t *Traffic) taskOf(address string) int64 {
	id, _ := t.tasks.Load(address)
	taskID, _ := id.(int64)
	return taskID
}
