package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"misakay/pkg/agentproto"
)

const testTimeout = 5 * time.Second

func tcpListener(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func udpListener(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func unusedTCP(t *testing.T) uint16 {
	t.Helper()
	l := tcpListener(t)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	return port
}

func unusedUDP(t *testing.T) uint16 {
	t.Helper()
	c := udpListener(t)
	port := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	_ = c.Close()
	return port
}

func loopback(port uint16) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
}

func tcpTarget(t *testing.T, prefix string) string {
	t.Helper()
	l := tcpListener(t)
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = l.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			c, err := l.AcceptTCP()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(testTimeout))
			// Only reply after receiving FIN, to exercise half-closing end to end.
			b, err := io.ReadAll(c)
			if err == nil {
				_ = writeAll(c, append([]byte(prefix), b...))
			}
			_ = c.Close()
		}
	}()
	return l.Addr().String()
}

func udpTarget(t *testing.T) string {
	t.Helper()
	c := udpListener(t)
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = c.Close()
		<-done
	})
	go func() {
		defer close(done)
		buf := make([]byte, maxDatagram)
		for {
			n, addr, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()
	return c.LocalAddr().String()
}

func apply(t *testing.T, e *Engine, s agentproto.Snapshot) {
	t.Helper()
	if err := e.Apply(s); err != nil {
		t.Fatal(err)
	}
}

func checkTCP(t *testing.T, port uint16, want string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", loopback(port), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(testTimeout))
	if err := writeAll(c, []byte("hello")); err != nil && want != "" {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil && want != "" {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if want == "" && err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("expected a closed route, not a read timeout: %v", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("TCP response = %q, want %q", got, want)
	}
}

func udpClient(t *testing.T, port uint16) *net.UDPConn {
	t.Helper()
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	c, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	return c
}

func checkUDP(t *testing.T, c *net.UDPConn) uint64 {
	t.Helper()
	packets := [][]byte{[]byte("one"), {}, bytes.Repeat([]byte{0, 7, 12, 255}, 8192), []byte("last")}
	var total uint64
	for _, p := range packets {
		if n, err := c.Write(p); err != nil || n != len(p) {
			t.Fatalf("UDP write: %d/%d bytes, %v", n, len(p), err)
		}
	}
	buf := make([]byte, maxDatagram)
	for _, p := range packets {
		n, err := c.Read(buf)
		if err != nil || !bytes.Equal(p, buf[:n]) {
			t.Fatalf("UDP read: %d bytes, %v, expected matching %d-byte packet", n, err, len(p))
		}
		total += uint64(len(p))
	}
	return total
}

func checkTraffic(t *testing.T, e *Engine, wantUp, wantDown uint64) {
	t.Helper()
	// The receiver may observe the last packet before the writer updates its counter.
	deadline := time.Now().Add(testTimeout)
	for {
		up, down := e.TrafficTotals()
		if up == wantUp && down == wantDown {
			return
		}
		if up > wantUp || down > wantDown || time.Now().After(deadline) {
			t.Fatalf("traffic = %d upload / %d download, want %d / %d", up, down, wantUp, wantDown)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestApplyRollbackAndReuse(t *testing.T) {
	oldTarget, newTarget := tcpTarget(t, "old:"), tcpTarget(t, "new:")
	blocked := tcpListener(t)
	blockedPort := uint16(blocked.Addr().(*net.TCPAddr).Port)
	port := unusedTCP(t)
	e := New("127.0.0.1", nil, nil, true)
	t.Cleanup(e.Close)
	entry := agentproto.Entry{RuleID: "rule", Protocol: "tcp", Port: port, Target: oldTarget}
	apply(t, e, agentproto.Snapshot{Revision: 1, Entries: []agentproto.Entry{entry}})
	key := listenKey{"tcp", port}
	original := e.entries[key].tcp
	checkTCP(t, port, "old:hello")

	entry.Target = newTarget
	conflict := agentproto.Entry{RuleID: "conflict", Protocol: "tcp", Port: blockedPort, Target: newTarget}
	if err := e.Apply(agentproto.Snapshot{Revision: 2, Entries: []agentproto.Entry{entry, conflict}}); err == nil {
		t.Fatal("Apply succeeded with an occupied port")
	}
	checkTCP(t, port, "old:hello")
	apply(t, e, agentproto.Snapshot{Revision: 2, Entries: []agentproto.Entry{entry}})
	if e.entries[key].tcp != original {
		t.Fatal("unchanged entry port did not reuse listener")
	}
	checkTCP(t, port, "new:hello")
	e.Close()
	checkTraffic(t, e, 3*uint64(len("hello")), uint64(2*len("old:hello")+len("new:hello")))
	if err := e.Apply(agentproto.Snapshot{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Apply after Close returned %v", err)
	}
}

func TestDirectUDPAndIdleEviction(t *testing.T) {
	target := udpTarget(t)
	port := unusedUDP(t)
	e := New("127.0.0.1", nil, nil, true)
	e.udpIdle = 250 * time.Millisecond
	t.Cleanup(e.Close)
	entry := agentproto.Entry{RuleID: "udp", Protocol: "udp", Port: port, Target: target}
	apply(t, e, agentproto.Snapshot{Revision: 1, Entries: []agentproto.Entry{entry}})
	c := udpClient(t, port)
	first := checkUDP(t, c)
	checkTraffic(t, e, first, first)
	deadline := time.Now().Add(testTimeout)
	for {
		e.mu.Lock()
		count := len(e.entries[listenKey{"udp", port}].sessions)
		total := e.udpTotal
		e.mu.Unlock()
		if count == 0 && total == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("idle UDP session was not removed: %d listener / %d total", count, total)
		}
		time.Sleep(10 * time.Millisecond)
	}
	second := checkUDP(t, c)
	e.Close()
	checkTraffic(t, e, first+second, first+second)
}
