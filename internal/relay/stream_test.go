package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"misakay/pkg/agentproto"
)

func TestTCPIdleTimeout(t *testing.T) {
	client, in := net.Pipe()
	out, target := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = target.Close() })
	done := make(chan struct{})
	go func() {
		bridge(context.Background(), in, out, false, 50*time.Millisecond, nil)
		close(done)
	}()
	_ = client.SetReadDeadline(time.Now().Add(testTimeout))
	var b [1]byte
	if _, err := client.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("idle client read returned %v, want EOF", err)
	}
	select {
	case <-done:
	case <-time.After(testTimeout):
		t.Fatal("idle bridge did not return")
	}
}

type testWriteConn struct {
	net.Conn
	write func([]byte) (int, error)
}

func (c testWriteConn) Write(p []byte) (int, error) { return c.write(p) }

func TestTrafficWriteFailures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		datagrams bool
		write     func([]byte) (int, error)
		want      uint64
	}{
		{"tcp-partial", false, func(p []byte) (int, error) {
			if len(p) == len("hello") {
				return 2, nil
			}
			return 1, io.ErrClosedPipe
		}, 3},
		{"udp-short", true, func([]byte) (int, error) { return 2, nil }, 0},
		{"udp-error", true, func(p []byte) (int, error) { return len(p), io.ErrClosedPipe }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, in := net.Pipe()
			out, target := net.Pipe()
			t.Cleanup(func() { _ = client.Close(); _ = target.Close() })
			e := new(Engine)
			done := make(chan struct{})
			go func() {
				bridge(t.Context(), in, testWriteConn{out, tc.write}, tc.datagrams, testTimeout, &e.traffic)
				close(done)
			}()
			_ = client.SetWriteDeadline(time.Now().Add(testTimeout))
			if _, err := client.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(testTimeout):
				t.Fatal("bridge did not stop after a write failure")
			}
			checkTraffic(t, e, tc.want, 0)
		})
	}
}

func TestUDPAdmissionLimits(t *testing.T) {
	target := udpListener(t) // Keep sessions open without generating replies.
	port := unusedUDP(t)
	e := New("127.0.0.1", nil, nil, true)
	t.Cleanup(e.Close)
	entry := agentproto.Entry{Protocol: "udp", Port: port, Target: target.LocalAddr().String()}
	apply(t, e, agentproto.Snapshot{Entries: []agentproto.Entry{entry}})
	b := e.entries[listenKey{"udp", port}]
	for i := 1; i <= maxUDPPerListener+1; i++ {
		e.enqueue(b, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(i)), []byte("packet"))
	}
	e.mu.Lock()
	count, total := len(b.sessions), e.udpTotal
	e.mu.Unlock()
	if count != maxUDPPerListener || total != count {
		t.Fatalf("UDP listener admitted %d sessions (%d total), want %d", count, total, maxUDPPerListener)
	}
	e.Close()
	if e.udpTotal != 0 {
		t.Fatalf("Close left %d UDP sessions", e.udpTotal)
	}

	entry.Port = unusedUDP(t)
	e = New("127.0.0.1", nil, nil, true)
	t.Cleanup(e.Close)
	apply(t, e, agentproto.Snapshot{Entries: []agentproto.Entry{entry}})
	b = e.entries[listenKey{"udp", entry.Port}]
	// Simulate admission slots already held by other listeners or peer tunnels.
	e.mu.Lock()
	e.udpTotal = maxUDPSessions
	e.mu.Unlock()
	e.enqueue(b, netip.MustParseAddrPort("127.0.0.1:1"), []byte("packet"))
	e.mu.Lock()
	count, total = len(b.sessions), e.udpTotal
	e.udpTotal -= maxUDPSessions
	e.mu.Unlock()
	if count != 0 || total != maxUDPSessions {
		t.Fatalf("UDP global limit admitted a session: %d listener / %d total", count, total)
	}
}
