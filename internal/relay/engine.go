// Package relay implements the Lite agent's TCP and UDP forwarding engine.
package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"misakay/pkg/agentproto"
)

const (
	dialTimeout       = 3 * time.Second
	setupTimeout      = 10 * time.Second
	tcpIdleTimeout    = 5 * time.Minute
	udpIdleTimeout    = time.Minute
	maxUDPSessions    = 1024
	maxUDPPerListener = 256
	udpQueueSize      = 8
)

type listenKey struct {
	protocol string
	port     uint16
}

type binding struct {
	tcp net.Listener
	udp *net.UDPConn
	// route and sessions are guarded by Engine.mu.
	route    *route
	sessions map[netip.AddrPort]*udpSession
	writeMu  sync.Mutex
}

func (b *binding) close() {
	if b.tcp != nil {
		_ = b.tcp.Close()
		return
	}
	_ = b.udp.Close()
	b.stopSessions()
}

func (b *binding) stopSessions() {
	for _, s := range b.sessions {
		_ = s.Close()
	}
	clear(b.sessions)
}

type trafficCounters struct {
	upload   atomic.Uint64
	download atomic.Uint64
}

// Engine owns its peer listener, entry listeners, and forwarding sessions.
type Engine struct {
	bindHost     string
	peerListener net.Listener
	outboundTLS  *tls.Config
	allowPrivate bool
	udpIdle      time.Duration
	ctx          context.Context
	cancel       context.CancelFunc
	closeOnce    sync.Once
	wg           sync.WaitGroup
	traffic      trafficCounters

	mu       sync.Mutex
	closed   bool
	entries  map[listenKey]*binding
	hops     map[HopRequest]hopRoute
	udpTotal int
}

// New starts accepting node connections immediately. peerListener may be nil
// for a node without incoming hops; otherwise it must be wrapped with
// tls.NewListener and configured with tls.RequireAndVerifyClientCert and the
// node CA. outboundTLS may be nil if the engine never dials another node.
// allowPrivate is an explicit admin opt-in for loopback and private targets.
func New(bindHost string, peerListener net.Listener, outboundTLS *tls.Config, allowPrivate bool) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		bindHost: bindHost, peerListener: peerListener, allowPrivate: allowPrivate,
		ctx: ctx, cancel: cancel, udpIdle: udpIdleTimeout,
		entries: make(map[listenKey]*binding),
	}
	if outboundTLS != nil {
		e.outboundTLS = outboundTLS.Clone()
	}
	if peerListener != nil {
		e.wg.Go(func() { acceptLoop(peerListener, e.startPeer) })
	}
	return e
}

// TrafficTotals returns cumulative entry payload bytes, independently sampled
// in each direction. Applying a snapshot does not reset the counters.
func (e *Engine) TrafficTotals() (upload, download uint64) {
	return e.traffic.upload.Load(), e.traffic.download.Load()
}

// Apply atomically switches routing and listener configuration. Only the exact
// currently applied revision is accepted for new hop requests. Established TCP
// streams can finish on their original route; a changed UDP route ends its
// existing sessions. Use a new Snapshot.Revision for any routing changes.
func (e *Engine) Apply(snapshot agentproto.Snapshot) error {
	entries, hops, err := compileSnapshot(snapshot)
	if err != nil {
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}

	opened := make(map[listenKey]*binding)
	for key := range entries {
		if e.entries[key] != nil {
			continue
		}
		addr := net.JoinHostPort(e.bindHost, strconv.Itoa(int(key.port)))
		b := new(binding)
		if key.protocol == "tcp" {
			b.tcp, err = net.Listen("tcp", addr)
		} else {
			var udpAddr *net.UDPAddr
			udpAddr, err = net.ResolveUDPAddr("udp", addr)
			if err == nil {
				b.udp, err = net.ListenUDP("udp", udpAddr)
			}
			b.sessions = make(map[netip.AddrPort]*udpSession)
		}
		if err != nil {
			for _, pending := range opened {
				pending.close()
			}
			return fmt.Errorf("listen %s %s: %w", key.protocol, addr, err)
		}
		opened[key] = b
	}

	for key, b := range e.entries {
		r := entries[key]
		if r == nil {
			b.close()
			delete(e.entries, key)
		} else if !sameRoute(b.route, r) {
			b.stopSessions()
			b.route = r
		}
	}
	e.hops = hops
	for key, b := range opened {
		b.route = entries[key]
		e.entries[key] = b
		if b.tcp != nil {
			e.wg.Go(func() { acceptLoop(b.tcp, func(conn net.Conn) { e.startTCP(key, b, conn) }) })
		} else {
			e.wg.Go(func() { e.readUDP(b) })
		}
	}
	return nil
}

func sameRoute(a, b *route) bool {
	return a.target == b.target && a.request == b.request && slices.Equal(a.next, b.next)
}

// Close stops all listeners and sessions and waits for forwarding to end.
// It is safe to call more than once, including concurrently with Apply.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.cancel()
		if e.peerListener != nil {
			_ = e.peerListener.Close()
		}
		for _, b := range e.entries {
			b.close()
		}
		clear(e.entries)
		e.hops = nil
		e.mu.Unlock()
		e.wg.Wait()
	})
}

func acceptLoop(l net.Listener, start func(net.Conn)) {
	for {
		conn, err := l.Accept()
		if err != nil {
			var ne net.Error
			if errors.Is(err, net.ErrClosed) || !errors.As(err, &ne) || !ne.Temporary() {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		start(conn)
	}
}

func (e *Engine) startTCP(key listenKey, b *binding, conn net.Conn) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.entries[key] != b {
		_ = conn.Close()
		return
	}
	r := b.route
	e.wg.Go(func() {
		defer conn.Close()
		out, err := e.connect(e.ctx, r)
		if err == nil {
			bridge(e.ctx, conn, out, false, tcpIdleTimeout, &e.traffic)
		}
	})
}

func (e *Engine) startPeer(conn net.Conn) {
	e.mu.Lock()
	defer e.mu.Unlock()
	peer, ok := conn.(*tls.Conn)
	if e.closed || !ok {
		_ = conn.Close()
		return
	}
	e.wg.Go(func() { e.servePeer(peer) })
}

func (e *Engine) readUDP(b *binding) {
	buf := make([]byte, maxDatagram+1)
	for {
		n, from, err := b.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// A socket error (e.g. ICMP for a previous reply) need not
			// disable this listener. Back off if errors persist.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n <= maxDatagram {
			e.enqueue(b, from, buf[:n])
		}
	}
}

func (e *Engine) enqueue(b *binding, from netip.AddrPort, packet []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.entries[listenKey{"udp", b.route.port}] != b {
		return
	}
	s := b.sessions[from]
	if s == nil {
		if len(b.sessions) >= maxUDPPerListener || e.udpTotal >= maxUDPSessions {
			return
		}
		ctx, cancel := context.WithCancel(e.ctx)
		s = &udpSession{ctx: ctx, cancel: cancel, b: b, from: from, queue: make(chan []byte, udpQueueSize)}
		b.sessions[from] = s
		e.udpTotal++
		r := b.route
		e.wg.Go(func() { e.runUDP(s, r) })
	}
	if len(s.queue) < cap(s.queue) {
		s.queue <- slices.Clone(packet)
	}
}

func (e *Engine) runUDP(s *udpSession, r *route) {
	defer func() {
		_ = s.Close()
		e.mu.Lock()
		if s.b.sessions[s.from] == s {
			delete(s.b.sessions, s.from)
		}
		e.udpTotal--
		e.mu.Unlock()
	}()
	out, err := e.connect(s.ctx, r)
	if err == nil {
		bridge(s.ctx, s, out, true, e.udpIdle, &e.traffic)
	}
}
