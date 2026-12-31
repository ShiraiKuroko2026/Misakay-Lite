package relay

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"misakay/pkg/agentproto"
)

// The request is magic (4), revision (8), step (1), protocol (1), route length
// (1), then the route identifier. The peer replies with one status byte before
// any payload, and only acknowledges once its downstream connection is ready.
const (
	wireMagic        = "MKL1"
	headerSize       = 15
	statusReady      = 0
	statusRejected   = 1
	statusDown       = 2
	peerReplyTimeout = 6 * time.Second
)

func marshalRequest(req HopRequest, protocol string) []byte {
	b := make([]byte, headerSize+len(req.Route))
	copy(b, wireMagic)
	binary.BigEndian.PutUint64(b[4:12], req.Revision)
	b[12] = req.Step
	if protocol == "udp" {
		b[13] = 1
	}
	b[14] = byte(len(req.Route))
	copy(b[headerSize:], req.Route)
	return b
}

func readRequest(r io.Reader) (HopRequest, string, error) {
	var header [headerSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return HopRequest{}, "", err
	}
	n := header[14]
	if string(header[:4]) != wireMagic || header[13] > 1 || n == 0 || n > 64 {
		return HopRequest{}, "", errors.New("invalid relay request header")
	}
	var name [64]byte
	if _, err := io.ReadFull(r, name[:n]); err != nil {
		return HopRequest{}, "", err
	}
	hop := agentproto.HopRequest{Route: string(name[:n]), Step: header[12]}
	if !validHop(hop) {
		return HopRequest{}, "", errors.New("invalid relay route or step")
	}
	protocol := "tcp"
	if header[13] == 1 {
		protocol = "udp"
	}
	return HopRequest{hop, binary.BigEndian.Uint64(header[4:12])}, protocol, nil
}

func (e *Engine) openPeer(ctx context.Context, peer agentproto.Peer, req HopRequest, protocol string) (net.Conn, error) {
	if e.outboundTLS == nil || e.outboundTLS.InsecureSkipVerify {
		return nil, errors.New("peer dialing requires a TLS config with verification enabled")
	}
	cfg := e.outboundTLS.Clone()
	cfg.ServerName = peer.ID
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: dialTimeout}, Config: cfg}
	conn, err := dialer.DialContext(ctx, "tcp", peer.Address)
	if err != nil {
		return nil, err
	}
	c := conn.(*tls.Conn)
	abort := context.AfterFunc(ctx, func() { _ = c.NetConn().Close() })
	ready := false
	defer func() {
		if !abort() || !ready {
			_ = c.NetConn().Close()
		}
	}()
	state := c.ConnectionState()
	// Go also accepts IP SANs for IP-looking names and treats DNS names
	// case-insensitively. A relay peer needs its exact node ID in a DNS SAN.
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || !hasName(state.PeerCertificates[0].DNSNames, peer.ID) {
		return nil, fmt.Errorf("TLS certificate does not identify peer %q", peer.ID)
	}
	if err := c.SetDeadline(time.Now().Add(peerReplyTimeout)); err != nil {
		return nil, err
	}
	if err := writeAll(c, marshalRequest(req, protocol)); err != nil {
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(c, status[:]); err != nil {
		return nil, err
	}
	if status[0] != statusReady {
		return nil, fmt.Errorf("peer %q rejected the relay request (status %d)", peer.ID, status[0])
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ready = true
	if protocol == "udp" {
		return framedConn{c}, nil
	}
	return c, nil
}

func hasName(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

func (e *Engine) servePeer(c *tls.Conn) {
	defer c.NetConn().Close()
	stop := context.AfterFunc(e.ctx, func() { _ = c.NetConn().Close() })
	defer stop()
	if err := c.SetDeadline(time.Now().Add(dialTimeout)); err != nil {
		return
	}
	if err := c.HandshakeContext(e.ctx); err != nil {
		return
	}
	state := c.ConnectionState()
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return
	}
	// Node certificates carry exactly one DNS SAN, the canonical node ID.
	names := state.PeerCertificates[0].DNSNames
	if len(names) != 1 || !identifier.MatchString(names[0]) {
		return
	}
	req, protocol, err := readRequest(c)
	if err != nil {
		return
	}
	e.mu.Lock()
	hop, ok := e.hops[req]
	_, allowed := hop.allowed[names[0]]
	if ok && allowed && hop.route.protocol == protocol && protocol == "udp" {
		if e.udpTotal >= maxUDPSessions {
			ok = false
		} else {
			e.udpTotal++
			defer func() {
				e.mu.Lock()
				e.udpTotal--
				e.mu.Unlock()
			}()
		}
	}
	e.mu.Unlock()
	if !ok || !allowed || hop.route.protocol != protocol {
		_ = writeAll(c, []byte{statusRejected})
		return
	}
	if err := c.SetDeadline(time.Now().Add(setupTimeout + dialTimeout)); err != nil {
		return
	}
	out, err := e.connect(e.ctx, hop.route)
	if err != nil {
		_ = writeAll(c, []byte{statusDown})
		return
	}
	defer out.Close()
	if err := writeAll(c, []byte{statusReady}); err != nil {
		return
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return
	}
	if protocol == "udp" {
		bridge(e.ctx, framedConn{c}, out, true, e.udpIdle, nil)
	} else {
		bridge(e.ctx, c, out, false, tcpIdleTimeout, nil)
	}
}
