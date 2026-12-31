package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"misakay/pkg/agentproto"
)

// HopRequest is the relay wire request. The shared snapshot's HopRequest
// identifies the route and step; Apply attaches the snapshot's revision.
type HopRequest struct {
	agentproto.HopRequest
	Revision uint64 `json:"revision"`
}

const maxHops = 8

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

type route struct {
	protocol string
	port     uint16
	target   string
	next     []agentproto.Peer
	request  HopRequest
	rr       atomic.Uint64
}

type hopRoute struct {
	route   *route
	allowed map[string]struct{}
}

func compileSnapshot(s agentproto.Snapshot) (map[listenKey]*route, map[HopRequest]hopRoute, error) {
	entries := make(map[listenKey]*route, len(s.Entries))
	hops := make(map[HopRequest]hopRoute, len(s.Hops))
	for _, entry := range s.Entries {
		key := listenKey{entry.Protocol, entry.Port}
		if entry.Port == 0 || entries[key] != nil {
			return nil, nil, fmt.Errorf("invalid or duplicate %s entry port %d", entry.Protocol, entry.Port)
		}
		if len(entry.Next) > 0 && (!validHop(entry.Hop) || entry.Hop.Step != 1) {
			return nil, nil, fmt.Errorf("entry %q: invalid first hop", entry.RuleID)
		}
		r, err := newRoute(entry.Protocol, entry.Target, entry.Next)
		if err != nil {
			return nil, nil, fmt.Errorf("entry %q: %w", entry.RuleID, err)
		}
		r.port = entry.Port
		if len(entry.Next) > 0 {
			r.request = HopRequest{entry.Hop, s.Revision}
		}
		entries[key] = r
	}
	for _, hop := range s.Hops {
		key := HopRequest{hop.Request, s.Revision}
		if !validHop(hop.Request) || hops[key].route != nil || (hop.Request.Step == maxHops && len(hop.Next) != 0) {
			return nil, nil, fmt.Errorf("invalid or duplicate hop %q step %d", hop.Request.Route, hop.Request.Step)
		}
		r, err := newRoute(hop.Protocol, hop.Target, hop.Next)
		if err != nil {
			return nil, nil, fmt.Errorf("hop %q step %d: %w", hop.Request.Route, hop.Request.Step, err)
		}
		r.request = key
		r.request.Step++
		allowed := make(map[string]struct{}, len(hop.AllowedPeers))
		for _, id := range hop.AllowedPeers {
			if !identifier.MatchString(id) {
				return nil, nil, fmt.Errorf("invalid allowed peer %q", id)
			}
			allowed[id] = struct{}{}
		}
		hops[key] = hopRoute{r, allowed}
	}
	return entries, hops, nil
}

func validHop(h agentproto.HopRequest) bool {
	return identifier.MatchString(h.Route) && h.Step > 0 && h.Step <= maxHops
}

func newRoute(protocol, target string, peers []agentproto.Peer) (*route, error) {
	if protocol != "tcp" && protocol != "udp" {
		return nil, fmt.Errorf("invalid protocol %q", protocol)
	}
	if (len(peers) != 0) == (target != "") {
		return nil, errors.New("route needs exactly one of target or next peer group")
	}
	if target != "" {
		if _, _, err := splitAddress(target); err != nil {
			return nil, err
		}
	}
	for _, peer := range peers {
		if !identifier.MatchString(peer.ID) {
			return nil, fmt.Errorf("invalid next peer ID %q", peer.ID)
		}
		if _, _, err := splitAddress(peer.Address); err != nil {
			return nil, err
		}
	}
	return &route{protocol: protocol, target: target, next: append([]agentproto.Peer(nil), peers...)}, nil
}

func splitAddress(address string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(address)
	n, numErr := strconv.ParseUint(port, 10, 16)
	if err != nil || numErr != nil || n == 0 || host == "" || strings.ContainsAny(host, " /\\\r\n\t") {
		return "", "", fmt.Errorf("invalid address %q", address)
	}
	return host, strconv.Itoa(int(n)), nil
}

func (e *Engine) connect(ctx context.Context, r *route) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	if len(r.next) == 0 {
		return dialTarget(ctx, r.protocol, r.target, e.allowPrivate)
	}
	start := int((r.rr.Add(1) - 1) % uint64(len(r.next)))
	var lastErr error
	for i := range r.next {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		peer := r.next[(start+i)%len(r.next)]
		conn, err := e.openPeer(ctx, peer, r.request, r.protocol)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("no available peer for route %q step %d: %w", r.request.Route, r.request.Step, lastErr)
}

var reservedTargets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), // Azure platform address
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func permittedTarget(ip netip.Addr, allowPrivate bool) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() {
		return allowPrivate
	}
	if !ip.IsGlobalUnicast() || (ip.Is6() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, blocked := range reservedTargets {
		if blocked.Contains(ip) {
			return false
		}
	}
	return true
}

func dialTarget(ctx context.Context, protocol, address string, allowPrivate bool) (net.Conn, error) {
	host, port, err := splitAddress(address)
	if err != nil {
		return nil, err
	}
	// Resolve on every connection/session and dial only checked IP literals.
	// Never pass the original hostname to DialContext for a second lookup.
	var ips []netip.Addr
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	var lastErr error
	for _, ip := range ips {
		if !permittedTarget(ip, allowPrivate) {
			continue
		}
		conn, err := dialer.DialContext(ctx, protocol, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("target %q has no permitted IP address", address)
}
