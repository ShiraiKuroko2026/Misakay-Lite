package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"misakay/pkg/agentproto"
)

type testCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pool *x509.CertPool
	next int64
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test relay CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool, next: 2}
}

func (ca *testCA) issue(t *testing.T, name string, sans ...string) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(ca.next), Subject: pkix.Name{CommonName: name}, DNSNames: sans,
		NotBefore: ca.cert.NotBefore, NotAfter: ca.cert.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	ca.next++
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca *testCA) outbound(t *testing.T, id string) *tls.Config {
	return &tls.Config{RootCAs: ca.pool, Certificates: []tls.Certificate{ca.issue(t, id, id)}}
}

func (ca *testCA) node(t *testing.T, id string) (*Engine, agentproto.Peer) {
	t.Helper()
	out := ca.outbound(t, id)
	server := &tls.Config{Certificates: out.Certificates, ClientCAs: ca.pool, ClientAuth: tls.RequireAndVerifyClientCert}
	l := tcpListener(t)
	e := New("127.0.0.1", tls.NewListener(l, server), out, true)
	t.Cleanup(e.Close)
	return e, agentproto.Peer{ID: id, Address: l.Addr().String()}
}

func TestMultiHopTCPAndUDP(t *testing.T) {
	ca := newTestCA(t)
	entrance, _ := ca.node(t, "entrance")
	middle, middlePeer := ca.node(t, "middle")
	exit, exitPeer := ca.node(t, "exit")
	tcpAddr := tcpTarget(t, "exit:")
	udpAddr := udpTarget(t)
	tcpPort, udpPort := unusedTCP(t), unusedUDP(t)
	var entries []agentproto.Entry
	var middleHops, exitHops []agentproto.Hop
	for _, spec := range []struct {
		protocol string
		port     uint16
		target   string
	}{{"tcp", tcpPort, tcpAddr}, {"udp", udpPort, udpAddr}} {
		h := agentproto.HopRequest{Route: spec.protocol, Step: 1}
		entries = append(entries, agentproto.Entry{Protocol: spec.protocol, Port: spec.port, Next: []agentproto.Peer{middlePeer}, Hop: h})
		middleHops = append(middleHops, agentproto.Hop{Request: h, Protocol: spec.protocol, AllowedPeers: []string{"entrance"}, Next: []agentproto.Peer{exitPeer}})
		h.Step++
		exitHops = append(exitHops, agentproto.Hop{Request: h, Protocol: spec.protocol, AllowedPeers: []string{"middle"}, Target: spec.target})
	}
	apply(t, exit, agentproto.Snapshot{Revision: 7, Hops: exitHops})
	apply(t, middle, agentproto.Snapshot{Revision: 7, Hops: middleHops})
	apply(t, entrance, agentproto.Snapshot{Revision: 7, Entries: entries})
	checkTCP(t, tcpPort, "exit:hello")
	udpBytes := checkUDP(t, udpClient(t, udpPort))
	upload, download := uint64(len("hello"))+udpBytes, uint64(len("exit:hello"))+udpBytes
	checkTraffic(t, entrance, upload, download)
	checkTraffic(t, middle, 0, 0)
	checkTraffic(t, exit, 0, 0)

	// Only the final hop changes revision. The middle must propagate rejection,
	// not acknowledge a path that cannot reach the exit, or dial directly.
	apply(t, exit, agentproto.Snapshot{Revision: 8, Hops: exitHops})
	checkTCP(t, tcpPort, "")
	checkTraffic(t, entrance, upload, download)
	apply(t, middle, agentproto.Snapshot{Revision: 8, Hops: middleHops})
	apply(t, entrance, agentproto.Snapshot{Revision: 8, Entries: entries})
	checkTCP(t, tcpPort, "exit:hello")
	checkTraffic(t, entrance, upload+uint64(len("hello")), download+uint64(len("exit:hello")))
	middle.Close()
	exit.Close()
	checkTraffic(t, middle, 0, 0)
	checkTraffic(t, exit, 0, 0)
}

func TestPeerRoundRobinFailoverAndIdentity(t *testing.T) {
	ca := newTestCA(t)
	one, p1 := ca.node(t, "node1")
	two, p2 := ca.node(t, "node2")
	pWrongName := agentproto.Peer{ID: "wrong-name", Address: p1.Address}
	out := ca.outbound(t, "entry")
	out.ServerName = "caller-default"
	entry := New("127.0.0.1", nil, out, true)
	t.Cleanup(entry.Close)
	port := unusedTCP(t)
	req := agentproto.HopRequest{Route: "rr", Step: 1}
	first := agentproto.Hop{Request: req, Protocol: "tcp", Target: tcpTarget(t, "1:"), AllowedPeers: []string{"entry"}}
	second := first
	second.Target = tcpTarget(t, "2:")
	setExit := func(e *Engine, hop agentproto.Hop) {
		apply(t, e, agentproto.Snapshot{Revision: 10, Hops: []agentproto.Hop{hop}})
	}
	setExit(one, first)
	setExit(two, second)
	snap := func(peers ...agentproto.Peer) agentproto.Snapshot {
		return agentproto.Snapshot{Revision: 10, Entries: []agentproto.Entry{{Protocol: "tcp", Port: port, Hop: req, Next: peers}}}
	}
	apply(t, entry, snap(pWrongName))
	checkTCP(t, port, "")
	apply(t, entry, snap(p1, p2))
	checkTCP(t, port, "1:hello")
	checkTCP(t, port, "2:hello")
	first.AllowedPeers = []string{"another-node"}
	setExit(one, first)
	checkTCP(t, port, "2:hello")
	apply(t, entry, snap(p1))
	checkTCP(t, port, "")
	if out.ServerName != "caller-default" || out.InsecureSkipVerify {
		t.Fatal("caller TLS config was modified")
	}

	for _, tc := range []struct {
		name string
		cfg  *tls.Config
	}{
		{"common-name-only", &tls.Config{RootCAs: ca.pool, Certificates: []tls.Certificate{ca.issue(t, "entry")}}},
		{"untrusted-client", &tls.Config{RootCAs: ca.pool, Certificates: newTestCA(t).outbound(t, "entry").Certificates}},
		{"verification-disabled", &tls.Config{RootCAs: ca.pool, Certificates: out.Certificates, InsecureSkipVerify: true}},
		{"untrusted-server", &tls.Config{RootCAs: x509.NewCertPool(), Certificates: out.Certificates}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := New("127.0.0.1", nil, tc.cfg, true)
			t.Cleanup(e.Close)
			s := snap(p2)
			s.Entries[0].Port = unusedTCP(t)
			apply(t, e, s)
			checkTCP(t, s.Entries[0].Port, "")
		})
	}
}

func TestTargetPolicy(t *testing.T) {
	for _, addr := range []string{
		"0.1.2.3", "100.64.0.1", "169.254.169.254", "168.63.129.16", "192.0.2.1", "198.18.0.1", "224.0.0.1", "240.0.0.1",
		"::", "fe80::1", "fe80::1%eth0", "ff02::1", "64:ff9b::7f00:1", "2002:7f00:1::", "2001:db8::1", "3fff::1",
	} {
		ip := netip.MustParseAddr(addr)
		if permittedTarget(ip, false) || permittedTarget(ip, true) {
			t.Errorf("special-use address %s was allowed", ip)
		}
	}
	for _, addr := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "10.0.0.1", "192.168.1.1", "fc00::1"} {
		ip := netip.MustParseAddr(addr)
		if permittedTarget(ip, false) || !permittedTarget(ip, true) {
			t.Errorf("incorrect private address policy for %s", ip)
		}
	}
	for _, addr := range []string{"1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8"} {
		if !permittedTarget(netip.MustParseAddr(addr), false) {
			t.Errorf("public address %s was rejected", addr)
		}
	}

	target := tcpTarget(t, "private:")
	_, p, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	port := unusedTCP(t)
	e := New("127.0.0.1", nil, nil, false)
	t.Cleanup(e.Close)
	apply(t, e, agentproto.Snapshot{Entries: []agentproto.Entry{{Protocol: "tcp", Port: port, Target: net.JoinHostPort("localhost", p)}}})
	checkTCP(t, port, "")
}
