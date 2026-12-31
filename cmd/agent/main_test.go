package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"misakay/internal/control"
	"misakay/internal/relay"
	"misakay/internal/topology"
	"misakay/pkg/agentproto"
)

func TestSyncKeepsLastWorkingSnapshot(t *testing.T) {
	var mu sync.Mutex
	var revision uint64 = 1
	var last agentproto.NodeStatus
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/agent/hk1/snapshot":
			_ = json.NewEncoder(w).Encode(agentproto.Snapshot{Revision: revision})
		case "/api/v1/agent/hk1/status":
			var status agentproto.NodeStatus
			if err := json.NewDecoder(r.Body).Decode(&status); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			last = status
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	cache := filepath.Join(t.TempDir(), "snapshot.json")
	var upload, download uint64
	s := &synchronizer{
		client: server.Client(), source: server.URL + "/api/v1/agent/hk1", cache: cache,
		trafficTotals: func() (uint64, uint64) { return upload, download },
	}
	s.apply = func(config agentproto.Snapshot) error {
		if config.Revision == 2 {
			return errors.New("端口已占用")
		}
		return nil
	}
	if err := s.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	first := last
	revision = 2
	mu.Unlock()
	if first.AppliedRevision != 1 || first.Error != "" {
		t.Fatalf("版本 1 的状态不正确: %+v", first)
	}
	if first.Traffic == nil || *first.Traffic != (agentproto.TrafficSample{StartedAt: processStartedAt}) {
		t.Fatalf("首次心跳应上报 UTC 启动时间和零流量: %+v", first.Traffic)
	}
	upload, download = 17, 29
	if err := s.sync(context.Background()); err == nil {
		t.Fatal("应用版本 2 失败时应返回错误")
	}
	mu.Lock()
	second := last
	revision = 3
	mu.Unlock()
	if second.AppliedRevision != 1 || second.Error == "" {
		t.Fatalf("应用失败后未保留版本 1: %+v", second)
	}
	wantTraffic := agentproto.TrafficSample{StartedAt: processStartedAt, UploadBytes: upload, DownloadBytes: download}
	if second.Traffic == nil || *second.Traffic != wantTraffic {
		t.Fatalf("配置应用失败时仍应上报累计流量: %+v", second.Traffic)
	}
	if restored, err := restore(cache, s.source, s.apply); err != nil || restored != 1 {
		t.Fatalf("预期缓存仍为版本 1, got %d, %v", restored, err)
	}
	if err := s.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if restored, err := restore(cache, s.source, s.apply); err != nil || restored != 3 {
		t.Fatalf("预期缓存已替换为版本 3, got %d, %v", restored, err)
	}
	if _, err := restore(cache, server.URL+"/api/v1/agent/hk2", s.apply); err == nil {
		t.Fatal("不得加载另一节点的快照")
	}
}

func newTestNodeCA(t *testing.T) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

func testCertificatePEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func testServerCA(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server-ca.pem")
	if err := os.WriteFile(path, []byte(testCertificatePEM(server.Certificate().Raw)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIEnrollRetryThenRunMTLS(t *testing.T) {
	const token, id = "test-group-token", "enrolled-node"
	const revision = 42
	dir := t.TempDir()
	path, cache := filepath.Join(dir, "identity.json"), filepath.Join(dir, "snapshot.json")
	ca, caKey := newTestNodeCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var attempts atomic.Int32
	var signed enrollResponse
	var firstKey ed25519.PublicKey
	var mu sync.Mutex
	statusSeen := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/agent/enroll":
			attempt := attempts.Add(1)
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Content-Type") != "application/json" || len(r.TLS.PeerCertificates) != 0 {
				t.Error("unexpected enrollment method, authentication, or content type")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var req enrollRequest
			hostname, _ := os.Hostname()
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Hostname != hostname || req.OS != runtime.GOOS || req.Arch != runtime.GOARCH {
				t.Error("invalid enrollment metadata")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			block, _ := pem.Decode([]byte(req.CSR))
			if block == nil || block.Type != "CERTIFICATE REQUEST" {
				t.Error("invalid CSR PEM")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil || csr.CheckSignature() != nil {
				t.Error("invalid CSR signature")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pub, ok := csr.PublicKey.(ed25519.PublicKey)
			contents, err := os.ReadFile(path)
			var pending agentIdentity
			if !ok || err != nil || bytes.Contains(contents, []byte(token)) || json.Unmarshal(contents, &pending) != nil || !pending.pending() {
				t.Error("no protected pending identity present before POST")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			privateKey, err := pending.privateKey()
			if err != nil || !pub.Equal(privateKey.Public()) {
				t.Error("pending key does not match CSR")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if attempt == 1 {
				firstKey = pub
				leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{id},
					NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
					ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
				der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				signed = enrollResponse{ID: id, Certificate: testCertificatePEM(der), NodeCA: testCertificatePEM(ca.Raw)}
				// Simulate a registration committed by the server but the response being lost.
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
				return
			}
			if !pub.Equal(firstKey) {
				t.Error("retry changed the registration key")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			reply := signed
			if attempt == 2 {
				reply.ID = "wrong-node"
			}
			_ = json.NewEncoder(w).Encode(reply)
		case "/api/v1/agent/" + id + "/snapshot", "/api/v1/agent/" + id + "/status":
			if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 || r.Header.Get("Authorization") != "" {
				t.Error("normal sync did not authenticate with enrolled mTLS credentials")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/snapshot") {
				_ = json.NewEncoder(w).Encode(agentproto.Snapshot{Revision: revision})
				return
			}
			var status agentproto.NodeStatus
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&status) != nil || status.AppliedRevision != revision || status.Error != "" {
				t.Errorf("invalid applied status: %+v", status)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if status.Traffic == nil || *status.Traffic != (agentproto.TrafficSample{StartedAt: processStartedAt}) {
				t.Errorf("agent's first heartbeat did not report zero traffic: %+v", status.Traffic)
			}
			w.WriteHeader(http.StatusNoContent)
			statusSeen <- struct{}{}
		default:
			t.Error("unexpected API path")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	serverCA := testServerCA(t, server)
	args := []string{"enroll", "-server", server.URL + "/", "-server-ca", serverCA, "-identity", path}
	attemptEnroll := func() error { return runCLI(t.Context(), args, strings.NewReader(token)) }
	if err := attemptEnroll(); err == nil || strings.Contains(err.Error(), token) || attempts.Load() != 1 {
		t.Fatal("lost response should fail once without exposing the token")
	}
	pending, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := runCLI(t.Context(), []string{"-server", server.URL, "-identity", path}, nil); err == nil {
		t.Fatal("run accepted a pending identity")
	}
	if err := attemptEnroll(); err == nil || strings.Contains(err.Error(), token) || attempts.Load() != 2 {
		t.Fatal("mismatched SAN should not finalize enrollment")
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, pending) {
		t.Fatal("rejected response modified the pending identity")
	}
	if err := attemptEnroll(); err != nil || attempts.Load() != 3 {
		t.Fatalf("enrollment retry failed: %v", err)
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("identity is missing or has unsafe permissions: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("enrollment left files besides the identity: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || bytes.Contains(data, []byte(token)) {
		t.Fatal("completed identity is unreadable or contains the token")
	}
	if err := runCLI(t.Context(), args, nil); err != nil || attempts.Load() != 3 {
		t.Fatalf("completed identity should skip stdin and HTTP: %v", err)
	}
	if err := runCLI(t.Context(), []string{"enroll", "-server", "https://other.example", "-identity", path}, nil); err == nil {
		t.Fatal("enrollment accepted an identity from a different origin")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	runDone := make(chan error, 1)
	go func() {
		runDone <- runCLI(ctx, []string{"run", "-server", server.URL, "-server-ca", serverCA, "-identity", path, "-cache", cache, "-poll", "1h"}, nil)
	}()
	select {
	case <-statusSeen:
		cancel()
		if err := <-runDone; err != nil {
			t.Fatal(err)
		}
	case err := <-runDone:
		t.Fatalf("agent exited before reporting status: %v", err)
	case <-ctx.Done():
		t.Fatal("agent did not report applied revision")
	}
	if got, err := restore(cache, server.URL+"/api/v1/agent/"+id, func(agentproto.Snapshot) error { return nil }); err != nil || got != revision {
		t.Fatalf("snapshot was not persisted: revision=%d err=%v", got, err)
	}
}

func TestEnrollRejectsUntrustedTLSAndRedirects(t *testing.T) {
	const token = "test-group-token"
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/v1/agent/enroll" {
			t.Error("enrollment followed a same-origin redirect")
		}
		http.Redirect(w, r, "/redirect", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	args := []string{"enroll", "-server", server.URL, "-identity", filepath.Join(t.TempDir(), "identity.json")}
	if err := runCLI(t.Context(), args, strings.NewReader(token)); err == nil || calls.Load() != 0 {
		t.Fatal("enrollment connected to a server with an untrusted certificate")
	}
	args = append(args, "-server-ca", testServerCA(t, server))
	if err := runCLI(t.Context(), args, strings.NewReader(token)); err == nil || calls.Load() != 1 {
		t.Fatal("enrollment did not stop at a redirect")
	}
}

func TestIdentityValidatesCertificateAndCA(t *testing.T) {
	ca, caKey := newTestNodeCA(t)
	otherCA, _ := newTestNodeCA(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	derKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*x509.Certificate, *agentIdentity) ed25519.PublicKey
	}{
		{"wrong key", func(_ *x509.Certificate, _ *agentIdentity) ed25519.PublicKey { return ca.PublicKey.(ed25519.PublicKey) }},
		{"wrong CA", func(_ *x509.Certificate, i *agentIdentity) ed25519.PublicKey {
			i.NodeCA = testCertificatePEM(otherCA.Raw)
			return pub
		}},
		{"missing server EKU", func(cert *x509.Certificate, _ *agentIdentity) ed25519.PublicKey {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			return pub
		}},
		{"extra SAN", func(cert *x509.Certificate, _ *agentIdentity) ed25519.PublicKey {
			cert.DNSNames = append(cert.DNSNames, "other-node")
			return pub
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := agentIdentity{ID: "node-one", NodeCA: testCertificatePEM(ca.Raw),
				PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: derKey}))}
			cert := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{i.ID},
				NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
			der, err := x509.CreateCertificate(rand.Reader, cert, ca, tc.edit(cert, &i), caKey)
			if err != nil {
				t.Fatal(err)
			}
			i.Certificate = testCertificatePEM(der)
			if _, _, err := i.credentials(); err == nil {
				t.Fatal("accepted invalid credentials")
			}
		})
	}
}

func TestEnrollOptionsAndToken(t *testing.T) {
	for raw, want := range map[string]string{
		"https://EXAMPLE.com:0443/":    "https://example.com",
		"https://[2001:0DB8::1]:9443/": "https://[2001:db8::1]:9443",
		"http://example.com":           "", "https://example.com#": "", "https://example.com?": "",
		"https://example.com/%2f": "", "https://user@example.com": "", "https://example.com:": "",
	} {
		got, err := canonicalOrigin(raw)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("canonicalOrigin(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, f := range []string{"-id=", "-cert=", "-key=", "-node-ca="} {
		if _, err := parseOptions([]string{"-server", "https://example.com", "-identity", "identity.json", f}); err == nil {
			t.Errorf("-identity accepted conflicting flag %s", f)
		}
	}
	for _, token := range []string{"", "first\nsecond", "token\r", strings.Repeat("x", groupTokenLimit+1)} {
		if _, err := readGroupToken(strings.NewReader(token)); err == nil {
			t.Error("accepted empty, invalid, or oversized token")
		}
	}
	if token, err := readGroupToken(strings.NewReader("test-token\r\n")); err != nil || string(token) != "test-token" {
		t.Fatal("registration token line was not read correctly")
	}
}

func TestAgentEnrollmentWithControl(t *testing.T) {
	const adminToken = "test-admin-token-at-least-32-characters"
	const configPath, nodesPath = "/api/v1/config", "/api/v1/nodes"
	const installerPath = "/api/v1/groups/edge/installer"
	const config = `{"nodes":[],"groups":[{"id":"edge","nodes":[]}],"lines":[],"rules":[{"id":"demo","entry":"edge","protocol":"tcp","port":7000,"target":"example.net:443"}]}`
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ca, key := newTestNodeCA(t)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "node-ca-key.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	osName, arch := "linux", runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		arch = "amd64"
	}
	var backend atomic.Pointer[control.Server]
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// On unsupported hosts, emulate only the Linux release's platform metadata.
		// The real agent supplies the CSR and token, and the real control handles the request.
		if r.URL.Path == "/api/v1/agent/enroll" && (runtime.GOOS != osName || runtime.GOARCH != arch) {
			defer r.Body.Close()
			var req enrollRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.OS != runtime.GOOS || req.Arch != runtime.GOARCH {
				t.Error("unexpected enrollment platform metadata")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			req.OS, req.Arch = osName, arch
			body, _ := json.Marshal(req)
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		}
		backend.Load().AgentHandler().ServeHTTP(w, r)
	}))
	webServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backend.Load().WebHandler().ServeHTTP(w, r)
	}))
	defer webServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	serverCA := testServerCA(t, server)
	settings := control.EnrollmentConfig{PublicURL: server.URL, NodeCAKey: keyPath, ServerCA: serverCA}
	statePath, nodeCAPEM := filepath.Join(dir, "state.json"), []byte(testCertificatePEM(ca.Raw))
	reloadControl := func() {
		t.Helper()
		handler, err := control.NewWithEnrollment(statePath, adminToken, settings, nodeCAPEM)
		if err != nil {
			t.Fatal(err)
		}
		backend.Store(handler)
	}
	reloadControl()
	call := func(client *http.Client, baseURL, method, path, token, body string, want int, out any) http.Header {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, baseURL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s: HTTP %d, want %d", method, path, res.StatusCode, want)
		}
		if out != nil && json.NewDecoder(res.Body).Decode(out) != nil {
			t.Fatalf("%s %s: invalid JSON response", method, path)
		}
		return res.Header
	}
	admin := func(method, path, body string, want int, out any) http.Header {
		t.Helper()
		return call(webServer.Client(), webServer.URL, method, path, adminToken, body, want, out)
	}
	type nodeView struct {
		topology.Node
		agentproto.NodeStatus
		LastSeen time.Time `json:"last_seen"`
		Managed  bool      `json:"managed"`
		Group    string    `json:"group"`
		IP       string    `json:"ip"`
		Hostname string    `json:"hostname"`
		OS       string    `json:"os"`
		Arch     string    `json:"arch"`
	}
	listNodes := func() []nodeView {
		t.Helper()
		var nodes []nodeView
		admin(http.MethodGet, nodesPath, "", http.StatusOK, &nodes)
		return nodes
	}
	initial := admin(http.MethodPut, configPath, config, http.StatusOK, nil).Get("ETag")
	if nodes := listNodes(); len(nodes) != 0 {
		t.Fatal("the configured forwarding rule should start with no nodes")
	}
	tokenLine := regexp.MustCompile(`(?m)^printf '%s\\n' '([A-Za-z0-9_-]+)' \| runuser\b`)
	issue := func() string {
		t.Helper()
		var reply struct {
			Script    string    `json:"script"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		const validity = 2 * 24 * time.Hour
		notBefore := time.Now().Add(validity)
		admin(http.MethodPost, installerPath, `{"days":2}`, http.StatusOK, &reply)
		if reply.ExpiresAt.Before(notBefore) || reply.ExpiresAt.After(time.Now().Add(validity)) {
			t.Fatal("installer expiration does not match requested days")
		}
		if !strings.Contains(reply.Script, "\norigin='"+server.URL+"'\n") {
			t.Fatal("installer origin does not point to the Agent TLS server")
		}
		if !strings.Contains(reply.Script, "\nrelease_url='https://github.com/ShiraiKuroko2026/Misakay-Agent/releases/download/v0.1.0'\n") ||
			!strings.Contains(reply.Script, `"$release_url/misakay-agent-linux-$arch"`) ||
			!strings.Contains(reply.Script, `--proto-redir '=https'`) ||
			!strings.Contains(reply.Script, `sha256sum --check --status`) ||
			strings.Contains(reply.Script, "/api/v1/agent/download/") {
			t.Fatal("installer must use HTTPS GitHub release assets with checksum verification")
		}
		if !strings.Contains(reply.Script, " -bind=0.0.0.0 ") {
			t.Fatal("installer does not bind the Agent to 0.0.0.0")
		}
		match := tokenLine.FindStringSubmatch(reply.Script)
		if len(match) != 2 {
			t.Fatal("installer does not pipe a base64url token to runuser")
		}
		return match[1]
	}
	enrollCLI := func(path, token string) error {
		return runCLI(ctx, []string{"enroll", "-server", server.URL, "-server-ca", serverCA, "-identity", path}, strings.NewReader(token+"\n"))
	}
	token := issue()
	identityPath := filepath.Join(dir, "identity.json")
	if err := enrollCLI(identityPath, token); err != nil {
		t.Fatal("agent enrollment with the generated installer token failed")
	}
	identity, err := readIdentity(identityPath, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := identity.credentials()
	if err != nil {
		t.Fatal(err)
	}
	client, err := newControlClient(serverCA, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	agentPath := "/api/v1/agent/" + identity.ID
	call(server.Client(), server.URL, http.MethodGet, agentPath+"/snapshot", "", "", http.StatusForbidden, nil)

	checkSnapshot := func(snap agentproto.Snapshot) error {
		if snap.Revision == 0 || len(snap.Entries) != 1 || len(snap.Hops) != 0 {
			return errors.New("missing forwarding snapshot for the enrolled node")
		}
		entry := snap.Entries[0]
		if entry.RuleID != "demo" || entry.Protocol != "tcp" || entry.Port != 7000 || entry.Target != "example.net:443" || len(entry.Next) != 0 {
			return errors.New("unexpected forwarding rule in the agent snapshot")
		}
		return nil
	}
	syncer := &synchronizer{client: client, source: server.URL + agentPath, cache: filepath.Join(dir, "snapshot.json"), apply: checkSnapshot}
	if err := syncer.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if revision, err := restore(syncer.cache, syncer.source, checkSnapshot); err != nil || revision != syncer.applied || revision == 0 {
		t.Fatalf("failed to restore the applied snapshot: revision=%d, error=%v", revision, err)
	}
	ip, _, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	nodes := listNodes()
	if len(nodes) != 1 {
		t.Fatalf("got %d nodes after enrollment, want 1", len(nodes))
	}
	first := nodes[0]
	if first.ID != identity.ID || first.Address != net.JoinHostPort(ip, "9443") || !first.Managed || first.Group != "edge" ||
		first.IP != ip || first.Hostname != hostname || first.OS != osName || first.Arch != arch ||
		first.AppliedRevision != syncer.applied || first.Error != "" || first.LastSeen.IsZero() {
		t.Fatalf("unexpected enrolled node or status: %+v", first)
	}
	var static topology.Config
	joined := admin(http.MethodGet, configPath, "", http.StatusOK, &static).Get("ETag")
	if joined == "" || joined == initial || len(static.Nodes) != 0 || len(static.Groups) != 1 || static.Groups[0].ID != "edge" || len(static.Groups[0].Nodes) != 0 || len(static.Rules) != 1 || static.Rules[0].ID != "demo" {
		t.Fatalf("static config did not retain the rule and empty group: %+v", static)
	}

	// A normal configuration save must preserve membership, status and installer tokens.
	joined = admin(http.MethodPut, configPath, config, http.StatusOK, nil).Get("ETag")
	if err := syncer.sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := listNodes(); len(got) != 1 || got[0].ID != identity.ID || got[0].AppliedRevision != syncer.applied {
		t.Fatal("configuration save lost the enrolled node or its status")
	} else {
		first = got[0]
	}
	reloadControl()
	// Replay the same key as a pending identity, as if enrollment succeeded but the agent lost the response.
	pendingPath := filepath.Join(dir, "pending.json")
	if err := saveIdentity(pendingPath, agentIdentity{Server: identity.Server, PrivateKey: identity.PrivateKey}, true); err != nil {
		t.Fatal(err)
	}
	if err := enrollCLI(pendingPath, token); err != nil {
		t.Fatal("pending enrollment could not be retried after reloading control state")
	}
	if retry, err := readIdentity(pendingPath, server.URL); err != nil || retry != identity {
		t.Fatal("retry did not recover the original identity and certificate")
	}

	rotated := issue()
	if token == rotated {
		t.Fatal("installer rotation did not generate a fresh token")
	}
	var snapshot agentproto.Snapshot
	call(client, server.URL, http.MethodGet, agentPath+"/snapshot", "", "", http.StatusOK, &snapshot)
	if err := checkSnapshot(snapshot); err != nil || snapshot.Revision != syncer.applied {
		t.Fatalf("snapshot changed after recovery, retry, or rotation: revision=%d, error=%v", snapshot.Revision, err)
	}
	if got := listNodes(); len(got) != 1 || got[0] != first {
		t.Fatal("recovery, retry, or script rotation changed the enrolled node or its status")
	}
	if tag := admin(http.MethodGet, configPath, "", http.StatusOK, nil).Get("ETag"); tag != joined {
		t.Fatal("retry or script rotation unexpectedly changed the config revision")
	}
	freshPath := filepath.Join(dir, "fresh.json")
	if err := enrollCLI(freshPath, token); err == nil || !strings.HasSuffix(err.Error(), "HTTP 401") {
		t.Fatal("the rotated-out installer token was not rejected")
	}
	admin(http.MethodDelete, installerPath, "", http.StatusNoContent, nil)
	if err := enrollCLI(freshPath, rotated); err == nil || !strings.HasSuffix(err.Error(), "HTTP 401") {
		t.Fatal("the deleted installer token was not rejected")
	}

	const loopback = "127.0.0.1"
	listenLoopback := func() *net.TCPListener {
		t.Helper()
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	target := listenLoopback()
	defer target.Close()
	engine := relay.New(loopback, nil, nil, true)
	defer engine.Close()
	syncer.apply, syncer.trafficTotals = engine.Apply, engine.TrafficTotals

	var entryAddr *net.TCPAddr
	// Rules require a nonzero port. Reserve one until the rule is saved, then
	// retry with a fresh port if the engine fails to bind in the handoff window.
	for attempt := 0; ; attempt++ {
		reservation := listenLoopback()
		defer reservation.Close()
		entryAddr = reservation.Addr().(*net.TCPAddr)
		loopbackConfig := fmt.Sprintf(`{"groups":[{"id":"edge","nodes":[]}],"rules":[{"id":"demo","entry":"edge","protocol":"tcp","port":%d,"target":%q}]}`, entryAddr.Port, target.Addr().String())
		admin(http.MethodPut, configPath, loopbackConfig, http.StatusOK, nil)
		if err := reservation.Close(); err != nil {
			t.Fatal(err)
		}
		if err := syncer.sync(ctx); err != nil {
			var op *net.OpError
			if attempt < 2 && errors.As(err, &op) && op.Op == "listen" {
				continue
			}
			t.Fatalf("apply loopback rule: %v", err)
		}
		break
	}

	const upload, download = "upload", "download reply"
	deadline := time.Now().Add(5 * time.Second)
	if err := target.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	conn, err := (&net.Dialer{Deadline: deadline}).DialContext(ctx, "tcp4", entryAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	upstream, err := target.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	for _, c := range []net.Conn{conn, upstream} {
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	transfer := func(src, dst *net.TCPConn, payload string) {
		t.Helper()
		if n, err := io.WriteString(src, payload); err != nil || n != len(payload) {
			t.Fatalf("write TCP payload: %d/%d bytes, %v", n, len(payload), err)
		}
		if err := src.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		// EOF follows the relay's counter update: no polling before sync.
		if got, err := io.ReadAll(dst); err != nil || string(got) != payload {
			t.Fatalf("read TCP payload: got %q, want %q, error %v", got, payload, err)
		}
	}
	transfer(conn.(*net.TCPConn), upstream, upload)
	transfer(upstream, conn.(*net.TCPConn), download)

	type trafficDay struct {
		UploadBytes   uint64 `json:"upload_bytes"`
		DownloadBytes uint64 `json:"download_bytes"`
	}
	for _, phase := range []string{"first report", "repeated report"} {
		if err := syncer.sync(ctx); err != nil {
			t.Fatalf("%s: %v", phase, err)
		}
		var summary struct {
			Today          trafficDay `json:"today"`
			Yesterday      trafficDay `json:"yesterday"`
			ReportingNodes int        `json:"reporting_nodes"`
		}
		admin(http.MethodGet, "/api/v1/statistics/traffic", "", http.StatusOK, &summary)
		// Include both days in case midnight falls between the report and GET.
		up := summary.Today.UploadBytes + summary.Yesterday.UploadBytes
		down := summary.Today.DownloadBytes + summary.Yesterday.DownloadBytes
		if up != uint64(len(upload)) || down != uint64(len(download)) || summary.ReportingNodes != 1 {
			t.Fatalf("%s: traffic = %d upload / %d download from %d nodes, want %d / %d from 1 node", phase, up, down, summary.ReportingNodes, len(upload), len(download))
		}
	}

	admin(http.MethodDelete, nodesPath+"/"+identity.ID, "", http.StatusNoContent, nil)
	reloadControl()
	call(client, server.URL, http.MethodGet, agentPath+"/snapshot", "", "", http.StatusGone, nil)
	call(client, server.URL, http.MethodPost, agentPath+"/status", "", `{"applied_revision":1}`, http.StatusGone, nil)
	if err := syncer.sync(ctx); !errors.Is(err, errRevoked) {
		t.Fatalf("agent did not recognize revocation: %v", err)
	}
	if _, err := os.Stat(syncer.cache); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revoked agent retained cached rules: %v", err)
	}
	if nodes := listNodes(); len(nodes) != 0 {
		t.Fatal("revoked node still appears in the node list after reopening control state")
	}
	replacementToken := issue()
	if err := enrollCLI(freshPath, replacementToken); err != nil {
		t.Fatalf("replacement could not join the same group: %v", err)
	}
	secondPath := filepath.Join(dir, "second.json")
	if err := enrollCLI(secondPath, replacementToken); err != nil {
		t.Fatalf("second replacement could not reuse the group's installer: %v", err)
	}
	if nodes := listNodes(); len(nodes) != 2 || nodes[0].ID == identity.ID || nodes[1].ID == identity.ID || nodes[0].Group != "edge" || nodes[1].Group != "edge" {
		t.Fatal("replacement nodes were not registered as distinct members of the same group")
	}
}
