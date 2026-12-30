package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testToken = "0123456789abcdef0123456789abcdef"

func TestParseOptions(t *testing.T) {
	required := []string{"-agent-tls-cert", "cert.pem", "-agent-tls-key", "key.pem", "-node-ca", "ca.pem"}
	if _, err := parseOptions(nil, "", io.Discard); err == nil {
		t.Fatal("missing options were accepted")
	} else {
		for _, name := range []string{"-agent-tls-cert", "-agent-tls-key", "-node-ca", "-admin-token", "MISAKAY_ADMIN_TOKEN"} {
			if !strings.Contains(err.Error(), name) {
				t.Errorf("missing option %s was not reported: %v", name, err)
			}
		}
	}
	if _, err := parseOptions(required, "short", io.Discard); err == nil {
		t.Fatal("short token accepted")
	}
	opts, err := parseOptions(required, testToken, io.Discard)
	if err != nil || opts.adminToken != testToken || opts.listen != "127.0.0.1:8080" || opts.agentListen != "127.0.0.1:8443" || opts.state != "misakay-state.json" {
		t.Fatalf("defaults/fallback did not apply: %v", err)
	}
	if opts.agentTLSCert != "cert.pem" || opts.agentTLSKey != "key.pem" || opts.nodeCA != "ca.pem" {
		t.Fatal("Agent TLS flags did not apply")
	}
	flagToken := strings.Repeat("x", 32)
	args := append(append([]string{}, required...), "-admin-token", flagToken, "-listen", "127.0.0.1:9080", "-agent-listen", "127.0.0.1:9443", "-state", "other.json")
	opts, err = parseOptions(args, testToken, io.Discard)
	if err != nil || opts.adminToken != flagToken || opts.listen != "127.0.0.1:9080" || opts.agentListen != "127.0.0.1:9443" || opts.state != "other.json" {
		t.Fatalf("flag overrides did not apply: %v", err)
	}
	var output bytes.Buffer
	if _, err := parseOptions([]string{"-unknown=" + testToken}, "", &output); err == nil || strings.Contains(err.Error()+output.String(), testToken) {
		t.Fatalf("invalid argument was accepted or leaked its value")
	}
	if _, err := parseOptions([]string{"-help"}, testToken, &output); !errors.Is(err, flag.ErrHelp) || strings.Contains(output.String(), testToken) {
		t.Fatalf("help did not work or exposed a token")
	}
}

func issueCertificate(t *testing.T, template, issuer *x509.Certificate, issuerKey ed25519.PrivateKey) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if issuer == nil {
		issuer, issuerKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, pub, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestHTTPAndAgentHTTPSAuthentication(t *testing.T) {
	for _, key := range []string{"MISAKAY_PUBLIC_URL", "MISAKAY_NODE_CA_KEY", "MISAKAY_AGENT_DIR", "MISAKAY_SERVER_CA"} {
		t.Setenv(key, "")
	}

	now := time.Now()
	template := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature,
		}
	}
	caTemplate := template(1, "test CA")
	caTemplate.IsCA = true
	caTemplate.BasicConstraintsValid = true
	caTemplate.KeyUsage |= x509.KeyUsageCertSign
	ca, caKey := issueCertificate(t, caTemplate, nil, nil)
	serverTemplate := template(2, "test server")
	serverTemplate.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	serverTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	serverCert, serverKey := issueCertificate(t, serverTemplate, ca, caKey)
	clientCert := func(serial int64, id string, issuer *x509.Certificate, key ed25519.PrivateKey) *tls.Certificate {
		leaf := template(serial, id)
		leaf.DNSNames = []string{id}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		cert, privateKey := issueCertificate(t, leaf, issuer, key)
		return &tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: privateKey}
	}
	node := clientCert(3, "node-a", ca, caKey)
	wrongNode := clientCert(4, "node-b", ca, caKey)
	untrusted := clientCert(5, "node-a", nil, nil)

	dir := t.TempDir()
	writePEM := func(name, kind string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: raw}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	opts := options{
		listen:       "127.0.0.1:8080",
		agentListen:  "127.0.0.1:8443",
		agentTLSCert: writePEM("server.pem", "CERTIFICATE", serverCert.Raw),
		agentTLSKey:  writePEM("server-key.pem", "PRIVATE KEY", keyDER),
		nodeCA:       writePEM("node-ca.pem", "CERTIFICATE", ca.Raw),
		state:        filepath.Join(dir, "state.json"),
		adminToken:   testToken,
	}
	web, agent, err := newHTTPServers(opts)
	if err != nil {
		t.Fatal(err)
	}
	if web.Addr != opts.listen || agent.Addr != opts.agentListen {
		t.Fatalf("unexpected listen addresses: Web=%q, Agent=%q", web.Addr, agent.Addr)
	}
	if web.TLSConfig != nil || agent.TLSConfig == nil || agent.TLSConfig.ClientAuth != tls.VerifyClientCertIfGiven || agent.TLSConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("expected TLS with client certificate verification on Agent only")
	}
	for _, srv := range []*http.Server{web, agent} {
		if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
			t.Fatalf("HTTP timeouts were not configured for %s", srv.Addr)
		}
	}
	webHTTP := httptest.NewServer(web.Handler)
	defer webHTTP.Close()
	agentHTTPS := httptest.NewUnstartedServer(agent.Handler)
	agentHTTPS.TLS = agent.TLSConfig
	agentHTTPS.StartTLS()
	defer agentHTTPS.Close()
	agentHTTP := httptest.NewServer(agent.Handler)
	defer agentHTTP.Close()

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	agentClient := func(cert *tls.Certificate) *http.Client {
		tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		if cert != nil {
			tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
		}
		transport := &http.Transport{TLSClientConfig: tlsConfig}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 5 * time.Second}
	}
	call := func(client *http.Client, origin, method, path, body string, admin bool, want int) {
		t.Helper()
		req, err := http.NewRequest(method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if admin {
			req.Header.Set("Authorization", "Bearer "+testToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			if want == 0 && strings.Contains(err.Error(), "remote error: tls:") {
				return
			}
			t.Fatalf("%s %s: %v", method, req.URL, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			b, _ := io.ReadAll(resp.Body)
			if want == 0 {
				t.Fatalf("%s %s: got HTTP %d, want TLS rejection: %s", method, req.URL, resp.StatusCode, b)
			}
			t.Fatalf("%s %s: got HTTP %d, want %d: %s", method, req.URL, resp.StatusCode, want, b)
		}
	}
	const config = "/api/v1/config"
	const snapshot = "/api/v1/agent/node-a/snapshot"
	const status = "/api/v1/agent/node-a/status"
	const configBody = `{"nodes":[{"id":"node-a","address":"localhost:9001"}]}`
	call(webHTTP.Client(), webHTTP.URL, http.MethodPut, config, configBody, false, http.StatusUnauthorized)
	call(webHTTP.Client(), webHTTP.URL, http.MethodPut, config, configBody, true, http.StatusOK)
	call(webHTTP.Client(), webHTTP.URL, http.MethodGet, snapshot, "", true, http.StatusNotFound)
	call(agentHTTP.Client(), agentHTTP.URL, http.MethodGet, snapshot, "", false, http.StatusForbidden)

	noCert := agentClient(nil)
	validCert := agentClient(node)
	call(noCert, agentHTTPS.URL, http.MethodGet, config, "", true, http.StatusNotFound)
	call(validCert, agentHTTPS.URL, http.MethodGet, config, "", true, http.StatusNotFound)
	call(noCert, agentHTTPS.URL, http.MethodGet, snapshot, "", true, http.StatusForbidden)
	call(agentClient(wrongNode), agentHTTPS.URL, http.MethodGet, snapshot, "", false, http.StatusForbidden)
	call(agentClient(untrusted), agentHTTPS.URL, http.MethodGet, snapshot, "", false, 0)
	call(validCert, agentHTTPS.URL, http.MethodGet, snapshot, "", false, http.StatusOK)
	call(validCert, agentHTTPS.URL, http.MethodPost, status, `{"applied_revision":1}`, false, http.StatusNoContent)
}
