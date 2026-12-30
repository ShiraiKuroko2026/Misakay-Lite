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
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

const (
	groupTokenLimit     = 4096
	enrollResponseLimit = 256 << 10
	identityLimit       = 512 << 10
)

var (
	dnsLabel    = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	bearerToken = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)
)

type enrollOptions struct {
	server, serverCA, identity string
}

type enrollRequest struct {
	CSR      string `json:"csr"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
}

type enrollResponse struct {
	ID          string `json:"id"`
	Certificate string `json:"certificate"`
	NodeCA      string `json:"node_ca"`
}

type agentIdentity struct {
	Server      string `json:"server"`
	PrivateKey  string `json:"private_key"`
	ID          string `json:"id,omitempty"`
	Certificate string `json:"certificate,omitempty"`
	NodeCA      string `json:"node_ca,omitempty"`
}

func canonicalOrigin(raw string) (string, error) {
	invalid := errors.New("-server 必须为不带路径、用户名或参数的 HTTPS 根地址")
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
		return "", invalid
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", invalid
		}
		host = ip.String()
	} else {
		name := strings.TrimSuffix(host, ".")
		if len(name) > 253 {
			return "", invalid
		}
		for _, label := range strings.Split(name, ".") {
			if !dnsLabel.MatchString(label) {
				return "", invalid
			}
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", invalid
		}
		if n != 443 {
			return "https://" + net.JoinHostPort(host, strconv.FormatUint(n, 10)), nil
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host, nil
}

func parseEnrollOptions(args []string) (enrollOptions, error) {
	var o enrollOptions
	f := flag.NewFlagSet("misakay-agent enroll", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.server, "server", "", "控制端 HTTPS 根地址")
	f.StringVar(&o.serverCA, "server-ca", "", "控制端 CA PEM；留空使用系统根证书")
	f.StringVar(&o.identity, "identity", "", "节点身份文件；注册令牌仅从标准输入读取")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			f.SetOutput(os.Stderr)
			f.Usage()
			return o, err
		}
		return o, errors.New("enroll 只接受 -server、-server-ca 和 -identity 参数")
	}
	if f.NArg() != 0 || o.identity == "" {
		return o, errors.New("请提供 -server 和 -identity；注册令牌仅从标准输入读取")
	}
	var err error
	o.server, err = canonicalOrigin(o.server)
	return o, err
}

func readGroupToken(stdin io.Reader) ([]byte, error) {
	token, err := io.ReadAll(io.LimitReader(stdin, groupTokenLimit+1))
	if err != nil || len(token) > groupTokenLimit {
		return nil, errors.New("无法读取注册令牌，或令牌超过大小限制")
	}
	if bytes.HasSuffix(token, []byte("\n")) {
		token = bytes.TrimSuffix(token[:len(token)-1], []byte("\r"))
	}
	if !bearerToken.Match(token) {
		return nil, errors.New("标准输入中的注册令牌无效")
	}
	return token, nil
}

func readIdentity(path, server string) (agentIdentity, error) {
	var identity agentIdentity
	info, err := os.Lstat(path)
	if err != nil {
		return identity, err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return identity, errors.New("身份文件必须是仅服务账户可访问的常规文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return identity, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return identity, err
	}
	if !os.SameFile(info, opened) || (runtime.GOOS != "windows" && opened.Mode().Perm()&0o077 != 0) {
		return identity, errors.New("身份文件在读取前已更改或权限不安全")
	}
	data, err := io.ReadAll(io.LimitReader(f, identityLimit+1))
	if err != nil {
		return identity, err
	}
	if len(data) > identityLimit || json.Unmarshal(data, &identity) != nil {
		return identity, errors.New("身份文件格式无效")
	}
	if identity.Server != server {
		return identity, errors.New("身份文件不属于当前控制端")
	}
	return identity, nil
}

func (i agentIdentity) pending() bool {
	return i.ID == "" && i.Certificate == "" && i.NodeCA == ""
}

func (i agentIdentity) privateKey() (ed25519.PrivateKey, error) {
	data := bytes.TrimSpace([]byte(i.PrivateKey))
	if !bytes.HasPrefix(data, []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, errors.New("身份文件中的 Ed25519 私钥无效")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("身份文件中的 Ed25519 私钥无效")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if privateKey, ok := key.(ed25519.PrivateKey); err == nil && ok {
		return privateKey, nil
	}
	return nil, errors.New("身份文件中的 Ed25519 私钥无效")
}

func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for data = bytes.TrimSpace(data); len(data) != 0; data = bytes.TrimSpace(data) {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("证书 PEM 格式无效")
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("证书 PEM 格式无效")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("证书 PEM 格式无效")
		}
		certificates = append(certificates, cert)
		data = rest
	}
	if len(certificates) == 0 {
		return nil, errors.New("缺少 PEM 证书")
	}
	return certificates, nil
}

func (i agentIdentity) credentials() (tls.Certificate, *x509.CertPool, error) {
	var pair tls.Certificate
	if !nodeID.MatchString(i.ID) {
		return pair, nil, errors.New("身份中缺少有效的节点 ID；如尚未完成注册，请重试 enroll")
	}
	key, err := i.privateKey()
	if err != nil {
		return pair, nil, err
	}
	chain, err := parseCertificates([]byte(i.Certificate))
	if err != nil {
		return pair, nil, err
	}
	leaf := chain[0]
	if publicKey, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !publicKey.Equal(key.Public()) {
		return pair, nil, errors.New("节点证书与身份私钥不匹配")
	}
	if len(leaf.DNSNames) != 1 || !strings.EqualFold(leaf.DNSNames[0], i.ID) ||
		len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 {
		return pair, nil, errors.New("节点证书须且只能包含当前节点 ID 对应的 DNS SAN")
	}
	if leaf.IsCA || (leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return pair, nil, errors.New("节点证书必须支持 TLS 客户端和服务端认证，且不能是 CA 证书")
	}
	cas, err := parseCertificates([]byte(i.NodeCA))
	if err != nil {
		return pair, nil, err
	}
	roots := x509.NewCertPool()
	for _, ca := range cas {
		if !ca.BasicConstraintsValid || !ca.IsCA || (ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0) {
			return pair, nil, errors.New("node_ca 必须包含有效的 CA 证书")
		}
		roots.AddCert(ca)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: i.ID, Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return pair, nil, errors.New("节点证书无法使用返回的节点 CA 验证")
		}
	}
	pair.Leaf, pair.PrivateKey = leaf, key
	for _, cert := range chain {
		pair.Certificate = append(pair.Certificate, cert.Raw)
	}
	return pair, roots, nil
}

func syncIdentityDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil // Windows does not support fsync on directory handles.
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func saveIdentity(path string, identity agentIdentity, createOnly bool) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".misakay-identity-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := json.NewEncoder(f).Encode(identity); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if createOnly {
		// Publish without replacing another process's pending key.
		if err := os.Link(f.Name(), path); err != nil {
			return err
		}
		if err := os.Remove(f.Name()); err != nil {
			return err
		}
	} else if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncIdentityDir(dir)
}

func enroll(ctx context.Context, o enrollOptions, stdin io.Reader) error {
	identity, err := readIdentity(o.identity, o.server)
	create := errors.Is(err, os.ErrNotExist)
	if err != nil && !create {
		return err
	}
	if !create && !identity.pending() {
		_, _, err := identity.credentials()
		return err
	}
	token, err := readGroupToken(stdin)
	if err != nil {
		return err
	}
	client, err := newControlClient(o.serverCA, &tls.Config{MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}
	if create {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		identity = agentIdentity{Server: o.server, PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
		if err := saveIdentity(o.identity, identity, true); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return fmt.Errorf("保存待注册身份: %w", err)
			}
			identity, err = readIdentity(o.identity, o.server)
			if err != nil {
				return err
			}
			if !identity.pending() {
				_, _, err := identity.credentials()
				return err
			}
		}
	}
	key, err := identity.privateKey()
	if err != nil {
		return err
	}
	if err := syncIdentityDir(filepath.Dir(o.identity)); err != nil {
		return fmt.Errorf("同步待注册身份: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(enrollRequest{
		CSR:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
		Hostname: hostname, OS: runtime.GOOS, Arch: runtime.GOARCH,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.server+"/api/v1/agent/enroll", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+string(token))
	resp, err := client.Do(req)
	if err != nil {
		// HTTP errors can quote server-supplied text (such as a malformed Location).
		return errors.New("HTTPS 注册请求失败；请检查网络连接、控制端地址和 CA")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("注册失败：HTTP %d", resp.StatusCode)
	}
	var result enrollResponse
	data, err := io.ReadAll(io.LimitReader(resp.Body, enrollResponseLimit+1))
	if err != nil || len(data) > enrollResponseLimit || json.Unmarshal(data, &result) != nil {
		return errors.New("注册响应无效或超过大小限制")
	}
	identity.ID, identity.Certificate, identity.NodeCA = result.ID, result.Certificate, result.NodeCA
	if _, _, err := identity.credentials(); err != nil {
		return err
	}
	if err := saveIdentity(o.identity, identity, false); err != nil {
		return fmt.Errorf("保存已注册身份: %w", err)
	}
	return nil
}
