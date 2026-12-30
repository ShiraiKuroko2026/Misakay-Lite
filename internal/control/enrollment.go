package control

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"misakay/internal/topology"
	"misakay/pkg/agentproto"
)

const managedPeerPort = "9443"

// EnrollmentConfig enables configuration-free joining for Linux agents.
type EnrollmentConfig struct {
	PublicURL, NodeCAKey, AgentDir, ServerCA string
}

type enrollmentOptions struct {
	origin, agentDir string
	nodeCA, serverCA []byte
	issuer           *x509.Certificate
	key              crypto.Signer
}

type installerCredential struct {
	Digest    [sha256.Size]byte `json:"digest"`
	ExpiresAt time.Time         `json:"expires_at"`
}

type managedNode struct {
	Group       string            `json:"group"`
	IP          string            `json:"ip"`
	Hostname    string            `json:"hostname"`
	OS          string            `json:"os"`
	Arch        string            `json:"arch"`
	PublicKey   [sha256.Size]byte `json:"public_key_digest"`
	Certificate string            `json:"certificate"`
	Revoked     bool              `json:"revoked,omitempty"`
}

func (n managedNode) topologyNode(id string) topology.Node {
	return topology.Node{ID: id, Address: net.JoinHostPort(n.IP, managedPeerPort)}
}

var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func enrollmentOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	invalid := errors.New("MISAKAY_PUBLIC_URL 必须是不带路径、用户信息或参数的 HTTPS 根地址")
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

func loadEnrollment(c EnrollmentConfig, nodeCA []byte) (*enrollmentOptions, error) {
	if c == (EnrollmentConfig{}) {
		return nil, nil
	}
	origin, err := enrollmentOrigin(c.PublicURL)
	if err != nil {
		return nil, err
	}
	if c.NodeCAKey == "" || c.AgentDir == "" {
		return nil, errors.New("自动入组还需要 MISAKAY_NODE_CA_KEY 和 MISAKAY_AGENT_DIR")
	}
	keyPEM, err := os.ReadFile(c.NodeCAKey)
	if err != nil {
		return nil, fmt.Errorf("读取节点 CA 私钥: %w", err)
	}
	ca, err := tls.X509KeyPair(nodeCA, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("加载节点 CA 签发密钥: %w", err)
	}
	now := time.Now()
	if len(ca.Certificate) != 1 || !ca.Leaf.IsCA || ca.Leaf.CheckSignatureFrom(ca.Leaf) != nil ||
		now.Before(ca.Leaf.NotBefore) || !now.Before(ca.Leaf.NotAfter) {
		return nil, errors.New("自动入组需要有效的单张自签节点 CA 证书")
	}
	var serverCA []byte
	if c.ServerCA != "" {
		serverCA, err = os.ReadFile(c.ServerCA)
		if err != nil {
			return nil, fmt.Errorf("读取控制端 CA: %w", err)
		}
		if !x509.NewCertPool().AppendCertsFromPEM(serverCA) {
			return nil, errors.New("MISAKAY_SERVER_CA 不包含有效的 PEM 证书")
		}
	}
	return &enrollmentOptions{origin: origin, agentDir: c.AgentDir, nodeCA: nodeCA,
		serverCA: serverCA, issuer: ca.Leaf, key: ca.PrivateKey.(crypto.Signer)}, nil
}

func groupIndex(c *topology.Config, id string) int {
	return slices.IndexFunc(c.Groups, func(g topology.Group) bool { return g.ID == id })
}

func compileState(state diskState) (map[string]agentproto.Snapshot, error) {
	cfg := *state.Config
	static, err := compile(cfg, state.Revision)
	if err != nil || len(state.Managed) == 0 {
		return static, err
	}
	cfg.Nodes = slices.Clone(cfg.Nodes)
	cfg.Groups = slices.Clone(cfg.Groups)
	for i := range cfg.Groups {
		cfg.Groups[i].Nodes = slices.Clone(cfg.Groups[i].Nodes)
	}
	for _, id := range slices.Sorted(maps.Keys(state.Managed)) {
		node := state.Managed[id]
		if slices.ContainsFunc(state.Config.Nodes, func(n topology.Node) bool { return strings.EqualFold(n.ID, id) }) {
			return nil, fmt.Errorf("静态节点 ID %q 已被自动入组保留", id)
		}
		if node.Revoked {
			continue
		}
		i := groupIndex(state.Config, node.Group)
		if i < 0 {
			return nil, fmt.Errorf("节点组 %q 仍有自动入组节点，请先撤销节点", node.Group)
		}
		for _, rule := range cfg.Rules {
			if rule.Entry == node.Group && rule.Protocol == "tcp" && strconv.Itoa(int(rule.Port)) == managedPeerPort {
				return nil, fmt.Errorf("规则 %q 的 TCP 端口 %s 已用于 Agent 中继", rule.ID, managedPeerPort)
			}
		}
		cfg.Nodes = append(cfg.Nodes, node.topologyNode(id))
		cfg.Groups[i].Nodes = append(cfg.Groups[i].Nodes, id)
	}
	return compile(cfg, state.Revision)
}

func (s *Server) installer(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		methodNotAllowed(w, "POST, DELETE")
		return
	}
	var expires time.Time
	if r.Method == http.MethodPost {
		if s.enrollment == nil {
			writeError(w, http.StatusServiceUnavailable, "控制端未启用自动入组")
			return
		}
		input, ok := readRequest[struct {
			Days *int `json:"days"`
		}](w, r, 1024)
		if !ok {
			return
		}
		days := 30
		if input.Days != nil {
			days = *input.Days
		}
		if days < 1 || days > 365 {
			writeError(w, http.StatusBadRequest, "安装脚本有效期须为 1–365 天")
			return
		}
		expires = time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
	}
	group := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	if groupIndex(s.state.Config, group) < 0 {
		writeError(w, http.StatusNotFound, "节点组不存在")
		return
	}
	next := s.state
	next.Installers = make(map[string]installerCredential, len(s.state.Installers)+1)
	maps.Copy(next.Installers, s.state.Installers)
	if r.Method == http.MethodDelete {
		if _, exists := next.Installers[group]; exists {
			delete(next.Installers, group)
			if err := s.commit(next); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	token := base64.RawURLEncoding.EncodeToString(randBytes(32))
	next.Installers[group] = installerCredential{Digest: sha256.Sum256([]byte(token)), ExpiresAt: expires}
	if err := s.commit(next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Script    string    `json:"script"`
		ExpiresAt time.Time `json:"expires_at"`
	}{renderInstaller(s.enrollment.origin, token, s.enrollment.serverCA), expires})
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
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

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if s.enrollment == nil {
		writeError(w, http.StatusServiceUnavailable, "控制端未启用自动入组")
		return
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		writeError(w, http.StatusUnauthorized, "需要有效的节点组安装令牌")
		return
	}
	scheme, token, ok := strings.Cut(auth[0], " ")
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if !ok || !strings.EqualFold(scheme, "Bearer") || err != nil || len(decoded) != 32 {
		writeError(w, http.StatusUnauthorized, "需要有效的节点组安装令牌")
		return
	}
	req, ok := readRequest[enrollRequest](w, r, 8<<10)
	if !ok {
		return
	}
	if len(req.Hostname) > 255 || strings.IndexFunc(req.Hostname, unicode.IsControl) >= 0 ||
		req.OS != "linux" || (req.Arch != "amd64" && req.Arch != "arm64") {
		writeError(w, http.StatusBadRequest, "主机名、系统或架构无效")
		return
	}
	data := bytes.TrimSpace([]byte(req.CSR))
	block, rest := pem.Decode(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE REQUEST-----")) || block == nil ||
		block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		writeError(w, http.StatusBadRequest, "证书请求须为单个 PEM CSR")
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.PublicKeyAlgorithm != x509.Ed25519 || csr.CheckSignature() != nil {
		writeError(w, http.StatusBadRequest, "证书请求须使用有效的 Ed25519 签名")
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	ip, ipErr := netip.ParseAddr(host)
	if err != nil || ipErr != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		writeError(w, http.StatusBadRequest, "无法获取有效的连接来源 IP")
		return
	}
	resp, code, message := s.register(sha256.Sum256([]byte(token)), csr, req, ip.Unmap().String())
	if code != http.StatusOK {
		writeError(w, code, message)
		return
	}
	writeJSON(w, code, resp)
}

func (s *Server) register(digest [sha256.Size]byte, csr *x509.CertificateRequest, req enrollRequest, ip string) (enrollResponse, int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	group := ""
	for id, credential := range s.state.Installers {
		if subtle.ConstantTimeCompare(digest[:], credential.Digest[:]) == 1 && now.Before(credential.ExpiresAt) {
			group = id
			break
		}
	}
	if group == "" || groupIndex(s.state.Config, group) < 0 {
		return enrollResponse{}, http.StatusUnauthorized, "节点组安装令牌已失效或不正确"
	}
	key := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	for id, node := range s.state.Managed {
		if node.PublicKey != key {
			continue
		}
		if node.Revoked || node.Group != group {
			return enrollResponse{}, http.StatusConflict, "此节点身份已被撤销或属于其他节点组"
		}
		return enrollResponse{id, node.Certificate, string(s.enrollment.nodeCA)}, http.StatusOK, ""
	}
	id := "agent-" + hex.EncodeToString(randBytes(16))
	if _, exists := s.state.Managed[id]; exists {
		return enrollResponse{}, http.StatusConflict, "生成的节点 ID 已存在，请重试"
	}
	next := s.state
	next.Revision++
	if next.Revision == 0 {
		return enrollResponse{}, http.StatusConflict, "配置版本号已达上限"
	}
	cert, err := s.enrollment.signNode(id, csr.PublicKey.(ed25519.PublicKey), now)
	if err != nil {
		return enrollResponse{}, http.StatusInternalServerError, "无法签发节点证书"
	}
	next.Managed = make(map[string]managedNode, len(s.state.Managed)+1)
	maps.Copy(next.Managed, s.state.Managed)
	next.Managed[id] = managedNode{Group: group, IP: ip, Hostname: req.Hostname, OS: req.OS, Arch: req.Arch, PublicKey: key, Certificate: cert}
	snapshots, err := compileState(next)
	if err != nil {
		return enrollResponse{}, http.StatusUnprocessableEntity, err.Error()
	}
	if err := s.commit(next); err != nil {
		return enrollResponse{}, http.StatusInternalServerError, err.Error()
	}
	s.snapshots = snapshots
	return enrollResponse{id, cert, string(s.enrollment.nodeCA)}, http.StatusOK, ""
}

func (o *enrollmentOptions) signNode(id string, key ed25519.PublicKey, now time.Time) (string, error) {
	end := now.AddDate(1, 0, 0)
	if o.issuer.NotAfter.Before(end) {
		end = o.issuer.NotAfter
	}
	if !now.Before(end) {
		return "", errors.New("节点 CA 已过期")
	}
	serial := new(big.Int).SetBytes(randBytes(16))
	serial.SetBit(serial, 128, 1)
	leaf := &x509.Certificate{
		SerialNumber: serial, DNSNames: []string{id}, NotBefore: now.Add(-5 * time.Minute), NotAfter: end,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, o.issuer, key, o.key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func (s *Server) revokeNode(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodDelete {
		methodNotAllowed(w, "DELETE")
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	node, exists := s.state.Managed[id]
	if !exists {
		writeError(w, http.StatusNotFound, "自动入组节点不存在")
		return
	}
	if node.Revoked {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	next := s.state
	next.Revision++
	if next.Revision == 0 {
		writeError(w, http.StatusConflict, "配置版本号已达上限")
		return
	}
	node.Revoked = true
	next.Managed = maps.Clone(s.state.Managed)
	next.Managed[id] = node
	next.Reports = maps.Clone(s.state.Reports)
	delete(next.Reports, id)
	snapshots, err := compileState(next)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := s.commit(next); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.snapshots = snapshots
	w.WriteHeader(http.StatusNoContent)
}
