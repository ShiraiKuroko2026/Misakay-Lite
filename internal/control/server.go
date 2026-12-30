package control

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"misakay/internal/topology"
	"misakay/pkg/agentproto"
)

const (
	maxConfigBody = 1 << 20
	maxStatusBody = 8 << 10
)

type Server struct {
	webMux, agentMux *http.ServeMux
	adminDigest      [sha256.Size]byte
	statePath        string
	enrollment       *enrollmentOptions

	mu        sync.RWMutex
	state     diskState
	snapshots map[string]agentproto.Snapshot
}

// ValidateAdminToken checks that the token can be used as a single Bearer credential.
func ValidateAdminToken(token string) error {
	if len(token) < 32 {
		return errors.New("管理员 token 至少需要 32 个字符")
	}
	for _, c := range token {
		if c < '!' || c > '~' {
			return errors.New("管理员 token 必须由非空白可打印 ASCII 字符组成")
		}
	}
	return nil
}

// New 加载单进程 JSON 状态，供管理和 Agent 接口共享。
func New(statePath, adminToken string) (*Server, error) {
	return NewWithEnrollment(statePath, adminToken, EnrollmentConfig{}, nil)
}

func NewWithEnrollment(statePath, adminToken string, config EnrollmentConfig, nodeCA []byte) (*Server, error) {
	if err := ValidateAdminToken(adminToken); err != nil {
		return nil, err
	}
	enrollment, err := loadEnrollment(config, nodeCA)
	if err != nil {
		return nil, err
	}
	path, state, snapshots, err := openState(statePath)
	if err != nil {
		return nil, err
	}
	s := &Server{
		webMux: http.NewServeMux(), agentMux: http.NewServeMux(),
		adminDigest: sha256.Sum256([]byte(adminToken)),
		statePath:   path, state: state, snapshots: snapshots, enrollment: enrollment,
	}
	s.webMux.HandleFunc("/api/v1/config", s.config)
	s.webMux.HandleFunc("/api/v1/settings/site", s.site)
	s.webMux.HandleFunc("/api/v1/statistics/traffic", s.trafficSummary)
	s.webMux.HandleFunc("/api/v1/nodes", s.nodes)
	s.webMux.HandleFunc("/api/v1/nodes/{id}", s.revokeNode)
	s.webMux.HandleFunc("/api/v1/groups/{id}/installer", s.installer)
	s.agentMux.HandleFunc("/api/v1/agent/enroll", s.enroll)
	s.agentMux.HandleFunc("/api/v1/agent/download/amd64", s.agentDownload)
	s.agentMux.HandleFunc("/api/v1/agent/download/arm64", s.agentDownload)
	s.agentMux.HandleFunc("/api/v1/agent/{id}/snapshot", s.snapshot)
	s.agentMux.HandleFunc("/api/v1/agent/{id}/status", s.status)
	for _, mux := range []*http.ServeMux{s.webMux, s.agentMux} {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusNotFound, "接口不存在")
		})
	}
	return s, nil
}

func (s *Server) WebHandler() http.Handler {
	return apiHandler(s.webMux, false)
}

func (s *Server) AgentHandler() http.Handler {
	return apiHandler(s.agentMux, true)
}

func apiHandler(mux *http.ServeMux, requireTLS bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if requireTLS && r.TLS == nil {
			writeError(w, http.StatusForbidden, "Agent 接口仅接受 HTTPS")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	auth := r.Header.Values("Authorization")
	if len(auth) == 1 {
		scheme, token, ok := strings.Cut(auth[0], " ")
		if ok && strings.EqualFold(scheme, "Bearer") {
			digest := sha256.Sum256([]byte(strings.TrimLeft(token, " ")))
			if subtle.ConstantTimeCompare(digest[:], s.adminDigest[:]) == 1 {
				return true
			}
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="misakay-admin"`)
	writeError(w, http.StatusUnauthorized, "需要有效的管理员 Bearer token")
	return false
}

func requireNode(w http.ResponseWriter, r *http.Request, id string) bool {
	if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		writeError(w, http.StatusForbidden, "需要经节点 CA 验证的客户端证书")
		return false
	}
	if err := r.TLS.PeerCertificates[0].VerifyHostname(id); err != nil {
		writeError(w, http.StatusForbidden, "客户端证书的 SAN 与节点 ID 不匹配")
		return false
	}
	return true
}

func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		cfg, rev := s.state.Config, s.state.Revision
		s.mu.RUnlock()
		w.Header().Set("ETag", configETag(rev))
		writeJSON(w, http.StatusOK, cfg)
	case http.MethodPut:
		cfg, ok := readRequest[topology.Config](w, r, maxConfigBody)
		if !ok {
			return
		}
		etag, code, message := s.updateConfig(cfg, r.Header.Values("If-Match"))
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		if code != http.StatusOK {
			writeError(w, code, message)
			return
		}
		writeJSON(w, code, cfg)
	default:
		methodNotAllowed(w, "GET, PUT")
	}
}

func (s *Server) updateConfig(cfg topology.Config, ifMatch []string) (etag string, code int, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := configETag(s.state.Revision)
	if len(ifMatch) != 0 && !matchesETag(ifMatch, current) {
		return current, http.StatusPreconditionFailed, "配置版本已过期，请重新读取配置"
	}
	rev := s.state.Revision + 1
	if rev == 0 {
		return "", http.StatusConflict, "配置版本号已达上限"
	}
	next := s.state
	next.Config, next.Revision = &cfg, rev
	snapshots, err := compileState(next)
	if err != nil {
		return "", http.StatusUnprocessableEntity, err.Error()
	}
	next.Reports = make(map[string]nodeReport)
	for id, report := range s.state.Reports {
		if _, ok := snapshots[id]; ok {
			next.Reports[id] = report
		}
	}
	next.Installers = maps.Clone(s.state.Installers)
	maps.DeleteFunc(next.Installers, func(id string, _ installerCredential) bool { return groupIndex(&cfg, id) < 0 })
	if err := s.commit(next); err != nil {
		return "", http.StatusInternalServerError, err.Error()
	}
	s.snapshots = snapshots
	return configETag(rev), http.StatusOK, ""
}

func configETag(rev uint64) string {
	return `"` + strconv.FormatUint(rev, 10) + `"`
}

func matchesETag(values []string, current string) bool {
	if len(values) == 1 && strings.TrimSpace(values[0]) == "*" {
		return true
	}
	for _, value := range values {
		for _, tag := range strings.Split(value, ",") {
			if strings.TrimSpace(tag) == current {
				return true
			}
		}
	}
	return false
}

type nodeView struct {
	topology.Node
	agentproto.NodeStatus
	LastSeen *time.Time `json:"last_seen,omitempty"`
	Group    string     `json:"group,omitempty"`
	Managed  bool       `json:"managed,omitempty"`
	IP       string     `json:"ip,omitempty"`
	Hostname string     `json:"hostname,omitempty"`
	OS       string     `json:"os,omitempty"`
	Arch     string     `json:"arch,omitempty"`
}

func (s *Server) nodes(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	s.mu.RLock()
	nodes := make([]nodeView, 0, len(s.state.Config.Nodes))
	appendView := func(view nodeView) {
		if report, ok := s.state.Reports[view.ID]; ok {
			view.NodeStatus = report.Status
			view.LastSeen = &report.LastSeen
		}
		nodes = append(nodes, view)
	}
	for _, node := range s.state.Config.Nodes {
		appendView(nodeView{Node: node})
	}
	for _, id := range slices.Sorted(maps.Keys(s.state.Managed)) {
		n := s.state.Managed[id]
		if !n.Revoked {
			appendView(nodeView{Node: n.topologyNode(id), Group: n.Group, Managed: true, IP: n.IP,
				Hostname: n.Hostname, OS: n.OS, Arch: n.Arch})
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, nodes)
}

func (s *Server) snapshot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !requireNode(w, r, id) {
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	s.mu.RLock()
	snapshot, ok := s.snapshots[id]
	code, err := s.managedAccess(id, r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	s.mu.RUnlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "节点未配置")
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !requireNode(w, r, id) {
		return
	}
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	status, ok := readRequest[agentproto.NodeStatus](w, r, maxStatusBody)
	if !ok {
		return
	}
	code, err := s.recordStatus(id, status, r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	w.WriteHeader(code)
}

// managedAccess requires the state lock and an already authenticated node SAN.
func (s *Server) managedAccess(id string, publicKey []byte) (int, error) {
	if node, exists := s.state.Managed[id]; exists {
		if sha256.Sum256(publicKey) != node.PublicKey {
			return http.StatusForbidden, errors.New("客户端证书不属于此节点")
		}
		if node.Revoked {
			return http.StatusGone, errors.New("节点已撤销")
		}
	}
	return 0, nil
}

func (s *Server) recordStatus(id string, status agentproto.NodeStatus, publicKey []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if code, err := s.managedAccess(id, publicKey); err != nil {
		return code, err
	}
	if _, ok := s.snapshots[id]; !ok {
		return http.StatusNotFound, errors.New("节点未配置")
	}
	next := s.state
	next.Reports = make(map[string]nodeReport, len(s.state.Reports)+1)
	maps.Copy(next.Reports, s.state.Reports)
	now := time.Now().UTC()
	report := next.Reports[id]
	report.Status, report.LastSeen = status, now
	next.Reports[id] = report
	recordTraffic(&next, id, status.Traffic, now)
	if err := s.commit(next); err != nil {
		return http.StatusInternalServerError, err
	}
	return http.StatusNoContent, nil
}

// commit requires the write lock; failed writes leave the in-memory state unchanged.
func (s *Server) commit(next diskState) error {
	if err := saveState(s.statePath, next); err != nil {
		log.Printf("保存控制端状态失败: %v", err)
		return errors.New("无法持久化状态，更新未生效")
	}
	s.state = next
	return nil
}

func compile(cfg topology.Config, rev uint64) (map[string]agentproto.Snapshot, error) {
	snapshots, err := topology.Compile(cfg, rev)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(cfg.Nodes))
	for _, n := range cfg.Nodes {
		// DNS SAN matching is case-insensitive even though topology IDs are not.
		key := strings.ToLower(n.ID)
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("节点 ID %q 与另一节点仅大小写不同，无法使用证书区分", n.ID)
		}
		seen[key] = struct{}{}
	}
	return snapshots, nil
}

func decodeObject[T any](r io.Reader) (T, error) {
	var zero T
	var value *T
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&value); err != nil {
		return zero, err
	}
	if value == nil {
		return zero, errors.New("必须提供 JSON 对象，不能为 null")
	}
	var extra json.RawMessage
	if err := d.Decode(&extra); err != io.EOF {
		if err != nil {
			return zero, err
		}
		return zero, errors.New("只接受一个 JSON 对象")
	}
	return *value, nil
}

func readRequest[T any](w http.ResponseWriter, r *http.Request, limit int64) (T, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	value, err := decodeObject[T](r.Body)
	if err == nil {
		return value, true
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "请求体超过大小限制")
	} else {
		writeError(w, http.StatusBadRequest, "无效的 JSON 请求："+err.Error())
	}
	var zero T
	return zero, false
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "不支持此 HTTP 方法")
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
