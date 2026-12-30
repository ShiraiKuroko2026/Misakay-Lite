package control

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"misakay/internal/topology"
	"misakay/pkg/agentproto"
)

const (
	testToken    = "0123456789abcdef0123456789abcdef"
	configPath   = "/api/v1/config"
	nodesPath    = "/api/v1/nodes"
	snapshotPath = "/api/v1/agent/node-a/snapshot"
	statusPath   = "/api/v1/agent/node-a/status"
	validConfig  = `{"nodes":[{"id":"node-a","address":"127.0.0.1:9001"}],"groups":[{"id":"edge","nodes":["node-a"]}],"lines":[],"rules":[{"id":"demo","entry":"edge","protocol":"tcp","port":7000,"target":"example.net:443"}]}`
)

func newTestServer(t *testing.T, path string) *Server {
	t.Helper()
	s, err := New(path, testToken)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func call(s *Server, method, path, body, token, etag string, tlsState *tls.ConnectionState) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.TLS = tlsState
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if etag != "" {
		r.Header.Set("If-Match", etag)
	}
	w := httptest.NewRecorder()
	handler := s.WebHandler()
	if strings.HasPrefix(path, "/api/v1/agent/") {
		handler = s.AgentHandler()
	}
	handler.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("HTTP %d, want %d: %s", w.Code, want, w.Body)
	}
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(w.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestConfigPersistenceAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := newTestServer(t, path)
	tlsState := &tls.ConnectionState{}
	admin := func(method, body, tag string) *httptest.ResponseRecorder {
		return call(s, method, configPath, body, testToken, tag, tlsState)
	}
	expect(t, call(s, http.MethodGet, configPath, "", "", "", tlsState), http.StatusUnauthorized)
	expect(t, call(s, http.MethodGet, configPath, "", testToken+"x", "", tlsState), http.StatusUnauthorized)
	expect(t, call(s, http.MethodGet, configPath, "", testToken, "", nil), http.StatusOK)
	first := admin(http.MethodGet, "", "")
	expect(t, first, http.StatusOK)
	put := admin(http.MethodPut, validConfig, first.Header().Get("ETag"))
	expect(t, put, http.StatusOK)
	if put.Header().Get("ETag") != `"1"` {
		t.Fatalf("unexpected ETag: %s", put.Header().Get("ETag"))
	}
	var want topology.Config
	if err := json.Unmarshal([]byte(validConfig), &want); err != nil {
		t.Fatal(err)
	}
	if got := decode[topology.Config](t, put); !reflect.DeepEqual(got, want) {
		t.Fatalf("PUT did not return raw topology.Config: %+v", got)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte(testToken)) {
		t.Fatal("token stored in state file")
	}
	if info, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("state permissions = %v", info.Mode().Perm())
	}
	for _, tc := range []struct {
		name, body string
		code       int
	}{
		{"invalid topology", `{"groups":[{"id":"edge","nodes":["missing"]}]}`, http.StatusUnprocessableEntity},
		{"case collision", `{"nodes":[{"id":"Aa","address":"a:1"},{"id":"aa","address":"b:2"}]}`, http.StatusUnprocessableEntity},
		{"envelope", `{"config":{}}`, http.StatusBadRequest},
		{"null", `null`, http.StatusBadRequest},
		{"extra JSON", `{} {}`, http.StatusBadRequest},
		{"too large", strings.Repeat(" ", maxConfigBody) + `{}`, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expect(t, admin(http.MethodPut, tc.body, ""), tc.code)
		})
	}
	expect(t, admin(http.MethodPut, `{}`, `"0"`), http.StatusPreconditionFailed)
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("rejected update changed state on disk: %v", err)
	}
	s = newTestServer(t, path)
	get := admin(http.MethodGet, "", "")
	expect(t, get, http.StatusOK)
	if got := decode[topology.Config](t, get); !reflect.DeepEqual(got, want) || get.Header().Get("ETag") != `"1"` {
		t.Fatalf("restart did not load old configuration and version: %s %s", get.Header().Get("ETag"), get.Body)
	}
}

func TestNodeAuthorizationAndReports(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := newTestServer(t, path)
	adminTLS := &tls.ConnectionState{}
	expect(t, call(s, http.MethodPut, configPath, validConfig, testToken, "", adminTLS), http.StatusOK)
	verified := func(id string) *tls.ConnectionState {
		leaf := &x509.Certificate{DNSNames: []string{id}}
		return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	}
	nodeTLS := verified("node-a")
	for _, tlsState := range []*tls.ConnectionState{nil, adminTLS, {PeerCertificates: nodeTLS.PeerCertificates}, verified("node-b")} {
		expect(t, call(s, http.MethodGet, snapshotPath, "", testToken, "", tlsState), http.StatusForbidden)
		expect(t, call(s, http.MethodPost, statusPath, `{}`, "", "", tlsState), http.StatusForbidden)
	}
	expect(t, call(s, http.MethodGet, "/api/v1/agent/node-b/snapshot", "", "", "", verified("node-b")), http.StatusNotFound)
	w := call(s, http.MethodGet, snapshotPath, "", "", "", nodeTLS)
	expect(t, w, http.StatusOK)
	if got := decode[agentproto.Snapshot](t, w); got.Revision != 1 || len(got.Entries) != 1 || got.Entries[0].RuleID != "demo" {
		t.Fatalf("unexpected snapshot: %+v", got)
	}
	expect(t, call(s, http.MethodPost, statusPath, `null`, "", "", nodeTLS), http.StatusBadRequest)
	expect(t, call(s, http.MethodGet, statusPath, "", "", "", nodeTLS), http.StatusMethodNotAllowed)
	before := time.Now().UTC()
	expect(t, call(s, http.MethodPost, statusPath, `{"applied_revision":1,"error":"example"}`, "", "", nodeTLS), http.StatusNoContent)
	s = newTestServer(t, path)
	w = call(s, http.MethodGet, nodesPath, "", testToken, "", adminTLS)
	expect(t, w, http.StatusOK)
	nodes := decode[[]nodeView](t, w)
	if len(nodes) != 1 || nodes[0].ID != "node-a" || nodes[0].AppliedRevision != 1 || nodes[0].Error != "example" {
		t.Fatalf("unexpected nodes after restart: %s", w.Body)
	}
	seen := nodes[0].LastSeen
	if seen == nil || seen.Location() != time.UTC || seen.Before(before) || seen.After(time.Now()) {
		t.Fatalf("unexpected UTC last_seen: %v", seen)
	}
	expect(t, call(s, http.MethodPut, configPath, `{}`, testToken, `"1"`, adminTLS), http.StatusOK)
	expect(t, call(s, http.MethodPost, statusPath, `{}`, "", "", nodeTLS), http.StatusNotFound)
	if got := newTestServer(t, path); len(got.state.Reports) != 0 {
		t.Fatal("removed node's reports persisted")
	}
}

func TestSiteSettings(t *testing.T) {
	const endpoint = "/api/v1/settings/site"
	path := filepath.Join(t.TempDir(), "state.json")
	s := newTestServer(t, path)
	tlsState := &tls.ConnectionState{}
	admin := func(method, body, tag string) *httptest.ResponseRecorder {
		return call(s, method, endpoint, body, testToken, tag, tlsState)
	}
	expect(t, call(s, http.MethodGet, endpoint, "", "", "", tlsState), http.StatusUnauthorized)
	expect(t, call(s, http.MethodGet, endpoint, "", testToken, "", nil), http.StatusOK)
	before := admin(http.MethodGet, "", "")
	expect(t, before, http.StatusOK)
	if got := decode[siteSettings](t, before); got.Name != "Misakay" || got.Announcement != "" {
		t.Fatalf("默认设置错误：%+v", got)
	}
	tag := before.Header().Get("ETag")
	expect(t, admin(http.MethodPut, `{"name":"  "}`, tag), http.StatusUnprocessableEntity)
	expect(t, admin(http.MethodPut, `{"name":"运维站","announcement":"<script>"}`, ""), http.StatusPreconditionRequired)
	updated := admin(http.MethodPut, `{"name":" 运维站 ","announcement":" 第一行\r\n第二行 <test> "}`, tag)
	expect(t, updated, http.StatusOK)
	expect(t, admin(http.MethodPut, `{"name":"旧表单"}`, tag), http.StatusPreconditionFailed)
	configTag := call(s, http.MethodGet, configPath, "", testToken, "", tlsState).Header().Get("ETag")
	if configTag != `"0"` {
		t.Fatalf("站点设置修改了 Agent 配置修订：%s", configTag)
	}
	expect(t, call(s, http.MethodPut, configPath, validConfig, testToken, configTag, tlsState), http.StatusOK)
	s = newTestServer(t, path)
	persisted := admin(http.MethodGet, "", "")
	if got := decode[siteSettings](t, persisted); got.Name != "运维站" || got.Announcement != "第一行\n第二行 <test>" ||
		persisted.Header().Get("ETag") != updated.Header().Get("ETag") {
		t.Fatalf("保存拓扑或重启后未保留站点设置：%+v", got)
	}
	expect(t, admin(http.MethodPut, `{"name":"运维站","announcement":""}`, persisted.Header().Get("ETag")), http.StatusOK)
}

func TestTrafficSummaryPersistence(t *testing.T) {
	const endpoint = "/api/v1/statistics/traffic"
	path := filepath.Join(t.TempDir(), "state.json")
	s := newTestServer(t, path)
	adminTLS := &tls.ConnectionState{}
	leaf := &x509.Certificate{DNSNames: []string{"node-a"}}
	nodeTLS := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	expect(t, call(s, http.MethodGet, endpoint, "", "", "", nodeTLS), http.StatusUnauthorized)
	expect(t, call(s, http.MethodPut, configPath, validConfig, testToken, "", adminTLS), http.StatusOK)
	const first = `{"applied_revision":1,"traffic":{"started_at":"2026-01-01T00:00:00Z","upload_bytes":12,"download_bytes":23}}`
	const second = `{"applied_revision":1,"traffic":{"started_at":"2026-01-01T00:00:00Z","upload_bytes":18,"download_bytes":24}}`
	const restarted = `{"applied_revision":1,"traffic":{"started_at":"2026-01-01T00:01:00Z","upload_bytes":2,"download_bytes":3}}`
	post := func(body string) {
		expect(t, call(s, http.MethodPost, statusPath, body, "", "", nodeTLS), http.StatusNoContent)
	}
	post(first)
	s = newTestServer(t, path)
	for _, body := range []string{first, `{"applied_revision":1}`, second, restarted, second} {
		post(body)
	}
	summary := decode[trafficOverview](t, call(s, http.MethodGet, endpoint, "", testToken, "", adminTLS))
	if got := summary.Today; !got.Sampled || got.UploadBytes != 20 || got.DownloadBytes != 27 || summary.ReportingNodes != 1 {
		t.Fatalf("未正确去重或累计：%+v", summary)
	}
}

func TestTrafficDayRollover(t *testing.T) {
	before := time.Date(2026, 10, 9, 15, 59, 59, 0, time.UTC)
	after := before.Add(time.Second)
	state := diskState{Reports: map[string]nodeReport{"edge": {}}}
	recordTraffic(&state, "edge", &agentproto.TrafficSample{StartedAt: before, UploadBytes: 100, DownloadBytes: 50}, before)
	recordTraffic(&state, "edge", &agentproto.TrafficSample{StartedAt: before, UploadBytes: 101, DownloadBytes: 52}, after)
	s := &Server{state: state}
	got := s.trafficOverview(after)
	if got.Today.Date != "2026-10-10" || got.Today.UploadBytes != 1 || got.Today.DownloadBytes != 2 ||
		got.Yesterday.Date != "2026-10-09" || got.Yesterday.UploadBytes != 100 || got.Yesterday.DownloadBytes != 50 {
		t.Fatalf("跨日统计错误：%+v", got)
	}
}

func TestConcurrentIfMatch(t *testing.T) {
	s := newTestServer(t, filepath.Join(t.TempDir(), "state.json"))
	start := make(chan struct{})
	results := make(chan int, 2)
	for range 2 {
		go func() {
			<-start
			results <- call(s, http.MethodPut, configPath, validConfig, testToken, `"0"`, &tls.ConnectionState{}).Code
		}()
	}
	close(start)
	a, b := <-results, <-results
	if !((a == http.StatusOK && b == http.StatusPreconditionFailed) || (b == http.StatusOK && a == http.StatusPreconditionFailed)) {
		t.Fatalf("expected one authorized update, got %d and %d", a, b)
	}
}

func TestPersistenceFailureDoesNotPublish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := newTestServer(t, path)
	tlsState := &tls.ConnectionState{}
	expect(t, call(s, http.MethodPut, configPath, validConfig, testToken, "", tlsState), http.StatusOK)
	// Make the destination a directory to force replacement (not JSON encoding) to fail.
	backup := path + ".backup"
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	expect(t, call(s, http.MethodPut, configPath, `{}`, testToken, `"1"`, tlsState), http.StatusInternalServerError)
	get := call(s, http.MethodGet, configPath, "", testToken, "", tlsState)
	if got := decode[topology.Config](t, get); len(got.Nodes) != 1 || get.Header().Get("ETag") != `"1"` {
		t.Fatalf("failed write published new config: %s %s", get.Header().Get("ETag"), get.Body)
	}
	if tmp, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".misakay-state-*")); err != nil || len(tmp) != 0 {
		t.Fatalf("temporary state not cleaned up: %v %v", tmp, err)
	}
}

func TestCorruptStateFailsStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	for _, data := range []string{`{`, `{}`, `{"config":{"nodes":[{"id":"bad"}]},"revision":1}`} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(path, testToken); err == nil {
			t.Fatalf("accepted invalid persisted state: %q", data)
		}
	}
}
