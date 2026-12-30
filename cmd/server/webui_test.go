//go:build webui

package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"misakay/internal/control"
)

func TestWebUI(t *testing.T) {
	api, err := control.New(filepath.Join(t.TempDir(), "state.json"), testToken)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := withWebUI(api.WebHandler())
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, "http://example.test"+path, nil))
		if response.Code != want {
			t.Fatalf("%s %s: HTTP %d, want %d", method, path, response.Code, want)
		}
		return response
	}
	root := request(http.MethodGet, "/", http.StatusOK)
	if root.Header().Get("Cache-Control") != "no-store" || !strings.Contains(root.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") || !strings.Contains(root.Body.String(), "Misakay Lite") {
		t.Fatal("首页内容或安全响应头不正确")
	}
	if request(http.MethodHead, "/", http.StatusOK).Body.Len() != 0 {
		t.Fatal("HEAD 首页响应不应含正文")
	}
	for suffix, contentType := range map[string]string{"js": "javascript", "css": "text/css"} {
		asset := regexp.MustCompile(`"(/assets/[a-zA-Z0-9_.-]+\.` + suffix + `)"`).FindStringSubmatch(root.Body.String())
		if len(asset) != 2 {
			t.Fatalf("首页未引用构建产物 .%s", suffix)
		}
		response := request(http.MethodGet, asset[1], http.StatusOK)
		if !strings.Contains(response.Header().Get("Content-Type"), contentType) || !strings.Contains(response.Header().Get("Cache-Control"), "immutable") || response.Body.Len() == 0 {
			t.Fatalf("资源 %s 的内容或响应头不正确", asset[1])
		}
	}
	request(http.MethodPost, "/", http.StatusMethodNotAllowed)
	request(http.MethodGet, "/assets/missing.js", http.StatusNotFound)
	request(http.MethodGet, "/assets/", http.StatusNotFound)
	request(http.MethodGet, "/api/v1/config", http.StatusUnauthorized)
	request(http.MethodGet, "/api/v1/agent/node/snapshot", http.StatusNotFound)
}
