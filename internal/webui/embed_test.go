package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestWebUIHandlerRoutingAndSecurityHeaders(t *testing.T) {
	mockFS := fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><html><body>VerdorHub UI</body></html>")},
		"assets/app-123.js": {Data: []byte("console.log('ok');")},
	}
	h := newHandlerFromFS(mockFS, nil)

	// 1. 根路径与前端子路由均返回 index.html 且禁止缓存。
	for _, target := range []string{"/", "/clients", "/nodes"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", target, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "VerdorHub UI") {
			t.Fatalf("GET %s expected index.html body, got %q", target, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s expected no-store Cache-Control, got %q", target, rec.Header().Get("Cache-Control"))
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("GET %s missing security headers: %v", target, rec.Header())
		}
	}

	// 2. 命中静态 JS 资产直接返回并带不可变缓存。
	req := httptest.NewRequest(http.MethodGet, "/assets/app-123.js", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /assets/app-123.js expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable cache-control for hashed asset, got %q", rec.Header().Get("Cache-Control"))
	}

	// 3. 缺失 /assets/* 与误落入的非 GET/协议路径返回 404，绝不回落 HTML。
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/assets/missing.js"},
		{http.MethodGet, "/favicon.ico"},
		{http.MethodGet, "/verdor.hub.v1.Unknown/Foo"},
		{http.MethodGet, "/bridge/unknown"},
		{http.MethodPost, "/"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s expected 404, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// 4. 源码仅保留 .gitkeep 占位未构建前端时返回 fallbackHTML（含 VerdorHub，无断链）。
	fallbackHandler := newHandlerFromFS(fstest.MapFS{".gitkeep": {}}, fallbackHTML)
	fbReq := httptest.NewRequest(http.MethodGet, "/", nil)
	fbRec := httptest.NewRecorder()
	fallbackHandler.ServeHTTP(fbRec, fbReq)
	fbBody, _ := io.ReadAll(fbRec.Body)
	if fbRec.Code != http.StatusOK || !strings.Contains(string(fbBody), "VerdorHub") {
		t.Fatalf("fallback Handler GET / failed: code=%d body=%q", fbRec.Code, string(fbBody))
	}

	// 5. 真实嵌入 dist/index.html 或 fallbackHTML 可用（确保纯 Go 单测无需先构建前端）。
	realReq := httptest.NewRequest(http.MethodGet, "/", nil)
	realRec := httptest.NewRecorder()
	Handler().ServeHTTP(realRec, realReq)
	body, _ := io.ReadAll(realRec.Body)
	if realRec.Code != http.StatusOK || !strings.Contains(string(body), "VerdorHub") {
		t.Fatalf("embedded Handler GET / failed: code=%d body=%q", realRec.Code, string(body))
	}
}
