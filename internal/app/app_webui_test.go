package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

func TestRuntimeServesEmbeddedWebUIAndIsolatesAPI(t *testing.T) {
	cfg := config.DefaultConfig(t.TempDir())
	cfg.Storage.SQLitePath = filepath.Join(t.TempDir(), "hub.sqlite3")
	cfg.Auth.RegistrationMode = contracts.RegistrationModeClosedSingleOwner
	cfg.Auth.MfaRequired = true

	rt, err := New(cfg, Options{})
	if err != nil {
		t.Fatalf("app.New failed: %v", err)
	}
	defer func() { _ = rt.Close() }()

	h := rt.Handler()

	// 1. 根路径 GET / 与前端路由回落返回 200 HTML。
	for _, path := range []string{"/", "/nodes", "/clients"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("GET %s expected 200 text/html, got %d (%s)", path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}

	// 2. /healthz 与 Connect-Web JSON RPC 照常工作。
	hzReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hzRec := httptest.NewRecorder()
	h.ServeHTTP(hzRec, hzReq)
	if hzRec.Code != http.StatusOK || !strings.Contains(hzRec.Body.String(), `"ok"`) {
		t.Fatalf("GET /healthz failed: %d %s", hzRec.Code, hzRec.Body.String())
	}

	rpcReq := httptest.NewRequest(http.MethodPost, "/verdor.hub.v1.AuthService/GetServerPolicy", strings.NewReader(`{}`))
	rpcReq.Header.Set("Content-Type", "application/json")
	rpcReq.Header.Set("Connect-Protocol-Version", "1")
	rpcRec := httptest.NewRecorder()
	h.ServeHTTP(rpcRec, rpcReq)
	if rpcRec.Code != http.StatusOK || !strings.Contains(rpcRec.Body.String(), "REGISTRATION_MODE_CLOSED_SINGLE_OWNER") {
		t.Fatalf("POST GetServerPolicy failed: %d %s", rpcRec.Code, rpcRec.Body.String())
	}

	// 3. 未知 RPC 或错误 /assets/* 路径不回落 HTML。
	badReq := httptest.NewRequest(http.MethodGet, "/assets/nonexistent.js", nil)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusNotFound {
		t.Fatalf("GET missing asset expected 404, got %d", badRec.Code)
	}

	// 4. DaemonPairingService / OAuthService 与 Auth/Mfa/Directory 服务均可访问。
	if rt.DaemonPairingService() == nil {
		t.Fatal("expected DaemonPairingService non-nil")
	}
	if rt.OAuthService() == nil {
		t.Fatal("expected OAuthService non-nil")
	}
	if _, err := rt.AuthService().GetServerPolicy(context.Background()); err != nil {
		t.Fatalf("GetServerPolicy via service failed: %v", err)
	}
}
