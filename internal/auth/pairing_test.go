package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/storage"
)

func newTestPairingAndOAuthEnv(t *testing.T) (*Service, *storage.DBStore, *time.Time) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "hub.sqlite3")
	store, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("storage.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	secret := []byte(strings.Repeat("p", 32))
	signer, err := NewJWTSigner(secret, 15*time.Minute)
	if err != nil {
		t.Fatalf("NewJWTSigner failed: %v", err)
	}
	now := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	signer.now = func() time.Time { return now }

	svc := NewService(ServiceConfig{
		Users:            store,
		RefreshTokens:    store,
		MFA:              store,
		DaemonPairing:    store,
		OAuth:            store,
		Signer:           signer,
		RegistrationMode: contracts.RegistrationModeClosedSingleOwner,
		MfaRequired:      true,
		Now:              func() time.Time { return now },
	})
	if _, err := svc.InitOwner(context.Background(), "xiao_lfeng", "OwnerSecret!123"); err != nil {
		t.Fatalf("InitOwner failed: %v", err)
	}
	return svc, store, &now
}

func makeTestPKCEPair(verifier string) (string, string) {
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestDaemonPairingConcurrentSingleUseAndRevocation(t *testing.T) {
	svc, store, now := newTestPairingAndOAuthEnv(t)
	ctx := context.Background()

	owner, err := store.GetUserByUsername(ctx, "xiao_lfeng")
	if err != nil {
		t.Fatalf("GetUserByUsername failed: %v", err)
	}

	// 1. 并发 8 协程同时兑换同一个一次性节点临时配对码：恰好仅有 1 次成功并签发长期 vhub_ 节点令牌。
	created, err := svc.CreateDaemonPairingLink(ctx, owner.ID, "mac-studio", 300)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink failed: %v", err)
	}
	if !strings.HasPrefix(created.PlaintextCode, contracts.DaemonPairingCodePrefix) {
		t.Fatalf("expected prefix %s, got %q", contracts.DaemonPairingCodePrefix, created.PlaintextCode)
	}

	const workers = 8
	var (
		wg        sync.WaitGroup
		successes atomic.Int32
		firstRes  contracts.ExchangeDaemonPairingResult
		firstMu   sync.Mutex
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, exErr := svc.ExchangeDaemonPairingKey(ctx, created.PlaintextCode, "daemon-studio-1", "mac-studio", "darwin/arm64", "Studio Node")
			if exErr == nil {
				successes.Add(1)
				firstMu.Lock()
				firstRes = res
				firstMu.Unlock()
			}
		}()
	}
	wg.Wait()

	if successes.Load() != 1 {
		t.Fatalf("expected exactly 1 successful daemon pairing exchange under concurrency, got %d", successes.Load())
	}
	if !strings.HasPrefix(firstRes.RelayToken, contracts.RelayTokenPrefix) || firstRes.Token.ID == "" {
		t.Fatalf("expected long-term vhub_ token from exchange, got %+v", firstRes)
	}
	if firstRes.Username != owner.Username {
		t.Fatalf("expected username %q, got %q", owner.Username, firstRes.Username)
	}

	// 验证临时配对链接已回填关联的长期 relay_tokens.id，且长期令牌处于有效未吊销态。
	links, err := svc.ListDaemonPairingLinks(ctx, owner.ID)
	if err != nil || len(links) != 1 || links[0].IssuedTokenID != firstRes.Token.ID || links[0].ConsumedAtMs == 0 {
		t.Fatalf("expected consumed pairing link referencing issued_token_id=%q, got %+v err=%v", firstRes.Token.ID, links, err)
	}
	tokens, err := store.ListRelayTokensByUser(ctx, owner.ID)
	if err != nil || len(tokens) != 1 || tokens[0].ID != firstRes.Token.ID || tokens[0].Label != "Studio Node" {
		t.Fatalf("expected persisted relay token record, got %+v err=%v", tokens, err)
	}

	// 2. 过期与手动吊销临时配对码均拒绝兑换。
	expiredLink, err := svc.CreateDaemonPairingLink(ctx, owner.ID, "expired-node", 60)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink expired failed: %v", err)
	}
	*now = now.Add(61 * time.Second)
	if _, err := svc.ExchangeDaemonPairingKey(ctx, expiredLink.PlaintextCode, "d-exp", "host", "linux/amd64", ""); !errors.Is(err, contracts.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition on expired code, got %v", err)
	}

	revokedLink, err := svc.CreateDaemonPairingLink(ctx, owner.ID, "revoked-node", 300)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink revoked failed: %v", err)
	}
	if err := svc.RevokeDaemonPairingLink(ctx, owner.ID, revokedLink.Link.ID); err != nil {
		t.Fatalf("RevokeDaemonPairingLink failed: %v", err)
	}
	if _, err := svc.ExchangeDaemonPairingKey(ctx, revokedLink.PlaintextCode, "d-rev", "host", "linux/amd64", ""); !errors.Is(err, contracts.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition on revoked code, got %v", err)
	}
}

func TestOAuthPKCEValidationExchangeRefreshAndGrantRevocation(t *testing.T) {
	svc, store, now := newTestPairingAndOAuthEnv(t)
	ctx := context.Background()

	owner, err := store.GetUserByUsername(ctx, "xiao_lfeng")
	if err != nil {
		t.Fatalf("GetUserByUsername failed: %v", err)
	}

	verifier, challenge := makeTestPKCEPair("verdor_pkce_verifier_secret_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ")

	// 1. 非法 client_id、非 loopback 重定向与降级 plain challenge 必须全部拦截。
	if err := svc.ValidateAuthorizeRequest("evil-client", "http://127.0.0.1:43210/oauth/callback", challenge, "S256"); !errors.Is(err, contracts.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for unknown client_id, got %v", err)
	}
	if err := svc.ValidateAuthorizeRequest("verdor-desktop", "https://evil.example.com/oauth/callback", challenge, "S256"); !errors.Is(err, contracts.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for non-loopback redirect_uri, got %v", err)
	}
	if err := svc.ValidateAuthorizeRequest("verdor-desktop", "http://127.0.0.1:43210/oauth/callback", challenge, "plain"); !errors.Is(err, contracts.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for plain PKCE method, got %v", err)
	}

	// 2. 签发一次性授权码，校验 redirect_to 携带 code + state。
	redirectURI := "http://127.0.0.1:43210/oauth/callback"
	created, err := svc.CreateOAuthAuthorizationCode(ctx, owner.ID, "verdor-desktop", redirectURI, challenge, "S256", "st-123", "relay", "Travel MacBook")
	if err != nil {
		t.Fatalf("CreateOAuthAuthorizationCode failed: %v", err)
	}
	if !strings.HasPrefix(created.Code, contracts.OAuthAuthCodePrefix) {
		t.Fatalf("expected oauth code prefix %s, got %q", contracts.OAuthAuthCodePrefix, created.Code)
	}
	parsedRedirect, err := url.Parse(created.RedirectTo)
	if err != nil || parsedRedirect.Query().Get("code") != created.Code || parsedRedirect.Query().Get("state") != "st-123" {
		t.Fatalf("unexpected redirect_to URL: %q err=%v", created.RedirectTo, err)
	}

	// 3. 错误 PKCE code_verifier 禁止兑换；正确 verifier 成功兑换并产出 scope=oauth 双令牌；重放同授权码必失败。
	if _, err := svc.ExchangeOAuthAuthorizationCode(ctx, "verdor-desktop", created.Code, redirectURI, "wrong_verifier_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_01234", "darwin/arm64"); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong PKCE verifier, got %v", err)
	}

	exRes, err := svc.ExchangeOAuthAuthorizationCode(ctx, "verdor-desktop", created.Code, redirectURI, verifier, "darwin/arm64")
	if err != nil {
		t.Fatalf("ExchangeOAuthAuthorizationCode failed: %v", err)
	}
	if _, err := svc.ExchangeOAuthAuthorizationCode(ctx, "verdor-desktop", created.Code, redirectURI, verifier, "darwin/arm64"); !errors.Is(err, contracts.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition on replayed auth code, got %v", err)
	}

	claims, err := svc.signer.VerifyAccessToken(exRes.Tokens.AccessToken)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if claims.Scope != contracts.TokenScopeOAuth || claims.GrantID != exRes.Grant.ID {
		t.Fatalf("expected scope=oauth with grant_id %q, got %+v", exRes.Grant.ID, claims)
	}

	// 4. RefreshToken 轮换继续保持 scope=oauth 与 GrantID；吊销 oauth_grant 后立即作废活跃状态与刷新能力。
	rotated, err := svc.RefreshToken(ctx, exRes.Tokens.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshToken for oauth grant failed: %v", err)
	}
	rotClaims, err := svc.signer.VerifyAccessToken(rotated.AccessToken)
	if err != nil || rotClaims.Scope != contracts.TokenScopeOAuth || rotClaims.GrantID != exRes.Grant.ID {
		t.Fatalf("refreshed oauth token lost scope/grant_id: %+v err=%v", rotClaims, err)
	}

	if err := svc.RevokeOAuthGrant(ctx, owner.ID, exRes.Grant.ID); err != nil {
		t.Fatalf("RevokeOAuthGrant failed: %v", err)
	}
	active, err := svc.IsOAuthGrantActive(ctx, exRes.Grant.ID)
	if err != nil || active {
		t.Fatalf("expected oauth grant inactive after revoke, active=%v err=%v", active, err)
	}
	if _, err := svc.RefreshToken(ctx, rotated.RefreshToken); !errors.Is(err, contracts.ErrTokenRevoked) && !errors.Is(err, contracts.ErrRefreshTokenReused) {
		t.Fatalf("expected refresh rejected after grant revoke, got %v", err)
	}

	// 5. 过期授权码（>120s）拒绝消费。
	_, challenge2 := makeTestPKCEPair("verdor_pkce_verifier_secret_expired_case_ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	expCode, err := svc.CreateOAuthAuthorizationCode(ctx, owner.ID, "verdor-cli", "http://localhost:41111/oauth/callback", challenge2, "S256", "s2", "relay", "CLI")
	if err != nil {
		t.Fatalf("CreateOAuthAuthorizationCode(expired) failed: %v", err)
	}
	*now = now.Add(125 * time.Second)
	if _, err := svc.ExchangeOAuthAuthorizationCode(ctx, "verdor-cli", expCode.Code, "http://localhost:41111/oauth/callback", "verdor_pkce_verifier_secret_expired_case_ABCDEFGHIJKLMNOPQRSTUVWXYZ", "linux/amd64"); !errors.Is(err, contracts.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition on expired oauth code, got %v", err)
	}
}

func TestOAuthRedirectURIAllowlistVerdorScheme(t *testing.T) {
	svc, _, _ := newTestPairingAndOAuthEnv(t)

	cases := []struct {
		name        string
		clientID    string
		redirectURI string
		want        bool
	}{
		{
			name:        "desktop exact verdor callback allowed",
			clientID:    "verdor-desktop",
			redirectURI: "verdor://oauth/callback",
			want:        true,
		},
		{
			name:        "mobile exact verdor callback allowed",
			clientID:    "verdor-mobile",
			redirectURI: "verdor://oauth/callback",
			want:        true,
		},
		{
			name:        "scheme and host case insensitive allowed",
			clientID:    "verdor-desktop",
			redirectURI: "VERDOR://OAUTH/callback",
			want:        true,
		},
		{
			name:        "cli denied verdor custom scheme",
			clientID:    "verdor-cli",
			redirectURI: "verdor://oauth/callback",
			want:        false,
		},
		{
			name:        "web denied verdor custom scheme",
			clientID:    "verdor-web",
			redirectURI: "verdor://oauth/callback",
			want:        false,
		},
		{
			name:        "reject query parameters",
			clientID:    "verdor-desktop",
			redirectURI: "verdor://oauth/callback?x=1",
			want:        false,
		},
		{
			name:        "reject fragment",
			clientID:    "verdor-desktop",
			redirectURI: "verdor://oauth/callback#frag",
			want:        false,
		},
		{
			name:        "reject userinfo",
			clientID:    "verdor-desktop",
			redirectURI: "verdor://user@oauth/callback",
			want:        false,
		},
		{
			name:        "reject unexpected port",
			clientID:    "verdor-desktop",
			redirectURI: "verdor://oauth:443/callback",
			want:        false,
		},
		{
			name:        "reject non callback path",
			clientID:    "verdor-desktop",
			redirectURI: "verdor://oauth/other",
			want:        false,
		},
		{
			name:        "reject hub pair path as oauth callback",
			clientID:    "verdor-desktop",
			redirectURI: "verdor://hub/pair",
			want:        false,
		},
		{
			name:        "reject isolated verdor-plugin scheme",
			clientID:    "verdor-desktop",
			redirectURI: "verdor-plugin://foo/bar",
			want:        false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := svc.IsRedirectURIAllowed(tc.clientID, tc.redirectURI); got != tc.want {
				t.Fatalf("IsRedirectURIAllowed(%q, %q) = %v, want %v", tc.clientID, tc.redirectURI, got, tc.want)
			}
		})
	}
}

func TestOAuthVerdorSchemePKCEEndToEnd(t *testing.T) {
	svc, store, _ := newTestPairingAndOAuthEnv(t)
	ctx := context.Background()

	owner, err := store.GetUserByUsername(ctx, "xiao_lfeng")
	if err != nil {
		t.Fatalf("GetUserByUsername failed: %v", err)
	}

	for _, clientID := range []string{"verdor-desktop", "verdor-mobile"} {
		t.Run(clientID, func(t *testing.T) {
			verifier, challenge := makeTestPKCEPair("verdor_scheme_pkce_verifier_" + clientID + "_0123456789_ABCDEFGH")
			redirectURI := "verdor://oauth/callback"

			created, err := svc.CreateOAuthAuthorizationCode(
				ctx,
				owner.ID,
				clientID,
				redirectURI,
				challenge,
				"S256",
				"state-"+clientID,
				"relay",
				"Custom Scheme Client",
			)
			if err != nil {
				t.Fatalf("CreateOAuthAuthorizationCode(%s) failed: %v", clientID, err)
			}

			parsed, err := url.Parse(created.RedirectTo)
			if err != nil {
				t.Fatalf("parse redirect_to failed: %v", err)
			}
			if parsed.Scheme != "verdor" || parsed.Host != "oauth" || parsed.Path != "/callback" {
				t.Fatalf("unexpected custom scheme redirect target: %q", created.RedirectTo)
			}
			if parsed.Query().Get("code") != created.Code || parsed.Query().Get("state") != "state-"+clientID {
				t.Fatalf("missing code or state in redirect_to: %q", created.RedirectTo)
			}

			exRes, err := svc.ExchangeOAuthAuthorizationCode(ctx, clientID, created.Code, redirectURI, verifier, "darwin/arm64")
			if err != nil {
				t.Fatalf("ExchangeOAuthAuthorizationCode(%s) failed: %v", clientID, err)
			}
			claims, err := svc.signer.VerifyAccessToken(exRes.Tokens.AccessToken)
			if err != nil {
				t.Fatalf("VerifyAccessToken failed: %v", err)
			}
			if claims.Scope != contracts.TokenScopeOAuth || claims.GrantID != exRes.Grant.ID {
				t.Fatalf("expected scope=oauth and matching grant_id, got %+v", claims)
			}

			// 重放同一授权码必须拒绝
			if _, err := svc.ExchangeOAuthAuthorizationCode(ctx, clientID, created.Code, redirectURI, verifier, "darwin/arm64"); !errors.Is(err, contracts.ErrFailedPrecondition) {
				t.Fatalf("expected ErrFailedPrecondition on replayed code, got %v", err)
			}
		})
	}
}
