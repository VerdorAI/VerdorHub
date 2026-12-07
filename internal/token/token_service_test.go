package token

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/storage"
)

// ==============================
// Relay 中心令牌签发、核验、隔离与吊销联动测试
// ==============================

func TestRelayTokenCreateVerifyExpiryRevokeAndNotifier(t *testing.T) {
	store, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: ":memory:",
	})
	if err != nil {
		t.Fatalf("open memory sqlite failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()

	// 准备两个独立账号满足外键约束并验证跨账号隔离。
	for _, u := range []contracts.User{
		{ID: "user-a", Username: "alice", PasswordHash: "h", Role: contracts.UserRoleOwner, CreatedAtMs: nowMs, UpdatedAtMs: nowMs},
		{ID: "user-b", Username: "bob", PasswordHash: "h", Role: contracts.UserRoleUser, CreatedAtMs: nowMs, UpdatedAtMs: nowMs},
	} {
		if err := store.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser(%s) failed: %v", u.ID, err)
		}
	}

	notifier := &spyControlNotifier{}
	svc := NewService(ServiceConfig{
		Repo:             store,
		Notifier:         notifier,
		LastUsedThrottle: 30 * time.Second,
		Now:              func() time.Time { return now },
	})

	// 1. 注入长期令牌记录（模拟由 DaemonPairingService 兑换落盘），校验前缀、哈希与列出脱敏。
	created := seedTestRelayToken(t, store, "user-a", "mac-studio", 0, nowMs)
	if !strings.HasPrefix(created.PlaintextToken, contracts.RelayTokenPrefix) {
		t.Fatalf("expected plaintext token prefix %q, got %q", contracts.RelayTokenPrefix, created.PlaintextToken)
	}
	if created.Token.TokenPrefix != created.PlaintextToken[:RelayTokenPrefixDisplayLen] {
		t.Fatalf("unexpected token prefix: got %q want %q", created.Token.TokenPrefix, created.PlaintextToken[:RelayTokenPrefixDisplayLen])
	}
	if created.Token.TokenHash == created.PlaintextToken || created.Token.TokenHash == "" {
		t.Fatalf("database TokenHash must store hash rather than plaintext")
	}

	// 验证数据库持久化记录确实只存哈希且不等于明文。
	listed, err := svc.ListRelayTokens(ctx, "user-a")
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListRelayTokens failed: len=%d err=%v", len(listed), err)
	}
	if listed[0].TokenHash == created.PlaintextToken {
		t.Fatalf("stored token hash must never equal plaintext token")
	}

	// 2. VerifyRelayToken：有效令牌通过并刷新 last_used_at；不存在/格式错误返回 ErrUnauthorized。
	verified, err := svc.VerifyRelayToken(ctx, created.PlaintextToken)
	if err != nil {
		t.Fatalf("VerifyRelayToken valid token failed: %v", err)
	}
	if verified.ID != created.Token.ID || verified.UserID != "user-a" || verified.LastUsedAtMs != nowMs {
		t.Fatalf("unexpected verified token: %+v", verified)
	}
	if _, err := svc.VerifyRelayToken(ctx, "vhub_nonexistent_token_value"); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for unknown token, got %v", err)
	}
	if _, err := svc.VerifyRelayToken(ctx, "invalid_prefix_token"); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for bad prefix, got %v", err)
	}

	// 3. 注入带过期时间的令牌，超过过期时间后 VerifyRelayToken 返回 ErrUnauthorized。
	expiring := seedTestRelayToken(t, store, "user-a", "temp-box", now.Add(60*time.Second).UnixMilli(), nowMs)
	if _, err := svc.VerifyRelayToken(ctx, expiring.PlaintextToken); err != nil {
		t.Fatalf("expiring token should be valid before expiry, got %v", err)
	}
	now = now.Add(61 * time.Second)
	if _, err := svc.VerifyRelayToken(ctx, expiring.PlaintextToken); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired token, got %v", err)
	}

	// 4. 跨账号越权调用 RevokeRelayToken 必须返回 ErrNotFound 且绝不触发 Notifier。
	if err := svc.RevokeRelayToken(ctx, "user-b", created.Token.ID); !errors.Is(err, contracts.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-account revoke, got %v", err)
	}
	if calls := notifier.callsSnapshot(); len(calls) != 0 {
		t.Fatalf("notifier must not be invoked on unauthorized cross-account revoke, got %+v", calls)
	}

	// 5. 原账号吊销成功：准确触发 DisconnectByTokenID(tokenID, token_revoked)，且后续核验返回 ErrTokenRevoked。
	if err := svc.RevokeRelayToken(ctx, "user-a", created.Token.ID); err != nil {
		t.Fatalf("RevokeRelayToken failed: %v", err)
	}
	calls := notifier.callsSnapshot()
	if len(calls) != 1 || calls[0].tokenID != created.Token.ID || calls[0].reason != contracts.RevokeReasonTokenRevoked {
		t.Fatalf("expected DisconnectByTokenID(%q, %q), got %+v", created.Token.ID, contracts.RevokeReasonTokenRevoked, calls)
	}
	if _, err := svc.VerifyRelayToken(ctx, created.PlaintextToken); !errors.Is(err, contracts.ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked for revoked token, got %v", err)
	}
}

// ==============================
// 私有控制面通知间谍实现
// ==============================

func seedTestRelayToken(t *testing.T, store *storage.DBStore, userID, label string, expiresAtMs, createdAtMs int64) contracts.CreatedRelayToken {
	t.Helper()
	plain, prefix, hash, err := contracts.GenerateRelayToken()
	if err != nil {
		t.Fatalf("GenerateRelayToken failed: %v", err)
	}
	rec := contracts.RelayToken{
		ID:          "tok-" + label,
		UserID:      userID,
		Label:       label,
		TokenPrefix: prefix,
		TokenHash:   hash,
		ExpiresAtMs: expiresAtMs,
		CreatedAtMs: createdAtMs,
	}
	if err := store.CreateRelayToken(context.Background(), rec); err != nil {
		t.Fatalf("seed CreateRelayToken failed: %v", err)
	}
	return contracts.CreatedRelayToken{
		Token:          rec,
		PlaintextToken: plain,
	}
}

type disconnectTokenCall struct {
	tokenID string
	reason  contracts.RevokeReason
}

type spyControlNotifier struct {
	mu    sync.Mutex
	calls []disconnectTokenCall
}

func (s *spyControlNotifier) DisconnectByTokenID(tokenID string, reason contracts.RevokeReason) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, disconnectTokenCall{tokenID: tokenID, reason: reason})
	return 1
}

func (s *spyControlNotifier) DisconnectNode(_, _ string, _ contracts.RevokeReason) bool {
	return false
}

func (s *spyControlNotifier) callsSnapshot() []disconnectTokenCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]disconnectTokenCall, len(s.calls))
	copy(out, s.calls)
	return out
}
