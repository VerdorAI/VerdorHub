package auth

import (
	"context"
	"errors"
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

func newTestPairingEnv(t *testing.T) (*Service, *storage.DBStore, *time.Time) {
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
		Pairing:          store,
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

func TestPairingCodeConcurrentSingleUseAndRevocation(t *testing.T) {
	svc, store, now := newTestPairingEnv(t)
	ctx := context.Background()

	owner, err := store.GetUserByUsername(ctx, "xiao_lfeng")
	if err != nil {
		t.Fatalf("GetUserByUsername failed: %v", err)
	}

	// 1. 并发 8 协程同时兑换同一个一次性配对码：恰好仅有 1 次成功。
	created, err := svc.CreatePairingLink(ctx, owner.ID, "macbook-pro", 300)
	if err != nil {
		t.Fatalf("CreatePairingLink failed: %v", err)
	}
	if !strings.HasPrefix(created.PlaintextCode, contracts.PairingCodePrefix) {
		t.Fatalf("expected prefix %s, got %q", contracts.PairingCodePrefix, created.PlaintextCode)
	}

	const workers = 8
	var (
		wg        sync.WaitGroup
		successes atomic.Int32
		firstRes  contracts.ExchangePairingResult
		firstMu   sync.Mutex
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, exErr := svc.ExchangePairingKey(ctx, created.PlaintextCode, "VerdorDesktop", "darwin/arm64")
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
		t.Fatalf("expected exactly 1 successful pairing exchange under concurrency, got %d", successes.Load())
	}

	claims, err := svc.signer.VerifyAccessToken(firstRes.Tokens.AccessToken)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if claims.Scope != contracts.TokenScopeClient || claims.GrantID != firstRes.Grant.ID {
		t.Fatalf("expected client scope with grant_id %s, got %+v", firstRes.Grant.ID, claims)
	}

	// 2. RefreshToken 轮换继承 client 作用域；随后吊销 client_grant，立刻阻断刷新与活跃态。
	rotated, err := svc.RefreshToken(ctx, firstRes.Tokens.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshToken for client grant failed: %v", err)
	}
	rotClaims, err := svc.signer.VerifyAccessToken(rotated.AccessToken)
	if err != nil {
		t.Fatalf("VerifyAccessToken after refresh failed: %v", err)
	}
	if rotClaims.Scope != contracts.TokenScopeClient || rotClaims.GrantID != firstRes.Grant.ID {
		t.Fatalf("refreshed token lost client scope/grant_id: %+v", rotClaims)
	}

	if err := svc.RevokeClientGrant(ctx, owner.ID, firstRes.Grant.ID); err != nil {
		t.Fatalf("RevokeClientGrant failed: %v", err)
	}
	active, err := svc.IsClientGrantActive(ctx, firstRes.Grant.ID)
	if err != nil || active {
		t.Fatalf("expected client grant inactive after revoke, active=%v err=%v", active, err)
	}
	if _, err := svc.RefreshToken(ctx, rotated.RefreshToken); !errors.Is(err, contracts.ErrTokenRevoked) && !errors.Is(err, contracts.ErrRefreshTokenReused) {
		t.Fatalf("expected refresh rejected after grant revoke, got %v", err)
	}

	// 3. 过期与手动吊销配对码拒绝兑换。
	expiredLink, err := svc.CreatePairingLink(ctx, owner.ID, "expired-device", 60)
	if err != nil {
		t.Fatalf("CreatePairingLink expired failed: %v", err)
	}
	*now = now.Add(61 * time.Second)
	if _, err := svc.ExchangePairingKey(ctx, expiredLink.PlaintextCode, "CLI", "linux/amd64"); !errors.Is(err, contracts.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition on expired code, got %v", err)
	}

	revokedLink, err := svc.CreatePairingLink(ctx, owner.ID, "revoked-device", 300)
	if err != nil {
		t.Fatalf("CreatePairingLink revoked failed: %v", err)
	}
	if err := svc.RevokePairingLink(ctx, owner.ID, revokedLink.Link.ID); err != nil {
		t.Fatalf("RevokePairingLink failed: %v", err)
	}
	if _, err := svc.ExchangePairingKey(ctx, revokedLink.PlaintextCode, "CLI", "linux/amd64"); !errors.Is(err, contracts.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition on revoked code, got %v", err)
	}
}
