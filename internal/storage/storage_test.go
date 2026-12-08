package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bamboosqlite "github.com/bamboo-services/bamboo-base-go/plugins/database/adapter/sqlite/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// SQLite 迁移幂等、文件权限与持久性测试
// ==============================

func TestSQLiteOpenIdempotentMigrateAndPermissions(t *testing.T) {
	dbDir := filepath.Join(t.TempDir(), "hub-db-dir")
	dbPath := filepath.Join(dbDir, "hub.sqlite3")

	store, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	if store.Driver() != DriverSQLite {
		t.Fatalf("expected driver %q, got %q", DriverSQLite, store.Driver())
	}

	// 目录应为 0700，SQLite 文件应为 0600。
	dirInfo, err := os.Stat(dbDir)
	if err != nil {
		t.Fatalf("stat dbDir failed: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != config.DirPerm {
		t.Fatalf("expected dbDir perm %o, got %o", config.DirPerm, perm)
	}
	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat dbPath failed: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != config.FilePerm {
		t.Fatalf("expected sqlite file perm %o, got %o", config.FilePerm, perm)
	}

	// 同实例重复执行 Migrate 必须幂等成功。
	if err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("idempotent Migrate failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close sqlite failed: %v", err)
	}

	// 重新打开已迁移磁盘库必须幂等成功且权限仍收敛为 0600。
	reopened, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("reopen sqlite failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	fileInfo2, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat reopened dbPath failed: %v", err)
	}
	if perm := fileInfo2.Mode().Perm(); perm != config.FilePerm {
		t.Fatalf("expected reopened sqlite file perm %o, got %o", config.FilePerm, perm)
	}
}

func TestSQLiteConcurrentWritesNoBusy(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "concurrent.sqlite3")
	store, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	nowMs := time.Now().UTC().UnixMilli()
	user := contracts.User{
		ID:           "user-stress",
		Username:     "stress-owner",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$salt$hash",
		Role:         contracts.UserRoleOwner,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}
	if err := store.CreateUser(ctx, user); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	baseToken := contracts.RelayToken{
		ID:          "tok-base",
		UserID:      user.ID,
		Label:       "base",
		TokenPrefix: "vhub_base0000",
		TokenHash:   "hash-base-token",
		CreatedAtMs: nowMs,
	}
	if err := store.CreateRelayToken(ctx, baseToken); err != nil {
		t.Fatalf("CreateRelayToken base failed: %v", err)
	}

	const (
		workers  = 12
		perBatch = 8
	)
	var (
		wg    sync.WaitGroup
		errCh = make(chan error, workers*perBatch*2)
	)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			pub := bytes.Repeat([]byte{byte(workerID + 1)}, contracts.Curve25519PubKeyLen)
			for i := 0; i < perBatch; i++ {
				tokID := fmt.Sprintf("tok-%d-%d", workerID, i)
				if err := store.CreateRelayToken(ctx, contracts.RelayToken{
					ID:          tokID,
					UserID:      user.ID,
					Label:       fmt.Sprintf("label-%d-%d", workerID, i),
					TokenPrefix: fmt.Sprintf("vhub_%02d%02dxxxx", workerID, i),
					TokenHash:   fmt.Sprintf("hash-%d-%d", workerID, i),
					CreatedAtMs: nowMs + int64(workerID*100+i),
				}); err != nil {
					errCh <- fmt.Errorf("CreateRelayToken(%s): %w", tokID, err)
					return
				}

				daemonID := fmt.Sprintf("daemon-%d-%d", workerID, i%3)
				if err := store.UpsertNode(ctx, contracts.NodeRecord{
					UserID:             user.ID,
					DaemonID:           daemonID,
					RelayTokenID:       baseToken.ID,
					Hostname:           fmt.Sprintf("host-%d-%d", workerID, i),
					OSArch:             "darwin/arm64",
					DaemonStaticPubKey: pub,
					LastSeenAtMs:       nowMs + int64(i),
					CreatedAtMs:        nowMs,
					UpdatedAtMs:        nowMs + int64(i),
				}); err != nil {
					errCh <- fmt.Errorf("UpsertNode(%s): %w", daemonID, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent write error (possible SQLITE_BUSY): %v", err)
	}

	tokens, err := store.ListRelayTokensByUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListRelayTokensByUser failed: %v", err)
	}
	if want := 1 + workers*perBatch; len(tokens) != want {
		t.Fatalf("expected %d relay tokens, got %d", want, len(tokens))
	}

	nodes, err := store.ListNodesByUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListNodesByUser failed: %v", err)
	}
	if want := workers * 3; len(nodes) != want {
		t.Fatalf("expected %d upserted nodes, got %d", want, len(nodes))
	}
}

func TestSQLiteNodePersistenceAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "persist.sqlite3")
	ctx := context.Background()
	nowMs := time.Now().UTC().UnixMilli()
	pubKey := bytes.Repeat([]byte{0x5c}, contracts.Curve25519PubKeyLen)

	store, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("Open sqlite failed: %v", err)
	}

	if err := store.CreateUser(ctx, contracts.User{
		ID:           "u-persist",
		Username:     "persist-user",
		PasswordHash: "hash",
		Role:         contracts.UserRoleOwner,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if err := store.CreateRelayToken(ctx, contracts.RelayToken{
		ID:          "tok-persist",
		UserID:      "u-persist",
		Label:       "studio",
		TokenPrefix: "vhub_persist1",
		TokenHash:   "hash-persist",
		CreatedAtMs: nowMs,
	}); err != nil {
		t.Fatalf("CreateRelayToken failed: %v", err)
	}
	if err := store.UpsertNode(ctx, contracts.NodeRecord{
		UserID:             "u-persist",
		DaemonID:           "daemon-mac-01",
		RelayTokenID:       "tok-persist",
		Hostname:           "mac-studio.local",
		OSArch:             "darwin/arm64",
		DaemonStaticPubKey: pubKey,
		LastSeenAtMs:       nowMs,
		CreatedAtMs:        nowMs,
		UpdatedAtMs:        nowMs,
	}); err != nil {
		t.Fatalf("UpsertNode failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// 模拟进程重启后重新打开数据库。
	reopened, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("reopen sqlite failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	got, err := reopened.GetNode(ctx, "u-persist", "daemon-mac-01")
	if err != nil {
		t.Fatalf("GetNode after restart failed: %v", err)
	}
	if got.Hostname != "mac-studio.local" || got.OSArch != "darwin/arm64" || !bytes.Equal(got.DaemonStaticPubKey, pubKey) {
		t.Fatalf("persisted node mismatch: %+v", got)
	}
}

// ==============================
// Refresh Token 原子轮换与并发重放测试
// ==============================

func TestRotateRefreshTokenAtomicAndReplayDetection(t *testing.T) {
	store, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: ":memory:",
	})
	if err != nil {
		t.Fatalf("Open sqlite memory failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	nowMs := time.Now().UTC().UnixMilli()
	if err := store.CreateUser(ctx, contracts.User{
		ID:           "u-rot",
		Username:     "rot-user",
		PasswordHash: "hash",
		Role:         contracts.UserRoleUser,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	initial := contracts.RefreshToken{
		ID:          "rt-initial",
		UserID:      "u-rot",
		FamilyID:    "fam-1",
		TokenHash:   "hash-initial",
		ExpiresAtMs: nowMs + 60_000,
		CreatedAtMs: nowMs,
	}
	if err := store.CreateRefreshToken(ctx, initial); err != nil {
		t.Fatalf("CreateRefreshToken failed: %v", err)
	}

	// 并发 8 协程同时竞争轮换同一旧令牌：有且仅有 1 个成功，其余 7 个准确返回 ErrRefreshTokenReused。
	const contenders = 8
	var (
		startCh   = make(chan struct{})
		wg        sync.WaitGroup
		succeeded atomic.Int32
		reused    atomic.Int32
		otherErr  = make(chan error, contenders)
	)

	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			next := contracts.RefreshToken{
				ID:          fmt.Sprintf("rt-next-%d", idx),
				UserID:      "u-rot",
				FamilyID:    "fam-1",
				TokenHash:   fmt.Sprintf("hash-next-%d", idx),
				ExpiresAtMs: nowMs + 120_000,
				CreatedAtMs: nowMs + 10,
			}
			err := store.RotateRefreshToken(ctx, initial.ID, nowMs+10, next)
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, contracts.ErrRefreshTokenReused):
				reused.Add(1)
			default:
				otherErr <- err
			}
		}(i)
	}
	close(startCh)
	wg.Wait()
	close(otherErr)

	for err := range otherErr {
		t.Fatalf("unexpected RotateRefreshToken error: %v", err)
	}
	if succeeded.Load() != 1 || reused.Load() != contenders-1 {
		t.Fatalf("expected 1 success and %d reused, got success=%d reused=%d", contenders-1, succeeded.Load(), reused.Load())
	}

	// 再次重放已轮换的旧令牌，必须返回 ErrRefreshTokenReused。
	replayErr := store.RotateRefreshToken(ctx, initial.ID, nowMs+20, contracts.RefreshToken{
		ID:          "rt-replay",
		UserID:      "u-rot",
		FamilyID:    "fam-1",
		TokenHash:   "hash-replay",
		ExpiresAtMs: nowMs + 180_000,
		CreatedAtMs: nowMs + 20,
	})
	if !errors.Is(replayErr, contracts.ErrRefreshTokenReused) {
		t.Fatalf("expected ErrRefreshTokenReused on replay, got %v", replayErr)
	}

	// 不存在的旧令牌返回 ErrNotFound。
	missingErr := store.RotateRefreshToken(ctx, "rt-missing", nowMs+20, contracts.RefreshToken{
		ID:          "rt-after-missing",
		UserID:      "u-rot",
		FamilyID:    "fam-1",
		TokenHash:   "hash-after-missing",
		ExpiresAtMs: nowMs + 180_000,
		CreatedAtMs: nowMs + 20,
	})
	if !errors.Is(missingErr, contracts.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing old token, got %v", missingErr)
	}
}

// ==============================
// PostgreSQL 方言 DDL 校验与可选实库集成测试
// ==============================

func TestMigrationSQLPostgresAndOptionalIntegration(t *testing.T) {
	pgStmts, err := MigrationSQL(DriverPostgres)
	if err != nil {
		t.Fatalf("MigrationSQL(postgres) failed: %v", err)
	}
	joinedPG := strings.Join(pgStmts, "\n")
	for _, mustContain := range []string{
		"BYTEA",
		"CREATE TABLE IF NOT EXISTS users",
		"CREATE TABLE IF NOT EXISTS refresh_tokens",
		"CREATE TABLE IF NOT EXISTS relay_tokens",
		"CREATE TABLE IF NOT EXISTS nodes",
		"CREATE TABLE IF NOT EXISTS user_totp_factors",
		"CREATE TABLE IF NOT EXISTS user_passkeys",
		"CREATE TABLE IF NOT EXISTS user_recovery_codes",
		"CREATE TABLE IF NOT EXISTS daemon_pairing_codes",
		"CREATE TABLE IF NOT EXISTS oauth_grants",
		"CREATE TABLE IF NOT EXISTS oauth_auth_codes",
	} {
		if !strings.Contains(joinedPG, mustContain) {
			t.Fatalf("postgres migration DDL missing %q", mustContain)
		}
	}

	sqliteStmts, err := MigrationSQL(DriverSQLite)
	if err != nil {
		t.Fatalf("MigrationSQL(sqlite) failed: %v", err)
	}
	if !strings.Contains(strings.Join(sqliteStmts, "\n"), "BLOB") {
		t.Fatalf("sqlite migration DDL missing BLOB column type")
	}

	if _, err := MigrationSQL("mysql"); !errors.Is(err, contracts.ErrConfigInvalid) {
		t.Fatalf("expected ErrConfigInvalid for unsupported driver, got %v", err)
	}

	// 若环境变量 VERDOR_HUB_TEST_PG_DSN 非空，则同步跑真实 PostgreSQL 集成校验。
	pgDSN := strings.TrimSpace(os.Getenv("VERDOR_HUB_TEST_PG_DSN"))
	if pgDSN == "" {
		return
	}

	pgStore, err := Open(config.StorageConfig{
		Driver:      DriverPostgres,
		PostgresDSN: pgDSN,
	})
	if err != nil {
		t.Fatalf("Open postgres failed: %v", err)
	}
	defer func() { _ = pgStore.Close() }()

	if pgStore.Driver() != DriverPostgres {
		t.Fatalf("expected postgres driver, got %q", pgStore.Driver())
	}
	if err := pgStore.Migrate(context.Background()); err != nil {
		t.Fatalf("idempotent postgres Migrate failed: %v", err)
	}
}

// ==============================
// MFA 仓储（TOTP / Passkey / 恢复码 / 全量重置）测试
// ==============================

func TestMFARepositoryOperationsAndReplayGuards(t *testing.T) {
	store, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: ":memory:",
	})
	if err != nil {
		t.Fatalf("Open sqlite memory failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	nowMs := time.Now().UTC().UnixMilli()
	if err := store.CreateUser(ctx, contracts.User{
		ID:           "u-mfa-repo",
		Username:     "mfa-repo-user",
		PasswordHash: "hash",
		Role:         contracts.UserRoleOwner,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	// 1. TOTP 写入、pending 替换 nonce 条件启用、已启用防覆盖与原子步长推进防重放。
	nonceOld := []byte("12-byte-old1")
	nonceNew := []byte("12-byte-new2")
	if err := store.UpsertTotpFactor(ctx, contracts.UserTotpFactor{
		UserID:           "u-mfa-repo",
		SecretCiphertext: []byte("cipher-old"),
		SecretNonce:      nonceOld,
		Enabled:          false,
		CreatedAtMs:      nowMs,
	}); err != nil {
		t.Fatalf("UpsertTotpFactor(old) failed: %v", err)
	}
	// 尚未启用时允许覆盖 pending 种子。
	if err := store.UpsertTotpFactor(ctx, contracts.UserTotpFactor{
		UserID:           "u-mfa-repo",
		SecretCiphertext: []byte("cipher-new"),
		SecretNonce:      nonceNew,
		Enabled:          false,
		CreatedAtMs:      nowMs + 50,
	}); err != nil {
		t.Fatalf("UpsertTotpFactor(new) failed: %v", err)
	}
	// 使用过期旧 nonce 确认必须被拒绝且不会启用新种子。
	if err := store.EnableTotpFactor(ctx, "u-mfa-repo", nonceOld, nowMs+100, 5000, true); !errors.Is(err, contracts.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition for stale secret_nonce, got %v", err)
	}
	stillPending, err := store.GetTotpFactor(ctx, "u-mfa-repo")
	if err != nil || stillPending.Enabled {
		t.Fatalf("expected totp to remain pending after stale nonce attempt: factor=%+v err=%v", stillPending, err)
	}
	// 使用当前最新 nonce 启用成功。
	if err := store.EnableTotpFactor(ctx, "u-mfa-repo", nonceNew, nowMs+100, 5000, true); err != nil {
		t.Fatalf("EnableTotpFactor(new) failed: %v", err)
	}
	// 已启用后禁止再通过 UpsertTotpFactor 覆盖。
	if err := store.UpsertTotpFactor(ctx, contracts.UserTotpFactor{
		UserID:           "u-mfa-repo",
		SecretCiphertext: []byte("cipher-overwrite"),
		SecretNonce:      []byte("12-byte-ovr3"),
		Enabled:          false,
		CreatedAtMs:      nowMs + 150,
	}); !errors.Is(err, contracts.ErrConflict) {
		t.Fatalf("expected ErrConflict when overwriting enabled totp, got %v", err)
	}
	// 同一步长或更小步长必须被拒绝。
	if err := store.AdvanceTotpLastUsedStep(ctx, "u-mfa-repo", 5000); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
		t.Fatalf("expected ErrMfaCodeInvalid for replayed step, got %v", err)
	}
	if err := store.AdvanceTotpLastUsedStep(ctx, "u-mfa-repo", 4999); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
		t.Fatalf("expected ErrMfaCodeInvalid for older step, got %v", err)
	}
	// 严格更大步长放行。
	if err := store.AdvanceTotpLastUsedStep(ctx, "u-mfa-repo", 5001); err != nil {
		t.Fatalf("expected AdvanceTotpLastUsedStep(5001) to succeed, got %v", err)
	}

	// 2. Passkey 写入、零活跃因子约束、唯一冲突、单调 sign_count 防倒退与零计数器兼容。
	credID := []byte{0x01, 0x02, 0x03, 0x04}
	pk := contracts.UserPasskey{
		ID:             "pk-1",
		UserID:         "u-mfa-repo",
		Label:          "Mac Touch ID",
		CredentialID:   credID,
		PublicKey:      []byte{0xaa, 0xbb},
		AAGUID:         make([]byte, 16),
		SignCount:      1,
		Transports:     []string{"internal", "hybrid"},
		BackupEligible: true,
		BackupState:    false,
		CreatedAtMs:    nowMs,
	}
	// 账号已启用 TOTP，以 mfa_enroll 零活跃前提写入 Passkey 必返 ErrForbidden。
	if err := store.CreatePasskeyIfNoActiveMfa(ctx, pk); !errors.Is(err, contracts.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for CreatePasskeyIfNoActiveMfa when TOTP already enabled, got %v", err)
	}
	if err := store.CreatePasskey(ctx, pk); err != nil {
		t.Fatalf("CreatePasskey failed: %v", err)
	}
	// credential_id 唯一约束冲突。
	pkDup := pk
	pkDup.ID = "pk-2"
	if err := store.CreatePasskey(ctx, pkDup); !errors.Is(err, contracts.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate credential_id, got %v", err)
	}
	if err := store.UpdatePasskeyUsage(ctx, "pk-1", 7, true, nowMs+500); err != nil {
		t.Fatalf("UpdatePasskeyUsage(1->7) failed: %v", err)
	}
	// 提交较小非零 sign_count（5）、相等 sign_count（7）或 0 均必须拒绝且库值保持 7。
	for _, badCount := range []uint32{5, 7, 0} {
		if err := store.UpdatePasskeyUsage(ctx, "pk-1", badCount, false, nowMs+550); !errors.Is(err, contracts.ErrUnauthorized) {
			t.Fatalf("UpdatePasskeyUsage(7->%d) expected ErrUnauthorized, got %v", badCount, err)
		}
	}
	list, err := store.ListPasskeysByUser(ctx, "u-mfa-repo")
	if err != nil || len(list) != 1 || list[0].SignCount != 7 || !list[0].BackupState || len(list[0].Transports) != 2 {
		t.Fatalf("unexpected passkey list after rejected regressions: %+v err=%v", list, err)
	}
	// 零计数器设备（old=0 && new=0）兼容放行。
	pkZero := contracts.UserPasskey{
		ID:             "pk-zero",
		UserID:         "u-mfa-repo",
		Label:          "iCloud Synced Passkey",
		CredentialID:   []byte{0x09, 0x08, 0x07, 0x06},
		PublicKey:      []byte{0xcc, 0xdd},
		SignCount:      0,
		BackupEligible: true,
		BackupState:    true,
		CreatedAtMs:    nowMs + 1,
	}
	if err := store.CreatePasskey(ctx, pkZero); err != nil {
		t.Fatalf("CreatePasskey(zero-counter) failed: %v", err)
	}
	if err := store.UpdatePasskeyUsage(ctx, "pk-zero", 0, true, nowMs+600); err != nil {
		t.Fatalf("UpdatePasskeyUsage(0->0) should be allowed for zero-counter device, got %v", err)
	}

	// 3. 恢复码替换、一次性原子消费与重放拒绝。
	if err := store.ReplaceRecoveryCodes(ctx, "u-mfa-repo", []contracts.UserRecoveryCode{
		{ID: "rc-1", UserID: "u-mfa-repo", CodeHash: "hash-rc-1", CreatedAtMs: nowMs},
		{ID: "rc-2", UserID: "u-mfa-repo", CodeHash: "hash-rc-2", CreatedAtMs: nowMs},
	}); err != nil {
		t.Fatalf("ReplaceRecoveryCodes failed: %v", err)
	}
	if cnt, err := store.CountUnusedRecoveryCodes(ctx, "u-mfa-repo"); err != nil || cnt != 2 {
		t.Fatalf("expected 2 unused recovery codes, got %d err=%v", cnt, err)
	}
	if err := store.ConsumeRecoveryCode(ctx, "u-mfa-repo", "hash-rc-1", nowMs+600); err != nil {
		t.Fatalf("first ConsumeRecoveryCode failed: %v", err)
	}
	if err := store.ConsumeRecoveryCode(ctx, "u-mfa-repo", "hash-rc-1", nowMs+700); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
		t.Fatalf("expected ErrMfaCodeInvalid on replayed recovery code, got %v", err)
	}
	if cnt, err := store.CountUnusedRecoveryCodes(ctx, "u-mfa-repo"); err != nil || cnt != 1 {
		t.Fatalf("expected 1 remaining recovery code, got %d err=%v", cnt, err)
	}

	// 4. ResetUserMFA 一次性清空 TOTP / Passkey / 恢复码。
	if err := store.ResetUserMFA(ctx, "u-mfa-repo"); err != nil {
		t.Fatalf("ResetUserMFA failed: %v", err)
	}
	if _, err := store.GetTotpFactor(ctx, "u-mfa-repo"); !errors.Is(err, contracts.ErrNotFound) {
		t.Fatalf("expected TOTP deleted after ResetUserMFA, got %v", err)
	}
	if pks, err := store.ListPasskeysByUser(ctx, "u-mfa-repo"); err != nil || len(pks) != 0 {
		t.Fatalf("expected 0 passkeys after ResetUserMFA, got %d err=%v", len(pks), err)
	}
	if cnt, err := store.CountUnusedRecoveryCodes(ctx, "u-mfa-repo"); err != nil || cnt != 0 {
		t.Fatalf("expected 0 recovery codes after ResetUserMFA, got %d err=%v", cnt, err)
	}
}

// ==============================
// v3 -> v4 实机迁移兼容性测试（单节点令牌 + OAuth2）
// ==============================

func TestSQLiteV3ToV4UpgradePreservesDataAndRevokesLegacyClient(t *testing.T) {
	dbDir := filepath.Join(t.TempDir(), "v3-upgrade")
	if err := os.MkdirAll(dbDir, config.DirPerm); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	dbPath := filepath.Join(dbDir, "hub.sqlite3")

	// 1. 先手工构建并填充一套严格停留在 v3 的历史 SQLite 数据库（模拟 verdor-hub v0.2.1-rc.4 线上存量数据）。
	dialector, appErr := bamboosqlite.New(dbPath).Open()
	if appErr != nil {
		t.Fatalf("bamboosqlite.Open failed: %v", appErr)
	}
	gormDB, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm.Open failed: %v", err)
	}
	sqlDB, err := gormDB.DB()
	if err != nil {
		t.Fatalf("gormDB.DB failed: %v", err)
	}

	if err := gormDB.Exec(createSchemaMigrationsSQL).Error; err != nil {
		t.Fatalf("create schema_migrations failed: %v", err)
	}
	for _, step := range migrations[:3] {
		stmts, sErr := step.build(DriverSQLite)
		if sErr != nil {
			t.Fatalf("build v%d failed: %v", step.version, sErr)
		}
		for _, stmt := range stmts {
			if err := gormDB.Exec(stmt).Error; err != nil {
				t.Fatalf("exec v%d stmt failed: %v\nSQL: %s", step.version, err, stmt)
			}
		}
		if err := gormDB.Exec("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)", step.version, 1000).Error; err != nil {
			t.Fatalf("record v%d migration failed: %v", step.version, err)
		}
	}

	nowMs := time.Now().UTC().UnixMilli()
	seedStmts := []string{
		`INSERT INTO users (id, username, password_hash, role, disabled, created_at, updated_at) VALUES ('u-v3', 'owner', 'hash', 'owner', 0, 1000, 1000)`,
		`INSERT INTO relay_tokens (id, user_id, label, token_prefix, token_hash, expires_at, revoked_at, last_used_at, created_at) VALUES ('rt-keep', 'u-v3', 'mac-studio', 'vhub_keep1234', 'hash-rt-keep', 0, 0, 0, 1000)`,
		`INSERT INTO client_grants (id, user_id, client_name, platform, token_scope, last_used_at, revoked_at, created_at) VALUES ('cg-old', 'u-v3', 'old-desktop', 'darwin', 'client', 0, 0, 1000)`,
		`INSERT INTO client_pairing_codes (id, user_id, label, code_prefix, code_hash, expires_at, consumed_at, revoked_at, created_at) VALUES ('cp-old', 'u-v3', 'old-link', 'vhubp_12345678', 'hash-cp-old', 9999999999999, 0, 0, 1000)`,
		`INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at, revoked_at, created_at, client_grant_id, scope) VALUES ('ref-client', 'u-v3', 'fam-c', 'hash-ref-client', 9999999999999, 0, 1000, 'cg-old', 'client')`,
		`INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at, revoked_at, created_at, client_grant_id, scope) VALUES ('ref-full', 'u-v3', 'fam-f', 'hash-ref-full', 9999999999999, 0, 1000, '', 'full')`,
	}
	for _, stmt := range seedStmts {
		if err := gormDB.Exec(stmt).Error; err != nil {
			t.Fatalf("seed v3 row failed: %v\nSQL: %s", err, stmt)
		}
	}
	_ = sqlDB.Close()

	// 2. 通过 storage.Open 触发 v3 -> v4 自动演进迁移。
	store, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("Open(v3 -> v4) failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	var legacyTables int
	if err := store.db.WithContext(ctx).Raw(
		`SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name IN ('client_pairing_codes', 'client_grants')`,
	).Row().Scan(&legacyTables); err != nil {
		t.Fatalf("query sqlite_master failed: %v", err)
	}
	if legacyTables != 0 {
		t.Fatalf("expected legacy client tables dropped, remaining count=%d", legacyTables)
	}

	var maxVersion int
	if err := store.db.WithContext(ctx).Raw(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Row().Scan(&maxVersion); err != nil {
		t.Fatalf("query max schema version failed: %v", err)
	}
	if maxVersion != 4 {
		t.Fatalf("expected schema version 4, got %d", maxVersion)
	}

	// 旧 scope=client 刷新令牌应被全部作废，而既有 full 刷新令牌与 relay_tokens 完好保留。
	clientRT, err := store.GetRefreshTokenByHash(ctx, "hash-ref-client")
	if err != nil {
		t.Fatalf("GetRefreshTokenByHash(client) failed: %v", err)
	}
	if clientRT.RevokedAtMs == 0 {
		t.Fatalf("expected legacy client refresh token revoked after v4 migration, got %+v", clientRT)
	}
	fullRT, err := store.GetRefreshTokenByHash(ctx, "hash-ref-full")
	if err != nil || fullRT.RevokedAtMs != 0 {
		t.Fatalf("expected existing full refresh token preserved, got %+v err=%v", fullRT, err)
	}
	relayTokens, err := store.ListRelayTokensByUser(ctx, "u-v3")
	if err != nil || len(relayTokens) != 1 || relayTokens[0].ID != "rt-keep" {
		t.Fatalf("expected existing relay token preserved after v4 upgrade, got %+v err=%v", relayTokens, err)
	}

	// 3. 验证升级后新仓储接口（DaemonPairing / OAuth2）均可在迁移库上正常写入与消费。
	if err := store.CreateDaemonPairingCode(ctx, contracts.DaemonPairingCode{
		ID:          "dp-v4",
		UserID:      "u-v3",
		Label:       "studio",
		CodePrefix:  "vhubn_12345678",
		CodeHash:    "hash-dp-v4",
		ExpiresAtMs: nowMs + 60000,
		CreatedAtMs: nowMs,
	}); err != nil {
		t.Fatalf("CreateDaemonPairingCode after v4 upgrade failed: %v", err)
	}
	if err := store.CreateOAuthAuthCode(ctx, contracts.OAuthAuthCode{
		ID:                  "oa-v4",
		UserID:              "u-v3",
		ClientID:            "verdor-desktop",
		RedirectURI:         "http://127.0.0.1:43210/oauth/callback",
		CodeHash:            "hash-oa-v4",
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
		Scope:               "relay",
		DeviceName:          "Dev",
		ExpiresAtMs:         nowMs + 60000,
		CreatedAtMs:         nowMs,
	}); err != nil {
		t.Fatalf("CreateOAuthAuthCode after v4 upgrade failed: %v", err)
	}
}

// ==============================
// 节点解绑同步吊销与上线无缝轮换原子事务测试
// ==============================

func TestNodeDeleteAndRotateTokenAtomicity(t *testing.T) {
	store, err := Open(config.StorageConfig{
		Driver:     DriverSQLite,
		SQLitePath: ":memory:",
	})
	if err != nil {
		t.Fatalf("Open sqlite memory failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	nowMs := time.Now().UTC().UnixMilli()
	if err := store.CreateUser(ctx, contracts.User{
		ID:           "u-node-rot",
		Username:     "node-rot-user",
		PasswordHash: "hash",
		Role:         contracts.UserRoleOwner,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	for _, tok := range []contracts.RelayToken{
		{ID: "tok-shared", UserID: "u-node-rot", Label: "shared", TokenPrefix: "vhub_shar", TokenHash: "hash-shar", CreatedAtMs: nowMs},
		{ID: "tok-solo", UserID: "u-node-rot", Label: "solo", TokenPrefix: "vhub_solo", TokenHash: "hash-solo", CreatedAtMs: nowMs + 1},
		{ID: "tok-next", UserID: "u-node-rot", Label: "next", TokenPrefix: "vhub_next", TokenHash: "hash-next", CreatedAtMs: nowMs + 2},
	} {
		if err := store.CreateRelayToken(ctx, tok); err != nil {
			t.Fatalf("CreateRelayToken(%s) failed: %v", tok.ID, err)
		}
	}

	pub1 := bytes.Repeat([]byte{0x11}, contracts.Curve25519PubKeyLen)
	pub2 := bytes.Repeat([]byte{0x22}, contracts.Curve25519PubKeyLen)

	// 1. 两个节点共享 tok-shared。
	for _, daemonID := range []string{"d-shared-1", "d-shared-2"} {
		if superseded, err := store.UpsertNodeAndRotateToken(ctx, contracts.NodeRecord{
			UserID:             "u-node-rot",
			DaemonID:           daemonID,
			RelayTokenID:       "tok-shared",
			Hostname:           daemonID,
			OSArch:             "darwin/arm64",
			DaemonStaticPubKey: pub1,
			LastSeenAtMs:       nowMs,
			CreatedAtMs:        nowMs,
			UpdatedAtMs:        nowMs,
		}); err != nil || superseded != "" {
			t.Fatalf("initial UpsertNodeAndRotateToken(%s) got superseded=%q err=%v", daemonID, superseded, err)
		}
	}

	// 删除 d-shared-1 时，因 d-shared-2 仍引用 tok-shared，不能误吊销 tok-shared。
	revokedID, err := store.DeleteNodeAndRevokeToken(ctx, "u-node-rot", "d-shared-1", nowMs+10)
	if err != nil || revokedID != "" {
		t.Fatalf("expected empty revokedID while shared node remains, got revokedID=%q err=%v", revokedID, err)
	}
	sharedTok, err := store.GetRelayTokenByHash(ctx, "hash-shar")
	if err != nil || sharedTok.RevokedAtMs != 0 {
		t.Fatalf("expected tok-shared still active, got %+v err=%v", sharedTok, err)
	}

	// 删除最后一个引用者 d-shared-2 时，应原子吊销 tok-shared 并返回其 ID。
	revokedID, err = store.DeleteNodeAndRevokeToken(ctx, "u-node-rot", "d-shared-2", nowMs+20)
	if err != nil || revokedID != "tok-shared" {
		t.Fatalf("expected revokedID=tok-shared on last node delete, got revokedID=%q err=%v", revokedID, err)
	}
	sharedTok, err = store.GetRelayTokenByHash(ctx, "hash-shar")
	if err != nil || sharedTok.RevokedAtMs != nowMs+20 {
		t.Fatalf("expected tok-shared revoked at %d, got %+v err=%v", nowMs+20, sharedTok, err)
	}

	// 删除不存在节点返回 ErrNotFound。
	if _, err := store.DeleteNodeAndRevokeToken(ctx, "u-node-rot", "nonexistent", nowMs+30); !errors.Is(err, contracts.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing node, got %v", err)
	}

	// 2. 同一节点使用同一 tok-solo 重复上线：不应吊销 tok-solo。
	if superseded, err := store.UpsertNodeAndRotateToken(ctx, contracts.NodeRecord{
		UserID:             "u-node-rot",
		DaemonID:           "d-rot",
		RelayTokenID:       "tok-solo",
		Hostname:           "host-1",
		OSArch:             "linux/amd64",
		DaemonStaticPubKey: pub1,
		LastSeenAtMs:       nowMs + 40,
		CreatedAtMs:        nowMs + 40,
		UpdatedAtMs:        nowMs + 40,
	}); err != nil || superseded != "" {
		t.Fatalf("first solo upsert got superseded=%q err=%v", superseded, err)
	}
	if superseded, err := store.UpsertNodeAndRotateToken(ctx, contracts.NodeRecord{
		UserID:             "u-node-rot",
		DaemonID:           "d-rot",
		RelayTokenID:       "tok-solo",
		Hostname:           "host-1-reconnected",
		OSArch:             "linux/amd64",
		DaemonStaticPubKey: pub1,
		LastSeenAtMs:       nowMs + 50,
		CreatedAtMs:        nowMs + 50,
		UpdatedAtMs:        nowMs + 50,
	}); err != nil || superseded != "" {
		t.Fatalf("same-token reconnect should not supersede token, got superseded=%q err=%v", superseded, err)
	}
	soloTok, err := store.GetRelayTokenByHash(ctx, "hash-solo")
	if err != nil || soloTok.RevokedAtMs != 0 {
		t.Fatalf("expected tok-solo still active after same-token reconnect, got %+v err=%v", soloTok, err)
	}

	// 3. 同一节点换用 tok-next 上线：自动原子吊销旧独占 tok-solo 并返回 supersededTokenID=tok-solo。
	superseded, err := store.UpsertNodeAndRotateToken(ctx, contracts.NodeRecord{
		UserID:             "u-node-rot",
		DaemonID:           "d-rot",
		RelayTokenID:       "tok-next",
		Hostname:           "host-1-rotated",
		OSArch:             "linux/amd64",
		DaemonStaticPubKey: pub2,
		LastSeenAtMs:       nowMs + 60,
		CreatedAtMs:        nowMs + 60,
		UpdatedAtMs:        nowMs + 60,
	})
	if err != nil || superseded != "tok-solo" {
		t.Fatalf("expected superseded=tok-solo on token rotation, got superseded=%q err=%v", superseded, err)
	}
	soloTok, err = store.GetRelayTokenByHash(ctx, "hash-solo")
	if err != nil || soloTok.RevokedAtMs != nowMs+60 {
		t.Fatalf("expected tok-solo revoked at %d after rotation, got %+v err=%v", nowMs+60, soloTok, err)
	}
	nextTok, err := store.GetRelayTokenByHash(ctx, "hash-next")
	if err != nil || nextTok.RevokedAtMs != 0 {
		t.Fatalf("expected tok-next active after rotation, got %+v err=%v", nextTok, err)
	}
	nodeRec, err := store.GetNode(ctx, "u-node-rot", "d-rot")
	if err != nil || nodeRec.RelayTokenID != "tok-next" {
		t.Fatalf("expected node bound to tok-next, got %+v err=%v", nodeRec, err)
	}
}
