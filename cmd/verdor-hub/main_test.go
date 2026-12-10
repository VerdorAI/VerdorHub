package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/storage"
)

// ==============================
// CLI 子命令端到端输出与退出码测试
// ==============================

func TestCLIVersionAndHelpAndUnknownSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0 for version, got %d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verdor-hub "+version) {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"unknown-cmd"}, nil, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 for unknown subcommand, got %d", code)
	}
}

func TestCLIInitOwnerTokenAndNodeSubcommands(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "hub-cli-data")

	// 1. init-owner --password-stdin 成功创建唯一主账号。
	var stdout, stderr bytes.Buffer
	code := run(
		[]string{"init-owner", "--data-dir", dataDir, "--username", "admin", "--password-stdin"},
		strings.NewReader("OwnerCliSecret123!\n"),
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("init-owner failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "Owner initialized:") ||
		!strings.Contains(stdout.String(), "username=admin") ||
		!strings.Contains(stdout.String(), "role=owner") {
		t.Fatalf("unexpected init-owner output: %q", stdout.String())
	}

	// 重复执行 init-owner 必须返回非零退出码（冲突）。
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"init-owner", "--data-dir", dataDir, "--username", "admin2", "--password-stdin"},
		strings.NewReader("AnotherSecret123!\n"),
		&stdout,
		&stderr,
	)
	if code != 1 {
		t.Fatalf("expected exit 1 for duplicate init-owner, got %d", code)
	}

	// 2. token create 入口已废除（统一经由 DaemonPairingService 临时换长期）；校验拒绝并直接用仓储注入测试令牌。
	stdout.Reset()
	stderr.Reset()
	if code := run(
		[]string{"token", "create", "--data-dir", dataDir, "--username", "admin", "--label", "mac-studio"},
		nil,
		&stdout,
		&stderr,
	); code != 2 {
		t.Fatalf("expected exit 2 for removed token create subcommand, got %d stderr=%q", code, stderr.String())
	}

	tokenID := "tok-cli-01"
	seedTokenInSQLite(t, filepath.Join(dataDir, "hub.sqlite3"), "admin", tokenID, "mac-studio")

	// 3. token list 验证列出 active 状态令牌。
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"token", "list", "--data-dir", dataDir, "--username", "admin"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("token list failed: code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), tokenID) ||
		!strings.Contains(stdout.String(), "mac-studio") ||
		!strings.Contains(stdout.String(), "active") {
		t.Fatalf("unexpected token list output:\n%s", stdout.String())
	}

	// 4. 在同库写入一个节点，验证 node list 与 node remove。
	pubKey := bytes.Repeat([]byte{0x9a}, contracts.Curve25519PubKeyLen)
	fingerprint := contracts.FormatPubKeyFingerprint(pubKey)
	seedNodeInSQLite(t, filepath.Join(dataDir, "hub.sqlite3"), "admin", tokenID, "daemon-cli-01", "studio-box", "darwin/arm64", pubKey)

	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"node", "list", "--data-dir", dataDir, "--username", "admin"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("node list failed: code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "daemon-cli-01") ||
		!strings.Contains(stdout.String(), "studio-box") ||
		!strings.Contains(stdout.String(), "darwin/arm64") ||
		!strings.Contains(stdout.String(), fingerprint) {
		t.Fatalf("unexpected node list output:\n%s", stdout.String())
	}

	// node remove 解绑删除独占令牌节点，并原子级联吊销其独占关联的 vhub_ 令牌。
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"node", "remove", "--data-dir", dataDir, "--username", "admin", "--daemon-id", "daemon-cli-01"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("node remove failed: code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Node removed: daemon-cli-01") ||
		!strings.Contains(stdout.String(), "revoked_token="+tokenID) {
		t.Fatalf("unexpected node remove output (expected cascaded token revocation): %q", stdout.String())
	}

	// 验证 tok-cli-01 已被级联吊销。
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"token", "list", "--data-dir", dataDir, "--username", "admin"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 || !strings.Contains(stdout.String(), "revoked") {
		t.Fatalf("expected %s cascaded to revoked after node remove, code=%d out=%q", tokenID, code, stdout.String())
	}

	// 再次 node list 不应包含已删节点；再次 node remove 应返回退出码 1。
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"node", "list", "--data-dir", dataDir, "--username", "admin"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 || strings.Contains(stdout.String(), "daemon-cli-01") {
		t.Fatalf("expected daemon-cli-01 removed from node list, code=%d out=%q", code, stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(
		[]string{"node", "remove", "--data-dir", dataDir, "--username", "admin", "--daemon-id", "daemon-cli-01"},
		nil,
		&stdout,
		&stderr,
	); code != 1 {
		t.Fatalf("expected exit 1 on removing already deleted node, got %d", code)
	}

	// 4.1 验证共享令牌多节点场景：删首个节点保留令牌 active，删最后一个节点才级联吊销。
	sharedTokenID := "tok-cli-shared"
	seedTokenInSQLite(t, filepath.Join(dataDir, "hub.sqlite3"), "admin", sharedTokenID, "shared-cluster")
	pubKey2 := bytes.Repeat([]byte{0x7b}, contracts.Curve25519PubKeyLen)
	pubKey3 := bytes.Repeat([]byte{0x7c}, contracts.Curve25519PubKeyLen)
	seedNodeInSQLite(t, filepath.Join(dataDir, "hub.sqlite3"), "admin", sharedTokenID, "daemon-shared-1", "box-a", "linux/amd64", pubKey2)
	seedNodeInSQLite(t, filepath.Join(dataDir, "hub.sqlite3"), "admin", sharedTokenID, "daemon-shared-2", "box-b", "linux/amd64", pubKey3)

	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"node", "remove", "--data-dir", dataDir, "--username", "admin", "--daemon-id", "daemon-shared-1"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 || strings.Contains(stdout.String(), "revoked_token=") {
		t.Fatalf("expected shared token preserved on first node removal, code=%d out=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"node", "remove", "--data-dir", dataDir, "--username", "admin", "--daemon-id", "daemon-shared-2"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 || !strings.Contains(stdout.String(), "revoked_token="+sharedTokenID) {
		t.Fatalf("expected shared token revoked on last node removal, code=%d out=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 5. 独立令牌通过 token revoke 吊销后，token list 状态切换为 revoked。
	manualTokenID := "tok-cli-02"
	seedTokenInSQLite(t, filepath.Join(dataDir, "hub.sqlite3"), "admin", manualTokenID, "manual-token")

	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"token", "revoke", "--data-dir", dataDir, "--token-id", manualTokenID},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("token revoke failed: code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Relay token revoked: "+manualTokenID) {
		t.Fatalf("unexpected token revoke output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"token", "list", "--data-dir", dataDir, "--username", "admin"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 || !strings.Contains(stdout.String(), manualTokenID) || !strings.Contains(stdout.String(), "revoked") {
		t.Fatalf("expected revoked status in token list, code=%d out=%q", code, stdout.String())
	}
}

func TestCLIMFAStatusAndReset(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "hub-cli-mfa")

	var stdout, stderr bytes.Buffer
	if code := run(
		[]string{"init-owner", "--data-dir", dataDir, "--username", "admin", "--password-stdin"},
		strings.NewReader("OwnerMfaCliSecret1!\n"),
		&stdout,
		&stderr,
	); code != 0 {
		t.Fatalf("init-owner failed: code=%d stderr=%q", code, stderr.String())
	}

	// 写入已启用的 TOTP、1 把 Passkey、2 组恢复码与 1 条 Refresh Token。
	secretMarker := "DO-NOT-PRINT-SECRET-CIPHERTEXT"
	store, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: filepath.Join(dataDir, "hub.sqlite3"),
	})
	if err != nil {
		t.Fatalf("open sqlite failed: %v", err)
	}
	ctx := context.Background()
	user, err := store.GetUserByUsername(ctx, "admin")
	if err != nil {
		_ = store.Close()
		t.Fatalf("lookup admin failed: %v", err)
	}
	nowMs := time.Now().UTC().UnixMilli()
	if err := store.UpsertTotpFactor(ctx, contracts.UserTotpFactor{
		UserID:           user.ID,
		SecretCiphertext: []byte(secretMarker),
		SecretNonce:      []byte("123456789012"),
		Enabled:          true,
		LastUsedStep:     100,
		CreatedAtMs:      nowMs,
		VerifiedAtMs:     nowMs,
	}); err != nil {
		_ = store.Close()
		t.Fatalf("seed totp failed: %v", err)
	}
	if err := store.CreatePasskey(ctx, contracts.UserPasskey{
		ID:           "pk-cli-1",
		UserID:       user.ID,
		Label:        "Touch ID",
		CredentialID: []byte("cred-cli-1"),
		PublicKey:    []byte("pub-cli-1"),
		CreatedAtMs:  nowMs,
	}); err != nil {
		_ = store.Close()
		t.Fatalf("seed passkey failed: %v", err)
	}
	if err := store.ReplaceRecoveryCodes(ctx, user.ID, []contracts.UserRecoveryCode{
		{ID: "rc-cli-1", UserID: user.ID, CodeHash: "hash-cli-1", CreatedAtMs: nowMs},
		{ID: "rc-cli-2", UserID: user.ID, CodeHash: "hash-cli-2", CreatedAtMs: nowMs},
	}); err != nil {
		_ = store.Close()
		t.Fatalf("seed recovery codes failed: %v", err)
	}
	if err := store.CreateRefreshToken(ctx, contracts.RefreshToken{
		ID:          "rt-cli-1",
		UserID:      user.ID,
		FamilyID:    "fam-cli-1",
		TokenHash:   "rt-hash-cli-1",
		ExpiresAtMs: nowMs + 60_000,
		CreatedAtMs: nowMs,
	}); err != nil {
		_ = store.Close()
		t.Fatalf("seed refresh token failed: %v", err)
	}
	_ = store.Close()

	// 1. mfa status 展示脱敏状态，严禁打印任何密文/密钥。
	stdout.Reset()
	stderr.Reset()
	if code := run(
		[]string{"mfa", "status", "--data-dir", dataDir, "--username", "admin"},
		nil,
		&stdout,
		&stderr,
	); code != 0 {
		t.Fatalf("mfa status failed: code=%d stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	kv := parseKVLines(out)
	if kv["username"] != "admin" || kv["mfa_policy"] != "required" || kv["totp"] != "enabled" || kv["passkeys"] != "1" || kv["recovery_codes_remaining"] != "2" {
		t.Fatalf("unexpected mfa status output:\n%s", out)
	}
	if strings.Contains(out, secretMarker) || strings.Contains(out, "hash-cli-1") {
		t.Fatalf("mfa status output leaked secret material:\n%s", out)
	}

	// 2. mfa reset 清空所有 MFA 因子并吊销全部历史 Refresh Token。
	stdout.Reset()
	stderr.Reset()
	if code := run(
		[]string{"mfa", "reset", "--data-dir", dataDir, "--username", "admin"},
		nil,
		&stdout,
		&stderr,
	); code != 0 {
		t.Fatalf("mfa reset failed: code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "MFA reset completed: username=admin") {
		t.Fatalf("unexpected mfa reset output: %q", stdout.String())
	}

	// 3. 再次 mfa status 应全部归零，且历史 Refresh Token 已吊销。
	stdout.Reset()
	stderr.Reset()
	if code := run(
		[]string{"mfa", "status", "--data-dir", dataDir, "--username", "admin"},
		nil,
		&stdout,
		&stderr,
	); code != 0 {
		t.Fatalf("mfa status after reset failed: code=%d stderr=%q", code, stderr.String())
	}
	kvAfter := parseKVLines(stdout.String())
	if kvAfter["totp"] != "disabled" || kvAfter["passkeys"] != "0" || kvAfter["recovery_codes_remaining"] != "0" {
		t.Fatalf("expected all MFA factors cleared after reset:\n%s", stdout.String())
	}

	reopened, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: filepath.Join(dataDir, "hub.sqlite3"),
	})
	if err != nil {
		t.Fatalf("reopen sqlite failed: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	rt, err := reopened.GetRefreshTokenByHash(ctx, "rt-hash-cli-1")
	if err != nil || rt.RevokedAtMs == 0 {
		t.Fatalf("expected refresh token revoked after mfa reset, got rt=%+v err=%v", rt, err)
	}
}

// ==============================
// 私有测试辅助函数
// ==============================

func parseKVLines(out string) map[string]string {
	res := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			res[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return res
}

func seedTokenInSQLite(t *testing.T, dbPath, username, tokenID, label string) {
	t.Helper()
	store, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("open sqlite for token seed failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	user, err := store.GetUserByUsername(ctx, contracts.NormalizeUsername(username))
	if err != nil {
		t.Fatalf("lookup user for token seed failed: %v", err)
	}
	_, prefix, hash, err := contracts.GenerateRelayToken()
	if err != nil {
		t.Fatalf("GenerateRelayToken failed: %v", err)
	}
	nowMs := time.Now().UTC().UnixMilli()
	if err := store.CreateRelayToken(ctx, contracts.RelayToken{
		ID:          tokenID,
		UserID:      user.ID,
		Label:       label,
		TokenPrefix: prefix,
		TokenHash:   hash,
		CreatedAtMs: nowMs,
	}); err != nil {
		t.Fatalf("seed CreateRelayToken failed: %v", err)
	}
}

func seedNodeInSQLite(t *testing.T, dbPath, username, tokenID, daemonID, hostname, osArch string, pubKey []byte) {
	t.Helper()
	store, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("open sqlite for seed failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	user, err := store.GetUserByUsername(ctx, contracts.NormalizeUsername(username))
	if err != nil {
		t.Fatalf("lookup user for seed failed: %v", err)
	}
	nowMs := time.Now().UTC().UnixMilli()
	if err := store.UpsertNode(ctx, contracts.NodeRecord{
		UserID:             user.ID,
		DaemonID:           daemonID,
		RelayTokenID:       tokenID,
		Hostname:           hostname,
		OSArch:             osArch,
		DaemonStaticPubKey: pubKey,
		LastSeenAtMs:       nowMs,
		CreatedAtMs:        nowMs,
		UpdatedAtMs:        nowMs,
	}); err != nil {
		t.Fatalf("seed UpsertNode failed: %v", err)
	}
}
