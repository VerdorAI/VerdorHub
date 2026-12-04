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

	// 2. token create 创建 vhub_* 令牌并解析 token_id 与明文。
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"token", "create", "--data-dir", dataDir, "--username", "admin", "--label", "mac-studio"},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("token create failed: code=%d stderr=%q", code, stderr.String())
	}
	kv := parseKVLines(stdout.String())
	tokenID := kv["token_id"]
	plaintext := kv["token"]
	if tokenID == "" || !strings.HasPrefix(plaintext, contracts.RelayTokenPrefix) || kv["label"] != "mac-studio" {
		t.Fatalf("unexpected token create output:\n%s", stdout.String())
	}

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

	// node remove 解绑删除该节点。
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
	if !strings.Contains(stdout.String(), "Node removed: daemon-cli-01") {
		t.Fatalf("unexpected node remove output: %q", stdout.String())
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

	// 5. token revoke 吊销令牌后，token list 状态切换为 revoked。
	stdout.Reset()
	stderr.Reset()
	code = run(
		[]string{"token", "revoke", "--data-dir", dataDir, "--token-id", tokenID},
		nil,
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf("token revoke failed: code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Relay token revoked: "+tokenID) {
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
	if code != 0 || !strings.Contains(stdout.String(), "revoked") {
		t.Fatalf("expected revoked status in token list, code=%d out=%q", code, stdout.String())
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
