package token

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 Relay 中心令牌服务与配置结构体
// ==============================

// Relay 中心令牌格式、标签边界与活跃时间节流常量。
const (
	RelayTokenRandomBytes      = 32               // 密码学随机熵字节数（Base64URL Raw 后 43 字符）
	RelayTokenPrefixDisplayLen = 13               // 脱敏展示前缀长度（"vhub_" + 8 字符）
	MaxLabelLen                = 64               // 令牌备注名最大字符数
	DefaultLastUsedThrottle    = 60 * time.Second // last_used_at 持久化写库节流间隔
)

// 编译期验证 Service 完整实现 contracts.RelayTokenService 与 contracts.RelayTokenVerifier 契约。
var (
	_ contracts.RelayTokenService  = (*Service)(nil)
	_ contracts.RelayTokenVerifier = (*Service)(nil)
)

// ServiceConfig 描述构造 Relay 中心令牌服务 [Service] 所需的依赖与可选策略参数。
type ServiceConfig struct {
	Repo             contracts.RelayTokenRepository // 令牌持久化仓储
	Notifier         contracts.RelayControlNotifier // 可选在线控制面踢下线通知器（离线 CLI 可为 nil）
	LastUsedThrottle time.Duration                  // last_used_at 刷新节流间隔（默认 60 秒）
	Now              func() time.Time               // 可选时钟函数（默认 time.Now）
}

// Service 实现 Relay 中心令牌（vhub_*）的签发、查询、核验与吊销联动业务。
type Service struct {
	repo             contracts.RelayTokenRepository
	notifier         contracts.RelayControlNotifier
	lastUsedThrottle time.Duration
	now              func() time.Time
}

// NewService 根据给定配置构造 Relay 中心令牌服务实例。
func NewService(cfg ServiceConfig) *Service {
	throttle := cfg.LastUsedThrottle
	if throttle <= 0 {
		throttle = DefaultLastUsedThrottle
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Service{
		repo:             cfg.Repo,
		notifier:         cfg.Notifier,
		lastUsedThrottle: throttle,
		now:              nowFn,
	}
}

// CreateRelayToken 为指定账号生成高熵 vhub_* Relay 中心令牌并落盘哈希记录。
//
// 明文令牌仅在返回值的 PlaintextToken 字段中出现这一次，数据库仅存 SHA-256 哈希与前 13 字符脱敏前缀。
func (s *Service) CreateRelayToken(ctx context.Context, userID, label string, expiresInSec int64) (contracts.CreatedRelayToken, error) {
	trimmedUserID := strings.TrimSpace(userID)
	if trimmedUserID == "" {
		return contracts.CreatedRelayToken{}, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	trimmedLabel := strings.TrimSpace(label)
	if trimmedLabel == "" || utf8.RuneCountInString(trimmedLabel) > MaxLabelLen {
		return contracts.CreatedRelayToken{}, fmt.Errorf(
			"%w: token label must be non-empty and at most %d characters",
			contracts.ErrInvalidArgument,
			MaxLabelLen,
		)
	}
	const maxTokenExpirySec = int64(100 * 365 * 24 * 60 * 60) // 上限 100 年，防止 time.Duration int64 溢出
	if expiresInSec < 0 || expiresInSec > maxTokenExpirySec {
		return contracts.CreatedRelayToken{}, fmt.Errorf("%w: expires_in_sec out of allowed range", contracts.ErrInvalidArgument)
	}

	plaintext, tokenPrefix, tokenHash, err := generateRelayToken()
	if err != nil {
		return contracts.CreatedRelayToken{}, err
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	var expiresAtMs int64
	if expiresInSec > 0 {
		expiresAtMs = now.Add(time.Duration(expiresInSec) * time.Second).UnixMilli()
	}

	record := contracts.RelayToken{
		ID:           uuid.NewString(),
		UserID:       trimmedUserID,
		Label:        trimmedLabel,
		TokenPrefix:  tokenPrefix,
		TokenHash:    tokenHash,
		ExpiresAtMs:  expiresAtMs,
		RevokedAtMs:  0,
		LastUsedAtMs: 0,
		CreatedAtMs:  nowMs,
	}
	if err := s.repo.CreateRelayToken(ctx, record); err != nil {
		return contracts.CreatedRelayToken{}, err
	}

	return contracts.CreatedRelayToken{
		Token:          record,
		PlaintextToken: plaintext,
	}, nil
}

// ListRelayTokens 按创建时间倒序列出指定账号名下的全部 Relay 中心令牌脱敏元数据。
func (s *Service) ListRelayTokens(ctx context.Context, userID string) ([]contracts.RelayToken, error) {
	trimmedUserID := strings.TrimSpace(userID)
	if trimmedUserID == "" {
		return nil, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	return s.repo.ListRelayTokensByUser(ctx, trimmedUserID)
}

// VerifyRelayToken 核验 Daemon 提交的明文 vhub_* 令牌是否合法、未吊销且未过期。
//
// 校验规则：
//   - 前缀非法、哈希未命中或已过期统一返回 [contracts.ErrUnauthorized]；
//   - 已吊销令牌返回 [contracts.ErrTokenRevoked]；
//   - 校验通过后按节流窗口（默认 60 秒）延迟刷新 last_used_at，避免高频写库。
func (s *Service) VerifyRelayToken(ctx context.Context, plaintext string) (*contracts.RelayToken, error) {
	raw := strings.TrimSpace(plaintext)
	if !strings.HasPrefix(raw, contracts.RelayTokenPrefix) || len(raw) <= len(contracts.RelayTokenPrefix) {
		return nil, contracts.ErrUnauthorized
	}

	record, err := s.repo.GetRelayTokenByHash(ctx, sha256Hex(raw))
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return nil, contracts.ErrUnauthorized
		}
		return nil, err
	}

	if record.RevokedAtMs > 0 {
		return nil, contracts.ErrTokenRevoked
	}

	nowMs := s.now().UTC().UnixMilli()
	if record.ExpiresAtMs > 0 && record.ExpiresAtMs <= nowMs {
		return nil, contracts.ErrUnauthorized
	}

	if record.LastUsedAtMs == 0 || nowMs-record.LastUsedAtMs >= s.lastUsedThrottle.Milliseconds() {
		if touchErr := s.repo.TouchRelayTokenLastUsed(ctx, record.ID, nowMs); touchErr == nil {
			record.LastUsedAtMs = nowMs
		}
	}

	return record, nil
}

// RevokeRelayToken 吊销归属指定账号的 Relay 中心令牌，并即时通知控制面断开所有关联在线 Daemon。
func (s *Service) RevokeRelayToken(ctx context.Context, userID, tokenID string) error {
	trimmedUserID := strings.TrimSpace(userID)
	trimmedTokenID := strings.TrimSpace(tokenID)
	if trimmedUserID == "" || trimmedTokenID == "" {
		return fmt.Errorf("%w: user_id and token_id are required", contracts.ErrInvalidArgument)
	}

	nowMs := s.now().UTC().UnixMilli()
	if err := s.repo.RevokeRelayToken(ctx, trimmedUserID, trimmedTokenID, nowMs); err != nil {
		return err
	}
	if s.notifier != nil {
		s.notifier.DisconnectByTokenID(trimmedTokenID, contracts.RevokeReasonTokenRevoked)
	}
	return nil
}

// RevokeRelayTokenByID 按令牌 ID 吊销令牌（供离线运维 CLI 使用），并在存在控制面通知器时同步踢下线关联节点。
func (s *Service) RevokeRelayTokenByID(ctx context.Context, tokenID string) error {
	trimmedTokenID := strings.TrimSpace(tokenID)
	if trimmedTokenID == "" {
		return fmt.Errorf("%w: token_id is required", contracts.ErrInvalidArgument)
	}

	nowMs := s.now().UTC().UnixMilli()
	if _, err := s.repo.RevokeRelayTokenByID(ctx, trimmedTokenID, nowMs); err != nil {
		return err
	}
	if s.notifier != nil {
		s.notifier.DisconnectByTokenID(trimmedTokenID, contracts.RevokeReasonTokenRevoked)
	}
	return nil
}

// ==============================
// 私有令牌生成与摘要助手
// ==============================

func generateRelayToken() (plaintext, prefix, hash string, err error) {
	buf := make([]byte, RelayTokenRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate relay token entropy: %w", err)
	}
	plaintext = contracts.RelayTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	prefix = plaintext[:RelayTokenPrefixDisplayLen]
	hash = sha256Hex(plaintext)
	return plaintext, prefix, hash, nil
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
