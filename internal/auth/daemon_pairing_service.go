package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 Daemon 唯一令牌临时签发与长期兑换实现
// ==============================

// 节点临时配对码参数常量（依据 design/0033 §一 与 §二.2）。
const (
	defaultDaemonPairingTTLSeconds = 600  // 默认临时配对码有效期（10 分钟）
	maxDaemonPairingTTLSeconds     = 3600 // 允许配置的最大临时配对码有效期（1 小时）
	daemonPairingCodeRandomBytes   = 32   // vhubn_ 临时码随机熵字节数
	defaultDaemonLabelMaxLen       = 64   // 节点备注名最大字符数
)

// 编译期验证 Service 完整实现 contracts.DaemonPairingService 契约。
var _ contracts.DaemonPairingService = (*Service)(nil)

// CreateDaemonPairingLink 为指定账号创建短期一次性节点临时配对码（格式 vhubn_...，明文仅本次返回一次，依据 design/0033 §二.2）。
func (s *Service) CreateDaemonPairingLink(ctx context.Context, userID, label string, ttlSec int64) (contracts.CreatedDaemonPairingLink, error) {
	if s == nil || s.daemonPairing == nil {
		return contracts.CreatedDaemonPairingLink{}, fmt.Errorf("%w: daemon pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	trimmedUserID := strings.TrimSpace(userID)
	if trimmedUserID == "" {
		return contracts.CreatedDaemonPairingLink{}, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}

	trimmedLabel := sanitizeShortDisplayName(label, "新节点设备", defaultDaemonLabelMaxLen)
	if ttlSec <= 0 {
		ttlSec = defaultDaemonPairingTTLSeconds
	}
	if ttlSec > maxDaemonPairingTTLSeconds {
		ttlSec = maxDaemonPairingTTLSeconds
	}

	plaintext, codeHash, prefix, err := generateDaemonPairingCode()
	if err != nil {
		return contracts.CreatedDaemonPairingLink{}, err
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	expiresAtMs := now.Add(time.Duration(ttlSec) * time.Second).UnixMilli()

	rec := contracts.DaemonPairingCode{
		ID:          uuid.NewString(),
		UserID:      trimmedUserID,
		Label:       trimmedLabel,
		CodePrefix:  prefix,
		CodeHash:    codeHash,
		ExpiresAtMs: expiresAtMs,
		CreatedAtMs: nowMs,
	}
	if err := s.daemonPairing.CreateDaemonPairingCode(ctx, rec); err != nil {
		return contracts.CreatedDaemonPairingLink{}, err
	}

	return contracts.CreatedDaemonPairingLink{
		Link:          rec,
		PlaintextCode: plaintext,
	}, nil
}

// ListDaemonPairingLinks 列出指定账号名下全部节点临时配对链接记录。
func (s *Service) ListDaemonPairingLinks(ctx context.Context, userID string) ([]contracts.DaemonPairingCode, error) {
	if s == nil || s.daemonPairing == nil {
		return nil, fmt.Errorf("%w: daemon pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	trimmedUserID := strings.TrimSpace(userID)
	if trimmedUserID == "" {
		return nil, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	return s.daemonPairing.ListDaemonPairingCodesByUser(ctx, trimmedUserID)
}

// RevokeDaemonPairingLink 主动吊销归属指定账号且尚未兑换的节点临时配对码。
func (s *Service) RevokeDaemonPairingLink(ctx context.Context, userID, linkID string) error {
	if s == nil || s.daemonPairing == nil {
		return fmt.Errorf("%w: daemon pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(linkID) == "" {
		return fmt.Errorf("%w: user_id and link_id are required", contracts.ErrInvalidArgument)
	}
	return s.daemonPairing.RevokeDaemonPairingCode(ctx, strings.TrimSpace(userID), strings.TrimSpace(linkID), s.now().UTC().UnixMilli())
}

// ExchangeDaemonPairingKey 原子核销一次性 vhubn_ 临时配对码，生成并返还唯一长期 vhub_ 节点令牌（依据 design/0033 §二.2）。
func (s *Service) ExchangeDaemonPairingKey(
	ctx context.Context,
	pairingCode, daemonID, hostname, osArch, label string,
) (contracts.ExchangeDaemonPairingResult, error) {
	if s == nil || s.daemonPairing == nil {
		return contracts.ExchangeDaemonPairingResult{}, fmt.Errorf("%w: daemon pairing repository is not configured", contracts.ErrConfigInvalid)
	}

	raw := strings.TrimSpace(pairingCode)
	if !strings.HasPrefix(raw, contracts.DaemonPairingCodePrefix) || len(raw) <= len(contracts.DaemonPairingCodePrefix) {
		return contracts.ExchangeDaemonPairingResult{}, contracts.ErrUnauthorized
	}

	nowMs := s.now().UTC().UnixMilli()
	var plaintextRelayToken string

	user, tokenRec, err := s.daemonPairing.ConsumeDaemonPairingAndCreateRelayToken(
		ctx,
		sha256Hex(raw),
		nowMs,
		func(link contracts.DaemonPairingCode) (contracts.RelayToken, error) {
			tokenPlain, tokenPrefix, tokenHash, gErr := contracts.GenerateRelayToken()
			if gErr != nil {
				return contracts.RelayToken{}, gErr
			}
			plaintextRelayToken = tokenPlain

			resolvedLabel := strings.TrimSpace(label)
			if resolvedLabel == "" {
				resolvedLabel = strings.TrimSpace(hostname)
			}
			if resolvedLabel == "" {
				resolvedLabel = strings.TrimSpace(link.Label)
			}
			resolvedLabel = sanitizeShortDisplayName(resolvedLabel, "新节点设备", defaultDaemonLabelMaxLen)

			return contracts.RelayToken{
				ID:          uuid.NewString(),
				UserID:      link.UserID,
				Label:       resolvedLabel,
				TokenPrefix: tokenPrefix,
				TokenHash:   tokenHash,
				ExpiresAtMs: 0, // 长期节点令牌，可在 Hub 后台随时吊销
				CreatedAtMs: nowMs,
			}, nil
		},
	)
	if err != nil {
		return contracts.ExchangeDaemonPairingResult{}, err
	}

	// 记录元数据不报错即可（daemonID/osArch 作为后续控制 WS 上线的真实注册依据）。
	_ = daemonID
	_ = osArch

	return contracts.ExchangeDaemonPairingResult{
		RelayToken: plaintextRelayToken,
		Token:      *tokenRec,
		HubVersion: s.hubVersion,
		Username:   user.Username,
	}, nil
}

// ==============================
// 私有临时配对码生成与展示名清洗助手
// ==============================

func generateDaemonPairingCode() (plaintext, codeHash, prefix string, err error) {
	raw := make([]byte, daemonPairingCodeRandomBytes)
	if _, err = rand.Read(raw); err != nil {
		return "", "", "", fmt.Errorf("generate daemon pairing code entropy: %w", err)
	}
	plaintext = contracts.DaemonPairingCodePrefix + base64.RawURLEncoding.EncodeToString(raw)
	prefixLen := len(contracts.DaemonPairingCodePrefix) + 8
	if len(plaintext) < prefixLen {
		prefixLen = len(plaintext)
	}
	return plaintext, sha256Hex(plaintext), plaintext[:prefixLen], nil
}

func sanitizeShortDisplayName(raw, fallback string, maxRunes int) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return fallback
	}
	var b strings.Builder
	count := 0
	for _, r := range cleaned {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		count++
		if count >= maxRunes {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return fallback
	}
	return out
}
