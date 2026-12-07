package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出客户端一次性配对链接与授权管理服务实现
// ==============================

// 一次性配对码有效期边界常量。
const (
	DefaultPairingTTLSeconds int64 = 300  // 默认有效期 5 分钟
	MaxPairingTTLSeconds     int64 = 3600 // 允许单条配对链接最长有效 1 小时
	pairingCodeRandomBytes         = 32   // vhubp_ 配对码随机熵字节数
)

// 编译期验证 Service 完整实现 contracts.ClientPairingService 契约。
var _ contracts.ClientPairingService = (*Service)(nil)

// CreatePairingLink 为指定账号创建短期一次性客户端配对码（格式 vhubp_<b64url>），明文仅本次返回。
func (s *Service) CreatePairingLink(ctx context.Context, userID, label string, ttlSec int64) (contracts.CreatedPairingLink, error) {
	if s == nil || s.pairing == nil {
		return contracts.CreatedPairingLink{}, fmt.Errorf("%w: pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	trimmedUserID := strings.TrimSpace(userID)
	if trimmedUserID == "" {
		return contracts.CreatedPairingLink{}, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	trimmedLabel := strings.TrimSpace(label)
	if trimmedLabel == "" {
		trimmedLabel = "客户端设备"
	}
	if len(trimmedLabel) > 128 {
		return contracts.CreatedPairingLink{}, fmt.Errorf("%w: pairing label too long (max 128 bytes)", contracts.ErrInvalidArgument)
	}
	if ttlSec < 0 || ttlSec > MaxPairingTTLSeconds {
		return contracts.CreatedPairingLink{}, fmt.Errorf("%w: ttl_sec must be between 0 and %d", contracts.ErrInvalidArgument, MaxPairingTTLSeconds)
	}
	if ttlSec == 0 {
		ttlSec = DefaultPairingTTLSeconds
	}

	plaintext, codeHash, codePrefix, err := generatePairingCode()
	if err != nil {
		return contracts.CreatedPairingLink{}, err
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	expiresAtMs := now.Add(time.Duration(ttlSec) * time.Second).UnixMilli()

	record := contracts.ClientPairingCode{
		ID:           uuid.NewString(),
		UserID:       trimmedUserID,
		Label:        trimmedLabel,
		CodePrefix:   codePrefix,
		CodeHash:     codeHash,
		ExpiresAtMs:  expiresAtMs,
		ConsumedAtMs: 0,
		RevokedAtMs:  0,
		CreatedAtMs:  nowMs,
	}
	if err := s.pairing.CreatePairingCode(ctx, record); err != nil {
		return contracts.CreatedPairingLink{}, err
	}
	return contracts.CreatedPairingLink{
		Link:          record,
		PlaintextCode: plaintext,
	}, nil
}

// ListPairingLinks 列出指定账号名下全部配对链接历史记录。
func (s *Service) ListPairingLinks(ctx context.Context, userID string) ([]contracts.ClientPairingCode, error) {
	if s == nil || s.pairing == nil {
		return nil, fmt.Errorf("%w: pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	return s.pairing.ListPairingCodesByUser(ctx, strings.TrimSpace(userID))
}

// RevokePairingLink 主动吊销尚未被消费的一次性配对码。
func (s *Service) RevokePairingLink(ctx context.Context, userID, linkID string) error {
	if s == nil || s.pairing == nil {
		return fmt.Errorf("%w: pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(linkID) == "" {
		return fmt.Errorf("%w: user_id and link_id are required", contracts.ErrInvalidArgument)
	}
	return s.pairing.RevokePairingCode(ctx, strings.TrimSpace(userID), strings.TrimSpace(linkID), s.now().UTC().UnixMilli())
}

// ExchangePairingKey 原子消费一次性配对码，创建 client_grant 并签发 scope=client 持久化双令牌。
func (s *Service) ExchangePairingKey(ctx context.Context, pairingCode, clientName, platform string) (contracts.ExchangePairingResult, error) {
	if s == nil || s.pairing == nil {
		return contracts.ExchangePairingResult{}, fmt.Errorf("%w: pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	raw := strings.TrimSpace(pairingCode)
	if !strings.HasPrefix(raw, contracts.PairingCodePrefix) || len(raw) <= len(contracts.PairingCodePrefix) {
		return contracts.ExchangePairingResult{}, fmt.Errorf("%w: invalid pairing key format", contracts.ErrUnauthorized)
	}

	trimmedClient := strings.TrimSpace(clientName)
	if trimmedClient == "" {
		trimmedClient = "VerdorClient"
	}
	if len(trimmedClient) > 128 {
		trimmedClient = trimmedClient[:128]
	}
	trimmedPlatform := strings.TrimSpace(platform)
	if trimmedPlatform == "" {
		trimmedPlatform = "unknown"
	}
	if len(trimmedPlatform) > 64 {
		trimmedPlatform = trimmedPlatform[:64]
	}

	refreshPlaintext, refreshHash, err := generateRefreshToken()
	if err != nil {
		return contracts.ExchangePairingResult{}, err
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	refreshExpiresMs := now.Add(s.refreshTokenTTL).UnixMilli()

	grantID := uuid.NewString()
	grant := contracts.ClientGrant{
		ID:         grantID,
		ClientName: trimmedClient,
		Platform:   trimmedPlatform,
	}
	refreshRecord := contracts.RefreshToken{
		ID:            uuid.NewString(),
		FamilyID:      uuid.NewString(),
		ClientGrantID: grantID,
		Scope:         contracts.TokenScopeClient,
		TokenHash:     refreshHash,
		ExpiresAtMs:   refreshExpiresMs,
		CreatedAtMs:   nowMs,
	}

	user, createdGrant, err := s.pairing.ConsumePairingAndCreateGrant(
		ctx,
		sha256Hex(raw),
		nowMs,
		grant,
		refreshRecord,
	)
	if err != nil {
		return contracts.ExchangePairingResult{}, err
	}

	accessToken, accessExpiresMs, err := s.signer.SignClientToken(*user, createdGrant.ID)
	if err != nil {
		return contracts.ExchangePairingResult{}, err
	}

	safeUser := *user
	safeUser.PasswordHash = ""
	return contracts.ExchangePairingResult{
		Tokens: contracts.AuthTokenPair{
			AccessToken:      accessToken,
			AccessExpiresMs:  accessExpiresMs,
			RefreshToken:     refreshPlaintext,
			RefreshExpiresMs: refreshExpiresMs,
			User:             safeUser,
		},
		Grant:      *createdGrant,
		HubVersion: s.hubVersion,
	}, nil
}

// ListClientGrants 列出当前账号名下全部已配对客户端授权记录。
func (s *Service) ListClientGrants(ctx context.Context, userID string) ([]contracts.ClientGrant, error) {
	if s == nil || s.pairing == nil {
		return nil, fmt.Errorf("%w: pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	return s.pairing.ListClientGrantsByUser(ctx, strings.TrimSpace(userID))
}

// RevokeClientGrant 吊销归属指定账号的客户端授权并同步作废全部关联刷新令牌。
func (s *Service) RevokeClientGrant(ctx context.Context, userID, grantID string) error {
	if s == nil || s.pairing == nil {
		return fmt.Errorf("%w: pairing repository is not configured", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(grantID) == "" {
		return fmt.Errorf("%w: user_id and grant_id are required", contracts.ErrInvalidArgument)
	}
	return s.pairing.RevokeClientGrant(ctx, strings.TrimSpace(userID), strings.TrimSpace(grantID), s.now().UTC().UnixMilli())
}

// IsClientGrantActive 实时校验指定 client_grant 是否存在且未被吊销。
func (s *Service) IsClientGrantActive(ctx context.Context, grantID string) (bool, error) {
	if s == nil || s.pairing == nil {
		return false, nil
	}
	trimmed := strings.TrimSpace(grantID)
	if trimmed == "" {
		return false, nil
	}
	grant, err := s.pairing.GetClientGrantByID(ctx, trimmed)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return grant.RevokedAtMs == 0, nil
}

func generatePairingCode() (plaintext, codeHash, prefix string, err error) {
	raw := make([]byte, pairingCodeRandomBytes)
	if _, err = rand.Read(raw); err != nil {
		return "", "", "", fmt.Errorf("generate pairing code entropy: %w", err)
	}
	plaintext = contracts.PairingCodePrefix + base64.RawURLEncoding.EncodeToString(raw)
	prefixLen := len(contracts.PairingCodePrefix) + 8
	if len(plaintext) < prefixLen {
		prefixLen = len(plaintext)
	}
	return plaintext, sha256Hex(plaintext), plaintext[:prefixLen], nil
}
