package transport

import (
	"context"

	"connectrpc.com/connect"
	hubv1 "github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1"
	"github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1/hubv1connect"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 connect-go RPC 业务服务适配器
// ==============================

// AuthRPCHandler 将 [contracts.AuthService] 适配为 verdor.hub.v1.AuthService Connect 处理器。
type AuthRPCHandler struct {
	svc contracts.AuthService
}

// RelayTokenRPCHandler 将 [contracts.RelayTokenService] 适配为 verdor.hub.v1.RelayTokenService Connect 处理器。
type RelayTokenRPCHandler struct {
	svc contracts.RelayTokenService
}

// NodeDirectoryRPCHandler 将 [contracts.NodeDirectoryService] 适配为 verdor.hub.v1.NodeDirectoryService Connect 处理器。
type NodeDirectoryRPCHandler struct {
	svc contracts.NodeDirectoryService
}

var (
	_ hubv1connect.AuthServiceHandler          = (*AuthRPCHandler)(nil)
	_ hubv1connect.RelayTokenServiceHandler    = (*RelayTokenRPCHandler)(nil)
	_ hubv1connect.NodeDirectoryServiceHandler = (*NodeDirectoryRPCHandler)(nil)
)

// GetServerPolicy 返回当前实例的注册策略与主账号初始化状态。
func (h *AuthRPCHandler) GetServerPolicy(
	ctx context.Context,
	_ *connect.Request[hubv1.GetServerPolicyRequest],
) (*connect.Response[hubv1.GetServerPolicyResponse], error) {
	policy, err := h.svc.GetServerPolicy(ctx)
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.GetServerPolicyResponse{
		RegistrationMode: toProtoRegistrationMode(policy.RegistrationMode),
		OwnerInitialized: policy.OwnerInitialized,
		HubVersion:       policy.HubVersion,
	}), nil
}

// Register 在开放注册模式下创建新账号并返回双令牌。
func (h *AuthRPCHandler) Register(
	ctx context.Context,
	req *connect.Request[hubv1.RegisterRequest],
) (*connect.Response[hubv1.RegisterResponse], error) {
	pair, err := h.svc.Register(ctx, req.Msg.GetUsername(), req.Msg.GetPassword())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.RegisterResponse{
		Tokens: toProtoAuthTokens(pair),
	}), nil
}

// Login 核验账号口令并返回双令牌。
func (h *AuthRPCHandler) Login(
	ctx context.Context,
	req *connect.Request[hubv1.LoginRequest],
) (*connect.Response[hubv1.LoginResponse], error) {
	pair, err := h.svc.Login(ctx, req.Msg.GetUsername(), req.Msg.GetPassword())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.LoginResponse{
		Tokens: toProtoAuthTokens(pair),
	}), nil
}

// RefreshToken 轮换有效 Refresh Token 并签发新令牌对。
func (h *AuthRPCHandler) RefreshToken(
	ctx context.Context,
	req *connect.Request[hubv1.RefreshTokenRequest],
) (*connect.Response[hubv1.RefreshTokenResponse], error) {
	pair, err := h.svc.RefreshToken(ctx, req.Msg.GetRefreshToken())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.RefreshTokenResponse{
		Tokens: toProtoAuthTokens(pair),
	}), nil
}

// Logout 主动吊销单条 Refresh Token。
func (h *AuthRPCHandler) Logout(
	ctx context.Context,
	req *connect.Request[hubv1.LogoutRequest],
) (*connect.Response[hubv1.LogoutResponse], error) {
	if err := h.svc.Logout(ctx, req.Msg.GetRefreshToken()); err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.LogoutResponse{}), nil
}

// ChangePassword 校验旧口令并更新当前登录账号密码，同时吊销名下全部 Refresh Token。
func (h *AuthRPCHandler) ChangePassword(
	ctx context.Context,
	req *connect.Request[hubv1.ChangePasswordRequest],
) (*connect.Response[hubv1.ChangePasswordResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	if err := h.svc.ChangePassword(ctx, claims.UserID, req.Msg.GetCurrentPassword(), req.Msg.GetNewPassword()); err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.ChangePasswordResponse{}), nil
}

// CreateRelayToken 为当前登录账号签发新的 vhub_* Relay 中心令牌，明文仅此一次返回。
func (h *RelayTokenRPCHandler) CreateRelayToken(
	ctx context.Context,
	req *connect.Request[hubv1.CreateRelayTokenRequest],
) (*connect.Response[hubv1.CreateRelayTokenResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	created, err := h.svc.CreateRelayToken(ctx, claims.UserID, req.Msg.GetLabel(), req.Msg.GetExpiresInSec())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.CreateRelayTokenResponse{
		Token:          toProtoRelayTokenInfo(created.Token),
		PlaintextToken: created.PlaintextToken,
	}), nil
}

// ListRelayTokens 列出当前登录账号名下全部 Relay 中心令牌的脱敏元数据。
func (h *RelayTokenRPCHandler) ListRelayTokens(
	ctx context.Context,
	_ *connect.Request[hubv1.ListRelayTokensRequest],
) (*connect.Response[hubv1.ListRelayTokensResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	tokens, err := h.svc.ListRelayTokens(ctx, claims.UserID)
	if err != nil {
		return nil, mapDomainError(err)
	}
	out := make([]*hubv1.RelayTokenInfo, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, toProtoRelayTokenInfo(t))
	}
	return connect.NewResponse(&hubv1.ListRelayTokensResponse{Tokens: out}), nil
}

// RevokeRelayToken 吊销当前登录账号名下的指定 Relay 中心令牌并即时踢下线在线节点。
func (h *RelayTokenRPCHandler) RevokeRelayToken(
	ctx context.Context,
	req *connect.Request[hubv1.RevokeRelayTokenRequest],
) (*connect.Response[hubv1.RevokeRelayTokenResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	if err := h.svc.RevokeRelayToken(ctx, claims.UserID, req.Msg.GetTokenId()); err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.RevokeRelayTokenResponse{}), nil
}

// ListMyNodes 列出当前登录账号名下全部融合节点视图。
func (h *NodeDirectoryRPCHandler) ListMyNodes(
	ctx context.Context,
	_ *connect.Request[hubv1.ListMyNodesRequest],
) (*connect.Response[hubv1.ListMyNodesResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	nodes, err := h.svc.ListMyNodes(ctx, claims.UserID)
	if err != nil {
		return nil, mapDomainError(err)
	}
	out := make([]*hubv1.NodeInfo, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, &hubv1.NodeInfo{
			DaemonId:           n.DaemonID,
			Hostname:           n.Hostname,
			OsArch:             n.OSArch,
			DaemonStaticPubkey: n.DaemonStaticPubKey,
			PubkeyFingerprint:  n.PubKeyFingerprint,
			Online:             n.Online,
			LastSeenUnixMs:     n.LastSeenAtMs,
			RelayTokenId:       n.RelayTokenID,
		})
	}
	return connect.NewResponse(&hubv1.ListMyNodesResponse{Nodes: out}), nil
}

// RemoveMyNode 解绑当前登录账号名下的指定节点并即时踢下线。
func (h *NodeDirectoryRPCHandler) RemoveMyNode(
	ctx context.Context,
	req *connect.Request[hubv1.RemoveMyNodeRequest],
) (*connect.Response[hubv1.RemoveMyNodeResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	if err := h.svc.RemoveMyNode(ctx, claims.UserID, req.Msg.GetDaemonId()); err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.RemoveMyNodeResponse{}), nil
}

// OpenRelaySession 为当前登录账号申请接入目标在线节点的一次性零知识中继票据。
func (h *NodeDirectoryRPCHandler) OpenRelaySession(
	ctx context.Context,
	req *connect.Request[hubv1.OpenRelaySessionRequest],
) (*connect.Response[hubv1.OpenRelaySessionResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	info, err := h.svc.OpenRelaySession(ctx, claims.UserID, req.Msg.GetDaemonId())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.OpenRelaySessionResponse{
		SessionId:          info.SessionID,
		ClientTicket:       info.ClientTicket,
		DaemonStaticPubkey: info.DaemonStaticPubKey,
		PubkeyFingerprint:  info.PubKeyFingerprint,
		RelayWsPath:        info.RelayWSPath,
		ExpiresAtUnixMs:    info.ExpiresAtMs,
	}), nil
}

// ==============================
// 私有 Protobuf 转换辅助函数
// ==============================

func toProtoRegistrationMode(mode contracts.RegistrationMode) hubv1.RegistrationMode {
	switch mode {
	case contracts.RegistrationModeOpen:
		return hubv1.RegistrationMode_REGISTRATION_MODE_OPEN
	case contracts.RegistrationModeClosedSingleOwner:
		return hubv1.RegistrationMode_REGISTRATION_MODE_CLOSED_SINGLE_OWNER
	default:
		return hubv1.RegistrationMode_REGISTRATION_MODE_UNSPECIFIED
	}
}

func toProtoAuthTokens(pair contracts.AuthTokenPair) *hubv1.AuthTokens {
	return &hubv1.AuthTokens{
		AccessToken:      pair.AccessToken,
		AccessExpiresMs:  pair.AccessExpiresMs,
		RefreshToken:     pair.RefreshToken,
		RefreshExpiresMs: pair.RefreshExpiresMs,
		User: &hubv1.UserProfile{
			UserId:   pair.User.ID,
			Username: pair.User.Username,
			Role:     string(pair.User.Role),
		},
	}
}

func toProtoRelayTokenInfo(t contracts.RelayToken) *hubv1.RelayTokenInfo {
	return &hubv1.RelayTokenInfo{
		TokenId:      t.ID,
		Label:        t.Label,
		TokenPrefix:  t.TokenPrefix,
		CreatedAtMs:  t.CreatedAtMs,
		ExpiresAtMs:  t.ExpiresAtMs,
		RevokedAtMs:  t.RevokedAtMs,
		LastUsedAtMs: t.LastUsedAtMs,
	}
}
