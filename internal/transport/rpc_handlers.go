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
	svc contracts.AuthService // 账号认证领域服务
}

// MfaRPCHandler 将 [contracts.MfaService] 适配为 verdor.hub.v1.MfaService Connect 处理器。
type MfaRPCHandler struct {
	svc contracts.MfaService // 二次验证（MFA）领域服务
}

// RelayTokenRPCHandler 将 [contracts.RelayTokenService] 适配为 verdor.hub.v1.RelayTokenService Connect 处理器。
type RelayTokenRPCHandler struct {
	svc contracts.RelayTokenService // Relay 中心长期令牌领域服务
}

// NodeDirectoryRPCHandler 将 [contracts.NodeDirectoryService] 适配为 verdor.hub.v1.NodeDirectoryService Connect 处理器。
type NodeDirectoryRPCHandler struct {
	svc contracts.NodeDirectoryService // 节点目录融合与中继会话领域服务
}

// DaemonPairingRPCHandler 将 [contracts.DaemonPairingService] 适配为 verdor.hub.v1.DaemonPairingService Connect 处理器。
type DaemonPairingRPCHandler struct {
	svc contracts.DaemonPairingService // 节点一次性配对码兑换领域服务
}

// OAuthRPCHandler 将 [contracts.OAuthService] 适配为 verdor.hub.v1.OAuthService Connect 处理器。
type OAuthRPCHandler struct {
	svc contracts.OAuthService // 自建 OAuth2 + PKCE 授权中心领域服务
}

var (
	_ hubv1connect.AuthServiceHandler          = (*AuthRPCHandler)(nil)
	_ hubv1connect.MfaServiceHandler           = (*MfaRPCHandler)(nil)
	_ hubv1connect.RelayTokenServiceHandler    = (*RelayTokenRPCHandler)(nil)
	_ hubv1connect.NodeDirectoryServiceHandler = (*NodeDirectoryRPCHandler)(nil)
	_ hubv1connect.DaemonPairingServiceHandler = (*DaemonPairingRPCHandler)(nil)
	_ hubv1connect.OAuthServiceHandler         = (*OAuthRPCHandler)(nil)
)

// GetServerPolicy 返回当前实例的注册策略、主账号初始化状态、MFA 策略与 Passkey 可用性。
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
		MfaPolicy:        toProtoMfaPolicy(policy.MfaPolicy),
		PasskeyEnabled:   policy.PasskeyEnabled,
		WebauthnRpId:     policy.WebAuthnRPID,
	}), nil
}

// Register 在开放注册模式下创建新账号；非强制 MFA 时返回双令牌，强制 MFA 时返回空 Tokens 引导走 Login 绑定流。
func (h *AuthRPCHandler) Register(
	ctx context.Context,
	req *connect.Request[hubv1.RegisterRequest],
) (*connect.Response[hubv1.RegisterResponse], error) {
	pair, err := h.svc.Register(ctx, req.Msg.GetUsername(), req.Msg.GetPassword())
	if err != nil {
		return nil, mapDomainError(err)
	}
	resp := &hubv1.RegisterResponse{}
	if pair != nil {
		resp.Tokens = toProtoAuthTokens(*pair)
	}
	return connect.NewResponse(resp), nil
}

// Login 核验账号口令，按 MFA 策略返回正式双令牌或受限 MFA 临时票据。
func (h *AuthRPCHandler) Login(
	ctx context.Context,
	req *connect.Request[hubv1.LoginRequest],
) (*connect.Response[hubv1.LoginResponse], error) {
	result, err := h.svc.Login(ctx, req.Msg.GetUsername(), req.Msg.GetPassword())
	if err != nil {
		return nil, mapDomainError(err)
	}
	resp := &hubv1.LoginResponse{
		MfaRequired:      result.MfaRequired,
		MfaSetupRequired: result.MfaSetupRequired,
		MfaToken:         result.MfaToken,
		MfaExpiresMs:     result.MfaExpiresMs,
		AvailableMethods: toProtoMfaMethods(result.AvailableMethods),
	}
	if result.Tokens != nil {
		resp.Tokens = toProtoAuthTokens(*result.Tokens)
	}
	return connect.NewResponse(resp), nil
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

// GetMfaStatus 返回当前账号的 MFA 状态、已绑 Passkey 列表与剩余恢复码数量。
func (h *MfaRPCHandler) GetMfaStatus(
	ctx context.Context,
	_ *connect.Request[hubv1.GetMfaStatusRequest],
) (*connect.Response[hubv1.GetMfaStatusResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	status, err := h.svc.GetMfaStatus(ctx, claims.UserID)
	if err != nil {
		return nil, mapDomainError(err)
	}
	passkeys := make([]*hubv1.PasskeyInfo, 0, len(status.Passkeys))
	for _, pk := range status.Passkeys {
		passkeys = append(passkeys, toProtoPasskeyInfo(pk))
	}
	return connect.NewResponse(&hubv1.GetMfaStatusResponse{
		MfaPolicy:              toProtoMfaPolicy(status.MfaPolicy),
		TotpEnabled:            status.TotpEnabled,
		PasskeyEnabled:         status.PasskeyEnabled,
		Passkeys:               passkeys,
		RecoveryCodesRemaining: status.RecoveryCodesRemaining,
		AvailableMethods:       toProtoMfaMethods(status.AvailableMethods),
	}), nil
}

// BeginTotpEnroll 启动 TOTP 绑定并返回一次性 Base32 密钥与 otpauth URI。
func (h *MfaRPCHandler) BeginTotpEnroll(
	ctx context.Context,
	_ *connect.Request[hubv1.BeginTotpEnrollRequest],
) (*connect.Response[hubv1.BeginTotpEnrollResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	enrollment, err := h.svc.BeginTotpEnroll(ctx, claims.UserID)
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.BeginTotpEnrollResponse{
		SecretBase32: enrollment.SecretBase32,
		OtpauthUri:   enrollment.OtpauthURI,
		Issuer:       enrollment.Issuer,
		AccountName:  enrollment.AccountName,
	}), nil
}

// ConfirmTotpEnroll 校验 6 位动态码确认 TOTP 绑定；首次启用返回 10 组恢复码，由 mfa_enroll 触发时同时签发正式令牌。
func (h *MfaRPCHandler) ConfirmTotpEnroll(
	ctx context.Context,
	req *connect.Request[hubv1.ConfirmTotpEnrollRequest],
) (*connect.Response[hubv1.ConfirmTotpEnrollResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	result, err := h.svc.ConfirmTotpEnroll(ctx, *claims, req.Msg.GetCode())
	if err != nil {
		return nil, mapDomainError(err)
	}
	resp := &hubv1.ConfirmTotpEnrollResponse{
		RecoveryCodes: result.RecoveryCodes,
	}
	if result.Tokens != nil {
		resp.Tokens = toProtoAuthTokens(*result.Tokens)
	}
	return connect.NewResponse(resp), nil
}

// DisableTotp 关闭当前账号的 TOTP 二次验证。
func (h *MfaRPCHandler) DisableTotp(
	ctx context.Context,
	req *connect.Request[hubv1.DisableTotpRequest],
) (*connect.Response[hubv1.DisableTotpResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	if err := h.svc.DisableTotp(ctx, claims.UserID, req.Msg.GetCurrentPassword(), req.Msg.GetTotpCode()); err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.DisableTotpResponse{}), nil
}

// VerifyTotp 核验登录二步验证的 6 位动态码并签发正式会话令牌。
func (h *MfaRPCHandler) VerifyTotp(
	ctx context.Context,
	req *connect.Request[hubv1.VerifyTotpRequest],
) (*connect.Response[hubv1.VerifyTotpResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	pair, err := h.svc.VerifyTotp(ctx, *claims, req.Msg.GetCode())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.VerifyTotpResponse{
		Tokens: toProtoAuthTokens(pair),
	}), nil
}

// VerifyRecoveryCode 消费一次性恢复码并签发正式会话令牌。
func (h *MfaRPCHandler) VerifyRecoveryCode(
	ctx context.Context,
	req *connect.Request[hubv1.VerifyRecoveryCodeRequest],
) (*connect.Response[hubv1.VerifyRecoveryCodeResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	pair, err := h.svc.VerifyRecoveryCode(ctx, *claims, req.Msg.GetCode())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.VerifyRecoveryCodeResponse{
		Tokens: toProtoAuthTokens(pair),
	}), nil
}

// BeginPasskeyRegister 启动 WebAuthn Passkey 注册并返回标准 CreationOptions JSON。
func (h *MfaRPCHandler) BeginPasskeyRegister(
	ctx context.Context,
	req *connect.Request[hubv1.BeginPasskeyRegisterRequest],
) (*connect.Response[hubv1.BeginPasskeyRegisterResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	challenge, err := h.svc.BeginPasskeyRegister(ctx, claims.UserID, req.Msg.GetLabel())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.BeginPasskeyRegisterResponse{
		ChallengeId: challenge.ChallengeID,
		OptionsJson: challenge.OptionsJSON,
	}), nil
}

// FinishPasskeyRegister 完成 WebAuthn Passkey 注册并持久化公钥凭据。
func (h *MfaRPCHandler) FinishPasskeyRegister(
	ctx context.Context,
	req *connect.Request[hubv1.FinishPasskeyRegisterRequest],
) (*connect.Response[hubv1.FinishPasskeyRegisterResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	result, err := h.svc.FinishPasskeyRegister(
		ctx,
		*claims,
		req.Msg.GetChallengeId(),
		req.Msg.GetLabel(),
		req.Msg.GetCredentialJson(),
	)
	if err != nil {
		return nil, mapDomainError(err)
	}
	resp := &hubv1.FinishPasskeyRegisterResponse{
		Passkey:       toProtoPasskeyInfo(result.Passkey),
		RecoveryCodes: result.RecoveryCodes,
	}
	if result.Tokens != nil {
		resp.Tokens = toProtoAuthTokens(*result.Tokens)
	}
	return connect.NewResponse(resp), nil
}

// BeginPasskeyLogin 启动 WebAuthn Passkey 登录验证并返回标准 RequestOptions JSON。
func (h *MfaRPCHandler) BeginPasskeyLogin(
	ctx context.Context,
	_ *connect.Request[hubv1.BeginPasskeyLoginRequest],
) (*connect.Response[hubv1.BeginPasskeyLoginResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	challenge, err := h.svc.BeginPasskeyLogin(ctx, *claims)
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.BeginPasskeyLoginResponse{
		ChallengeId: challenge.ChallengeID,
		OptionsJson: challenge.OptionsJSON,
	}), nil
}

// FinishPasskeyLogin 完成 WebAuthn Passkey 登录验证并签发正式会话令牌。
func (h *MfaRPCHandler) FinishPasskeyLogin(
	ctx context.Context,
	req *connect.Request[hubv1.FinishPasskeyLoginRequest],
) (*connect.Response[hubv1.FinishPasskeyLoginResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	pair, err := h.svc.FinishPasskeyLogin(ctx, *claims, req.Msg.GetChallengeId(), req.Msg.GetCredentialJson())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.FinishPasskeyLoginResponse{
		Tokens: toProtoAuthTokens(pair),
	}), nil
}

// DeletePasskey 移除账号名下指定 Passkey。
func (h *MfaRPCHandler) DeletePasskey(
	ctx context.Context,
	req *connect.Request[hubv1.DeletePasskeyRequest],
) (*connect.Response[hubv1.DeletePasskeyResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	if err := h.svc.DeletePasskey(ctx, claims.UserID, req.Msg.GetPasskeyId()); err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.DeletePasskeyResponse{}), nil
}

// RegenerateRecoveryCodes 核验二次确认凭证后重新签发 10 组一次性恢复码。
func (h *MfaRPCHandler) RegenerateRecoveryCodes(
	ctx context.Context,
	req *connect.Request[hubv1.RegenerateRecoveryCodesRequest],
) (*connect.Response[hubv1.RegenerateRecoveryCodesResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, mapDomainError(contracts.ErrUnauthorized)
	}
	codes, err := h.svc.RegenerateRecoveryCodes(ctx, claims.UserID, req.Msg.GetCurrentPassword(), req.Msg.GetTotpCode())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.RegenerateRecoveryCodesResponse{
		RecoveryCodes: codes,
	}), nil
}

// ListRelayTokens 列出当前登录账号名下全部长期节点令牌的脱敏元数据。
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

// ListMyNodes 列出当前登录账号名下全部融合节点视图，在线节点同步透传 design/0085 内存态候选直连元数据。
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
			DirectEndpoints:    toProtoDirectEndpoints(n.DirectEndpoints),
			DirectCertSha256:   n.DirectCertSHA256,
			DirectMetaTsMs:     n.DirectMetaTsMs,
			DirectMetaSig:      n.DirectMetaSig,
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

func toProtoMfaPolicy(policy contracts.MfaPolicy) hubv1.MfaPolicy {
	switch policy {
	case contracts.MfaPolicyOptional:
		return hubv1.MfaPolicy_MFA_POLICY_OPTIONAL
	case contracts.MfaPolicyRequired:
		return hubv1.MfaPolicy_MFA_POLICY_REQUIRED
	default:
		return hubv1.MfaPolicy_MFA_POLICY_UNSPECIFIED
	}
}

func toProtoMfaMethods(methods []contracts.MfaMethod) []hubv1.MfaMethod {
	if len(methods) == 0 {
		return nil
	}
	out := make([]hubv1.MfaMethod, 0, len(methods))
	for _, m := range methods {
		switch m {
		case contracts.MfaMethodTotp:
			out = append(out, hubv1.MfaMethod_MFA_METHOD_TOTP)
		case contracts.MfaMethodPasskey:
			out = append(out, hubv1.MfaMethod_MFA_METHOD_PASSKEY)
		case contracts.MfaMethodRecoveryCode:
			out = append(out, hubv1.MfaMethod_MFA_METHOD_RECOVERY_CODE)
		}
	}
	return out
}

func toProtoPasskeyInfo(pk contracts.PasskeySummary) *hubv1.PasskeyInfo {
	return &hubv1.PasskeyInfo{
		PasskeyId:    pk.ID,
		Label:        pk.Label,
		CreatedAtMs:  pk.CreatedAtMs,
		LastUsedAtMs: pk.LastUsedAtMs,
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

func toProtoDirectEndpoints(src []contracts.DirectEndpointHint) []*hubv1.DirectEndpointHint {
	if len(src) == 0 {
		return nil
	}
	out := make([]*hubv1.DirectEndpointHint, 0, len(src))
	for _, ep := range src {
		out = append(out, &hubv1.DirectEndpointHint{
			Kind: ep.Kind,
			Addr: ep.Addr,
		})
	}
	return out
}

// ==============================
// DaemonPairingRPCHandler 与 OAuthRPCHandler 方法实现
// ==============================

// CreateDaemonPairingLink 创建短期一次性节点临时配对码（plaintext_code 仅本次返回一次）。
func (h *DaemonPairingRPCHandler) CreateDaemonPairingLink(
	ctx context.Context,
	req *connect.Request[hubv1.CreateDaemonPairingLinkRequest],
) (*connect.Response[hubv1.CreateDaemonPairingLinkResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
	}
	created, err := h.svc.CreateDaemonPairingLink(ctx, claims.UserID, req.Msg.GetLabel(), req.Msg.GetTtlSec())
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.CreateDaemonPairingLinkResponse{
		Link:          toProtoDaemonPairingLinkInfo(created.Link),
		PlaintextCode: created.PlaintextCode,
	}), nil
}

// ListDaemonPairingLinks 列出当前账号名下全部节点临时配对链接记录。
func (h *DaemonPairingRPCHandler) ListDaemonPairingLinks(
	ctx context.Context,
	_ *connect.Request[hubv1.ListDaemonPairingLinksRequest],
) (*connect.Response[hubv1.ListDaemonPairingLinksResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
	}
	links, err := h.svc.ListDaemonPairingLinks(ctx, claims.UserID)
	if err != nil {
		return nil, mapDomainError(err)
	}
	out := make([]*hubv1.DaemonPairingLinkInfo, 0, len(links))
	for _, item := range links {
		out = append(out, toProtoDaemonPairingLinkInfo(item))
	}
	return connect.NewResponse(&hubv1.ListDaemonPairingLinksResponse{Links: out}), nil
}

// RevokeDaemonPairingLink 主动吊销尚未被兑换的一次性节点临时配对码。
func (h *DaemonPairingRPCHandler) RevokeDaemonPairingLink(
	ctx context.Context,
	req *connect.Request[hubv1.RevokeDaemonPairingLinkRequest],
) (*connect.Response[hubv1.RevokeDaemonPairingLinkResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
	}
	if err := h.svc.RevokeDaemonPairingLink(ctx, claims.UserID, req.Msg.GetLinkId()); err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.RevokeDaemonPairingLinkResponse{}), nil
}

// ExchangeDaemonPairingKey 免前置登录原子核销节点临时码，签发并返回唯一长期 vhub_ 节点令牌。
func (h *DaemonPairingRPCHandler) ExchangeDaemonPairingKey(
	ctx context.Context,
	req *connect.Request[hubv1.ExchangeDaemonPairingKeyRequest],
) (*connect.Response[hubv1.ExchangeDaemonPairingKeyResponse], error) {
	res, err := h.svc.ExchangeDaemonPairingKey(
		ctx,
		req.Msg.GetPairingCode(),
		req.Msg.GetDaemonId(),
		req.Msg.GetHostname(),
		req.Msg.GetOsArch(),
		req.Msg.GetLabel(),
	)
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.ExchangeDaemonPairingKeyResponse{
		RelayToken: res.RelayToken,
		Token:      toProtoRelayTokenInfo(res.Token),
		HubVersion: res.HubVersion,
		Username:   res.Username,
	}), nil
}

// CreateOAuthAuthorizationCode 为已登录 Hub Web 管理端签发一次性 OAuth2 PKCE 授权码与安全回调地址。
func (h *OAuthRPCHandler) CreateOAuthAuthorizationCode(
	ctx context.Context,
	req *connect.Request[hubv1.CreateOAuthAuthorizationCodeRequest],
) (*connect.Response[hubv1.CreateOAuthAuthorizationCodeResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
	}
	created, err := h.svc.CreateOAuthAuthorizationCode(
		ctx,
		claims.UserID,
		req.Msg.GetClientId(),
		req.Msg.GetRedirectUri(),
		req.Msg.GetCodeChallenge(),
		req.Msg.GetCodeChallengeMethod(),
		req.Msg.GetState(),
		req.Msg.GetScope(),
		req.Msg.GetDeviceName(),
	)
	if err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.CreateOAuthAuthorizationCodeResponse{
		Code:        created.Code,
		RedirectTo:  created.RedirectTo,
		ExpiresAtMs: created.ExpiresAtMs,
	}), nil
}

// ListOAuthGrants 列出当前账号名下全部已授权控制端设备记录。
func (h *OAuthRPCHandler) ListOAuthGrants(
	ctx context.Context,
	_ *connect.Request[hubv1.ListOAuthGrantsRequest],
) (*connect.Response[hubv1.ListOAuthGrantsResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
	}
	grants, err := h.svc.ListOAuthGrants(ctx, claims.UserID)
	if err != nil {
		return nil, mapDomainError(err)
	}
	out := make([]*hubv1.OAuthGrantInfo, 0, len(grants))
	for _, item := range grants {
		out = append(out, toProtoOAuthGrantInfo(item))
	}
	return connect.NewResponse(&hubv1.ListOAuthGrantsResponse{Grants: out}), nil
}

// RevokeOAuthGrant 吊销指定控制端的 OAuth2 授权并即时阻断其后续 RPC 与刷新令牌。
func (h *OAuthRPCHandler) RevokeOAuthGrant(
	ctx context.Context,
	req *connect.Request[hubv1.RevokeOAuthGrantRequest],
) (*connect.Response[hubv1.RevokeOAuthGrantResponse], error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
	}
	if err := h.svc.RevokeOAuthGrant(ctx, claims.UserID, req.Msg.GetGrantId()); err != nil {
		return nil, mapDomainError(err)
	}
	return connect.NewResponse(&hubv1.RevokeOAuthGrantResponse{}), nil
}

// ==============================
// 私有新增服务 Protobuf 转换助手
// ==============================

func toProtoDaemonPairingLinkInfo(l contracts.DaemonPairingCode) *hubv1.DaemonPairingLinkInfo {
	return &hubv1.DaemonPairingLinkInfo{
		LinkId:        l.ID,
		Label:         l.Label,
		CodePrefix:    l.CodePrefix,
		CreatedAtMs:   l.CreatedAtMs,
		ExpiresAtMs:   l.ExpiresAtMs,
		ConsumedAtMs:  l.ConsumedAtMs,
		RevokedAtMs:   l.RevokedAtMs,
		IssuedTokenId: l.IssuedTokenID,
	}
}

func toProtoOAuthGrantInfo(g contracts.OAuthGrant) *hubv1.OAuthGrantInfo {
	return &hubv1.OAuthGrantInfo{
		GrantId:      g.ID,
		ClientId:     g.ClientID,
		DeviceName:   g.DeviceName,
		Platform:     g.Platform,
		Scope:        g.Scope,
		CreatedAtMs:  g.CreatedAtMs,
		LastUsedAtMs: g.LastUsedAtMs,
		RevokedAtMs:  g.RevokedAtMs,
	}
}
