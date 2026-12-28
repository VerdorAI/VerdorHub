package auth

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 WebAuthn Passkey 提供器与结果类型
// ==============================

// WebAuthn 挑战存储有效期与容量上限常量（依据 design/0033 与 spec/0014）。
const (
	DefaultPasskeyChallengeTTL = 3 * time.Minute // 单个 WebAuthn 挑战有效期
	maxPasskeyChallenges       = 4096            // 内存待决挑战最大条数上限
)

type passkeyChallengeKind uint8

const (
	challengeKindRegister passkeyChallengeKind = iota + 1 // Passkey 注册挑战类型
	challengeKindLogin                                    // Passkey 登录断言挑战类型
)

type passkeyChallengeEntry struct {
	userID    string               // 发起挑战的账号 ID
	kind      passkeyChallengeKind // 挑战用途（注册 / 登录）
	session   webauthn.SessionData // go-webauthn 序列化会话挑战数据
	expiresAt time.Time            // 挑战过期时间
}

// VerifiedPasskeyAssertion 封装 WebAuthn 登录断言验签通过后的凭据更新信息。
type VerifiedPasskeyAssertion struct {
	PasskeyID   string // 命中的数据库 Passkey 记录 UUID
	SignCount   uint32 // 验签后的最新单调签名计数器
	BackupState bool   // 最新的云端同步备份状态（BS 标志）
}

// PasskeyProvider 封装基于 go-webauthn/webauthn 的 Passkey 注册/登录验签与有界内存挑战库。
type PasskeyProvider struct {
	enabled      bool               // 服务端是否已配置有效的 RP ID 并启用 Passkey
	rpID         string             // WebAuthn Relying Party ID
	rpName       string             // WebAuthn Relying Party 展示名称
	wa           *webauthn.WebAuthn // 底层 go-webauthn 验证实例
	challengeTTL time.Duration      // 挑战有效期
	now          func() time.Time   // 当前时钟函数

	mu         sync.Mutex                       // 保护 challenges 表的互斥锁
	challenges map[string]passkeyChallengeEntry // 按 challenge_id 索引的一次性内存挑战库
}

// NewPasskeyProvider 依据 WebAuthn 配置构造 Passkey 提供器。
//
// 当 cfg.RPID 为空时返回已停用的安全空实现（Enabled() == false），所有操作返回 [contracts.ErrPasskeyUnavailable]。
func NewPasskeyProvider(cfg config.WebAuthnConfig) (*PasskeyProvider, error) {
	rpID := strings.TrimSpace(cfg.RPID)
	rpName := strings.TrimSpace(cfg.RPName)
	if rpName == "" {
		rpName = config.DefaultWebAuthnRPName
	}
	if rpID == "" {
		return &PasskeyProvider{
			enabled:      false,
			rpName:       rpName,
			challengeTTL: DefaultPasskeyChallengeTTL,
			now:          time.Now,
			challenges:   make(map[string]passkeyChallengeEntry),
		}, nil
	}

	origins := cfg.RPOrigins
	if len(origins) == 0 {
		origins = []string{"https://" + rpID}
	}

	waCfg := &webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpName,
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationPreferred,
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    DefaultPasskeyChallengeTTL,
				TimeoutUVD: DefaultPasskeyChallengeTTL,
			},
			Registration: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    DefaultPasskeyChallengeTTL,
				TimeoutUVD: DefaultPasskeyChallengeTTL,
			},
		},
	}
	wa, err := webauthn.New(waCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: init webauthn provider: %v", contracts.ErrConfigInvalid, err)
	}

	return &PasskeyProvider{
		enabled:      true,
		rpID:         rpID,
		rpName:       rpName,
		wa:           wa,
		challengeTTL: DefaultPasskeyChallengeTTL,
		now:          time.Now,
		challenges:   make(map[string]passkeyChallengeEntry),
	}, nil
}

// Enabled 返回服务端是否已配置并启用 WebAuthn Passkey 能力。
func (p *PasskeyProvider) Enabled() bool {
	return p != nil && p.enabled && p.wa != nil
}

// RPID 返回已配置的 WebAuthn RP ID；未启用时返回空字符串。
func (p *PasskeyProvider) RPID() string {
	if !p.Enabled() {
		return ""
	}
	return p.rpID
}

// BeginRegister 为指定账号启动 WebAuthn Passkey 注册，返回一次性挑战 ID 与标准 CreationOptions JSON。
func (p *PasskeyProvider) BeginRegister(user contracts.User, existing []contracts.UserPasskey) (contracts.PasskeyChallenge, error) {
	if !p.Enabled() {
		return contracts.PasskeyChallenge{}, contracts.ErrPasskeyUnavailable
	}
	waUser := toWebAuthnUser(user, existing)

	exclusions := make([]protocol.CredentialDescriptor, 0, len(existing))
	for _, pk := range existing {
		exclusions = append(exclusions, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: pk.CredentialID,
			Transport:    toProtocolTransports(pk.Transports),
		})
	}

	opts := []webauthn.RegistrationOption{
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationPreferred,
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		}),
	}
	if len(exclusions) > 0 {
		opts = append(opts, webauthn.WithExclusions(exclusions))
	}

	creation, session, err := p.wa.BeginRegistration(waUser, opts...)
	if err != nil {
		return contracts.PasskeyChallenge{}, fmt.Errorf("begin webauthn registration: %w", err)
	}
	rawJSON, err := json.Marshal(creation)
	if err != nil {
		return contracts.PasskeyChallenge{}, fmt.Errorf("marshal webauthn creation options: %w", err)
	}

	challengeID, err := p.saveChallenge(user.ID, challengeKindRegister, *session)
	if err != nil {
		return contracts.PasskeyChallenge{}, err
	}
	return contracts.PasskeyChallenge{
		ChallengeID: challengeID,
		OptionsJSON: string(rawJSON),
	}, nil
}

// FinishRegister 一次性消费注册挑战、校验 WebAuthn Attestation 响应并返回待落盘的 [contracts.UserPasskey] 凭据核心字段。
func (p *PasskeyProvider) FinishRegister(
	user contracts.User,
	existing []contracts.UserPasskey,
	challengeID string,
	credentialJSON string,
) (contracts.UserPasskey, error) {
	if !p.Enabled() {
		return contracts.UserPasskey{}, contracts.ErrPasskeyUnavailable
	}
	if strings.TrimSpace(challengeID) == "" || strings.TrimSpace(credentialJSON) == "" {
		return contracts.UserPasskey{}, fmt.Errorf("%w: challenge_id and credential_json are required", contracts.ErrInvalidArgument)
	}

	session, ok := p.consumeChallenge(challengeID, user.ID, challengeKindRegister)
	if !ok {
		return contracts.UserPasskey{}, contracts.ErrMfaChallengeExpired
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes([]byte(credentialJSON))
	if err != nil {
		return contracts.UserPasskey{}, contracts.ErrMfaCodeInvalid
	}

	waUser := toWebAuthnUser(user, existing)
	cred, err := p.wa.CreateCredential(waUser, session, parsed)
	if err != nil {
		return contracts.UserPasskey{}, contracts.ErrMfaCodeInvalid
	}

	return contracts.UserPasskey{
		UserID:         user.ID,
		CredentialID:   append([]byte(nil), cred.ID...),
		PublicKey:      append([]byte(nil), cred.PublicKey...),
		AAGUID:         append([]byte(nil), cred.Authenticator.AAGUID...),
		SignCount:      cred.Authenticator.SignCount,
		Transports:     fromProtocolTransports(cred.Transport),
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
	}, nil
}

// BeginLogin 为已绑定至少一把 Passkey 的账号启动 WebAuthn 登录验证，返回一次性挑战 ID 与 RequestOptions JSON。
func (p *PasskeyProvider) BeginLogin(user contracts.User, existing []contracts.UserPasskey) (contracts.PasskeyChallenge, error) {
	if !p.Enabled() {
		return contracts.PasskeyChallenge{}, contracts.ErrPasskeyUnavailable
	}
	if len(existing) == 0 {
		return contracts.PasskeyChallenge{}, fmt.Errorf("%w: user has no registered passkeys", contracts.ErrFailedPrecondition)
	}

	waUser := toWebAuthnUser(user, existing)
	assertion, session, err := p.wa.BeginLogin(
		waUser,
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		return contracts.PasskeyChallenge{}, fmt.Errorf("begin webauthn login: %w", err)
	}
	rawJSON, err := json.Marshal(assertion)
	if err != nil {
		return contracts.PasskeyChallenge{}, fmt.Errorf("marshal webauthn request options: %w", err)
	}

	challengeID, err := p.saveChallenge(user.ID, challengeKindLogin, *session)
	if err != nil {
		return contracts.PasskeyChallenge{}, err
	}
	return contracts.PasskeyChallenge{
		ChallengeID: challengeID,
		OptionsJSON: string(rawJSON),
	}, nil
}

// FinishLogin 一次性消费登录挑战、完整校验 Origin/RP ID/签名与 SignCount 克隆风险。
func (p *PasskeyProvider) FinishLogin(
	user contracts.User,
	existing []contracts.UserPasskey,
	challengeID string,
	credentialJSON string,
) (VerifiedPasskeyAssertion, error) {
	if !p.Enabled() {
		return VerifiedPasskeyAssertion{}, contracts.ErrPasskeyUnavailable
	}
	if strings.TrimSpace(challengeID) == "" || strings.TrimSpace(credentialJSON) == "" {
		return VerifiedPasskeyAssertion{}, fmt.Errorf("%w: challenge_id and credential_json are required", contracts.ErrInvalidArgument)
	}
	if len(existing) == 0 {
		return VerifiedPasskeyAssertion{}, fmt.Errorf("%w: user has no registered passkeys", contracts.ErrFailedPrecondition)
	}

	session, ok := p.consumeChallenge(challengeID, user.ID, challengeKindLogin)
	if !ok {
		return VerifiedPasskeyAssertion{}, contracts.ErrMfaChallengeExpired
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(credentialJSON))
	if err != nil {
		return VerifiedPasskeyAssertion{}, contracts.ErrMfaCodeInvalid
	}

	waUser := toWebAuthnUser(user, existing)
	cred, err := p.wa.ValidateLogin(waUser, session, parsed)
	if err != nil {
		return VerifiedPasskeyAssertion{}, contracts.ErrMfaCodeInvalid
	}
	if cred.Authenticator.CloneWarning {
		return VerifiedPasskeyAssertion{}, contracts.ErrUnauthorized
	}

	var matchedID string
	for _, pk := range existing {
		if bytes.Equal(pk.CredentialID, cred.ID) {
			matchedID = pk.ID
			break
		}
	}
	if matchedID == "" {
		return VerifiedPasskeyAssertion{}, contracts.ErrMfaCodeInvalid
	}

	return VerifiedPasskeyAssertion{
		PasskeyID:   matchedID,
		SignCount:   cred.Authenticator.SignCount,
		BackupState: cred.Flags.BackupState,
	}, nil
}

// ==============================
// 私有一次性挑战库与 WebAuthn User 适配器
// ==============================

func (p *PasskeyProvider) saveChallenge(userID string, kind passkeyChallengeKind, session webauthn.SessionData) (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate passkey challenge id: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(buf)

	now := p.now().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()

	p.gcLocked(now)
	p.challenges[id] = passkeyChallengeEntry{
		userID:    userID,
		kind:      kind,
		session:   session,
		expiresAt: now.Add(p.challengeTTL),
	}
	return id, nil
}

func (p *PasskeyProvider) consumeChallenge(challengeID, userID string, kind passkeyChallengeKind) (webauthn.SessionData, bool) {
	now := p.now().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()

	entry, ok := p.challenges[challengeID]
	if !ok {
		return webauthn.SessionData{}, false
	}
	// 无论是否过期或匹配，消费请求即刻删除，确保挑战绝对一次性。
	delete(p.challenges, challengeID)

	if entry.userID != userID || entry.kind != kind || now.After(entry.expiresAt) {
		return webauthn.SessionData{}, false
	}
	return entry.session, true
}

func (p *PasskeyProvider) gcLocked(now time.Time) {
	for id, entry := range p.challenges {
		if now.After(entry.expiresAt) {
			delete(p.challenges, id)
		}
	}
	if len(p.challenges) < maxPasskeyChallenges {
		return
	}
	type item struct {
		id        string
		expiresAt time.Time
	}
	items := make([]item, 0, len(p.challenges))
	for id, entry := range p.challenges {
		items = append(items, item{id: id, expiresAt: entry.expiresAt})
	}
	slices.SortFunc(items, func(a, b item) int {
		return cmp.Compare(a.expiresAt.UnixNano(), b.expiresAt.UnixNano())
	})
	evict := len(items) - maxPasskeyChallenges/2
	for i := 0; i < evict; i++ {
		delete(p.challenges, items[i].id)
	}
}

type webAuthnUserAdapter struct {
	id          []byte                // 账号唯一标识的字节序列（WebAuthn user.id）
	username    string                // 归一化账号名（同时用于 WebAuthn name 与 displayName）
	credentials []webauthn.Credential // 该账号已绑定的 WebAuthn 公钥凭据列表
}

var _ webauthn.User = (*webAuthnUserAdapter)(nil)

// WebAuthnID 实现 [webauthn.User]，返回该账号的不可变字节标识。
func (u *webAuthnUserAdapter) WebAuthnID() []byte { return u.id }

// WebAuthnName 实现 [webauthn.User]，返回该账号的唯一登录名。
func (u *webAuthnUserAdapter) WebAuthnName() string { return u.username }

// WebAuthnDisplayName 实现 [webauthn.User]，返回认证器弹窗展示的账号名称。
func (u *webAuthnUserAdapter) WebAuthnDisplayName() string { return u.username }

// WebAuthnCredentials 实现 [webauthn.User]，返回该账号当前已登记的全部 Passkey 凭据。
func (u *webAuthnUserAdapter) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func toWebAuthnUser(user contracts.User, passkeys []contracts.UserPasskey) *webAuthnUserAdapter {
	creds := make([]webauthn.Credential, 0, len(passkeys))
	for _, pk := range passkeys {
		creds = append(creds, webauthn.Credential{
			ID:        pk.CredentialID,
			PublicKey: pk.PublicKey,
			Transport: toProtocolTransports(pk.Transports),
			Flags: webauthn.CredentialFlags{
				BackupEligible: pk.BackupEligible,
				BackupState:    pk.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    pk.AAGUID,
				SignCount: pk.SignCount,
			},
		})
	}
	return &webAuthnUserAdapter{
		id:          []byte(user.ID),
		username:    user.Username,
		credentials: creds,
	}
}

func toProtocolTransports(raw []string) []protocol.AuthenticatorTransport {
	if len(raw) == 0 {
		return nil
	}
	out := make([]protocol.AuthenticatorTransport, 0, len(raw))
	for _, t := range raw {
		if trimmed := strings.TrimSpace(t); trimmed != "" {
			out = append(out, protocol.AuthenticatorTransport(trimmed))
		}
	}
	return out
}

func fromProtocolTransports(transports []protocol.AuthenticatorTransport) []string {
	if len(transports) == 0 {
		return nil
	}
	out := make([]string, 0, len(transports))
	for _, t := range transports {
		if s := strings.TrimSpace(string(t)); s != "" {
			out = append(out, s)
		}
	}
	return out
}
