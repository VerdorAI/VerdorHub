// Package auth 实现 VerdorHub 的账号认证、多因子二次验证（MFA）、节点临时配对与自建 OAuth2 + PKCE 授权中心业务。
//
// # 工程文档溯源
//
// 本包依据 design/0004 §二.3、design/0033、design/0047、spec/0004、spec/0014 与 runbook/0001 §5.4 落地，
// 聚合实现 [contracts.AuthService]、[contracts.MfaService]、[contracts.DaemonPairingService]
// 与 [contracts.OAuthService] 四项核心认证服务。
//
// # 账号认证与口令基线
//
//   - 注册策略支持 closed_single_owner（默认唯一主账号模式，禁止外部 Register）与 open；
//   - 密码统一使用 Argon2id（m=65536 KiB、t=3、p=1、keyLen=32、16 字节随机盐，PHC 编码），
//     常量时间比对，并在登录查无用户时执行虚拟 Argon2id 校验以缓解用户名枚举时序侧信道；
//   - 改密成功后即时吊销账号名下全部历史 Refresh Token。
//
// # 四态 JWT 作用域与刷新令牌轮换
//
//   - [JWTSigner] 基于 HS256 签发并严格校验 SigningMethodHMAC 防算法降级，按作用域划分为
//     full（15m）、oauth（绑定 grant_id）、mfa_verify（5m）与 mfa_enroll（10m）；
//   - 受限 MFA 票据在同一 jti 下累计连续验证失败达 [MaxMfaTokenFailures]（5 次）自动作废，
//     验证或绑定通过时通过原子 [JWTSigner.TryConsumeMfaToken] 独占消费后方可签发正式双令牌；
//   - Refresh Token（vhr_*）仅存 SHA-256 哈希，支持单次原子轮换与重放检测整族（family_id）吊销
//     （注：当前 full 与 oauth 刷新令牌均统一采用配置的 refresh_token_ttl_sec，默认 30 天）。
//
// # 多因子认证（MFA）
//
//   - TOTP：遵循 RFC 6238（30s 步长、6 位、±1 步长漂移容错），种子经主密钥 HKDF-SHA256 派生的
//     AES-256-GCM 密钥加密落盘（绑定 user_id 为 AAD），并通过 last_used_step 原子推进防重放；
//   - WebAuthn Passkey：基于 go-webauthn/webauthn 验证 FIDO2 注册与断言（SignCount 克隆检测）；
//     当未配置 webauthn.rp_id 时安全降级停用；
//   - 恢复码：首次启用 MFA 一次性签发 10 组 8 位无混淆（排除 0/O/1/I）高熵恢复码，仅存 SHA-256 哈希。
//
// # 节点临时配对与 OAuth2 PKCE
//
//   - 节点临时配对（design/0033）：签发 10 分钟一次性 vhubn_* 临时码，宿主机免前置登录原子兑换为唯一长期 vhub_* 令牌；
//   - 自建 OAuth2（design/0033）：为纯控制端签发 120 秒一次性 vhuba_* 授权码，强制校验 PKCE S256
//     与白名单 redirect_uri，签发受 oauth_grants 即时吊销约束的 scope=oauth 双令牌。
package auth
