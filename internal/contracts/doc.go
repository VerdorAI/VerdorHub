// Package contracts 定义 VerdorHub 跨模块共享的领域实体、语义哨兵错误、协议常量与抽象服务接口。
//
// # 工程文档溯源与纯洁性边界
//
// 本包依据 design/0004、design/0033、design/0085、spec/0002、spec/0004、spec/0009 与 spec/0014 约束，
// 严格保持纯 Go 标准库依赖（零第三方包、零对其他 internal/* 的导入，且禁止引入 verdor.core.v1），
// 作为 storage、auth、token、directory、relay、transport、config 与 app 之间的唯一稳定契约边界。
//
// # 核心常量与令牌体系
//
//   - 品牌前缀（spec/0004、design/0033）：[RelayTokenPrefix]（"vhub_"）、
//     [DaemonPairingCodePrefix]（"vhubn_"）、[RefreshTokenPrefix]（"vhr_"）、[OAuthAuthCodePrefix]（"vhuba_"）；
//   - 固定 WebSocket 路由（design/0004）：[RelayDaemonControlWSPath]、[RelayDaemonDataWSPath]、[RelayClientWSPath]，
//     以及半开配对超时关闭码 [WSCloseCodePairTimeout]（4408）；
//   - 密码学公钥长度：[Curve25519PubKeyLen]（32 字节），配套 [ValidatePubKey] 与 [FormatPubKeyFingerprint]；
//   - 令牌作用域隔离（design/0033 §三.2）：[TokenScope] 划分为 full、oauth、mfa_verify、mfa_enroll 四态；
//   - 内存态候选直连元数据（design/0085）：[DirectEndpointHint]、[OnlineNodeSnapshot] 与 [NodeView]
//     在零知识边界内不透明透传节点候选直连地址与签名载荷，节点离线即清空且绝不入库。
//
// # 仓储与业务接口
//
// 持久化契约由 [UserRepository]、[RefreshTokenRepository]、[RelayTokenRepository]、[NodeRepository]、
// [MfaRepository]、[DaemonPairingRepository] 与 [OAuthRepository] 组成，最终聚合为 [Store]。
// 上层业务能力通过 [AuthService]、[MfaService]、[RelayTokenService]、[NodeDirectoryService]、
// [DaemonPairingService]、[OAuthService] 与中继抽象 [RelayControlNotifier]、[OnlineNodeRegistry]、
// [RelaySessionOpener] 跨包解耦协作。
//
// # 错误映射语义
//
// 所有跨层领域故障均使用本包定义的哨兵错误（如 [ErrNotFound]、[ErrConflict]、[ErrUnauthorized]、
// [ErrPermissionDenied]、[ErrNodeOffline]、[ErrTunnelQuotaExceeded]、[ErrPairTimeout] 等），
// 由 transport 层统一映射为 Connect/gRPC 状态码或 RFC 6749 OAuth2 错误码。
package contracts
