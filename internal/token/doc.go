// Package token 实现 VerdorHub 的长期 Relay 中心令牌（vhub_*）查询、SHA-256 核验与即时吊销联动服务。
//
// # 工程文档溯源
//
// 本包依据 design/0004 §二.3、design/0033 v3（长期 vhub_ 令牌统一由 DaemonPairingService 临时配对链接兑换签发，
// 本包负责列表查询、在线鉴权核验与吊销联动）与 spec/0004 落地。
//
// # 安全与零明文边界
//
//   - 持久化层仅存 SHA-256 十六进制哈希与前 13 位脱敏展示前缀（"vhub_" + 8 字符），严禁保存或记录明文；
//   - [Service.VerifyRelayToken] 对格式非法、未命中或已过期令牌统一返回 [contracts.ErrUnauthorized]，
//     对已吊销令牌返回 [contracts.ErrTokenRevoked]，并按节流间隔（默认 60 秒）刷新 last_used_at；
//   - [Service.RevokeRelayToken] 与 [Service.RevokeRelayTokenByID] 先持久化标记吊销时间，
//     再通过 [contracts.RelayControlNotifier.DisconnectByTokenID] 即时向在线控制面发送 revoke_notice 并踢下线。
package token
