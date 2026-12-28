// Package directory 实现 VerdorHub 的账号节点目录业务服务。
//
// # 工程文档溯源
//
// 本包依据 design/0004 §二.4 与 §三.1、design/0033 与 design/0085 落地，协调持久化节点目录与内存实时在线态，
// 并保证仅依赖 Go 标准库与 internal/contracts（与底层数据库驱动和 WebSocket 实现彻底解耦）。
//
// # 核心职责
//
//   - [Service.ListMyNodes]：以 (user_id, daemon_id) 融合数据库持久化记录与 [contracts.OnlineNodeRegistry]
//     实时在线快照，计算 8 位短指纹（XXXX-XXXX），在线时透传内存态候选直连元数据（离线置空），
//     按「在线优先 + LastSeenAtMs 倒序 + DaemonID 升序」稳定输出；
//   - [Service.RemoveMyNode]：单事务删除节点记录并吊销其独占 vhub_ 令牌，随后立即调用
//     [contracts.RelayControlNotifier.DisconnectNode] 与 DisconnectByTokenID 踢下线节点并切断活跃隧道；
//   - [Service.OpenRelaySession]：参数校验后委派 [contracts.RelaySessionOpener] 申请一次性盲转发会话票据。
package directory
