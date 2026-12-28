// Package relay 实现 VerdorHub 的零知识中继内存核心，涵盖冻结的 Daemon 控制流信令编解码、
// 一次性双侧配对票据代理（[TicketBroker]）、1:1 WebSocket 二进制盲转发管线，
// 以及带 conn_gen 代际围栏的在线节点控制枢纽（[DaemonControlHub]）。
//
// # 工程文档溯源与零知识红线
//
// 本包依据 design/0001、design/0004 §二.1 与 §三.4、design/0085、research/0006、spec/0002 与 spec/0014 落地：
//
//   - 生产代码严禁导入 verdor.core.v1、github.com/flynn/noise、github.com/hashicorp/yamux 或数据库驱动（gorm）；
//     仅通过 [contracts.NodeRepository] 回调落盘节点目录；
//   - Noise NK（Curve25519 + ChaCha20-Poly1305）与 yamux 仅限于 e2ee_integration_test.go 集成验证，
//     [TapFunc] 在生产环境必须始终保持 nil。
//
// # 控制通道与代际围栏
//
//   - Daemon 连入 /bridge/v1/relay/daemon/control 后须在 [DefaultRegisterTimeout]（10s）内发送
//     register_control 帧（含 32 字节 Curve25519 公钥及 design/0085 可选候选直连元数据），核验落库后回复 register_ack；
//     在线期间可通过 endpoints_updated 帧增量刷新内存态直连候选元数据（离线即清空，绝不落盘，Hub 不解析亦不验签）；
//   - [DaemonControlHub] 为每个 (user_id, daemon_id) 维护单调递增 conn_gen 围栏，旧连接延迟退出时绝不误标节点离线；
//   - 在 10s 注册窗口内同步将连接登记至 pending 表，封堵令牌吊销的 TOCTOU 窗口。
//
// # 票据状态机与 1:1 盲转发
//
//   - [TicketBroker.IssuePair] 校验单账号并发隧道配额（按 design/0085 默认 [DefaultMaxTunnelsPerAccount] = 32）
//     并签发 30s 一次性双侧票据；
//   - 支持 Client 与 Daemon 任意先后到达，一侧先到后最多等待 [DefaultPairTimeout]（15s），超时以关闭码 4408 断开；
//   - 数据面仅转发 Binary WebSocket 帧（单帧上限 [DefaultMaxFrameBytes] = 4 MiB），遇到 Text 帧立即以
//     StatusUnsupportedData 拒绝；每个方向拆分独立读协程、有界队列（32 帧）与 45s 单帧写超时写协程，
//     配合活跃与背压感知的纯协议层空闲 Ping（默认 20s，零应用字节注入）与尾帧冲刷后 StatusNormalClosure 优雅握手，
//     避免慢接收背压误杀并保障零 goroutine 泄漏。
package relay
