// Package app 基于 bamboo-base-go/application/v2 编排 VerdorHub 的完整运行态生命周期与模块装配。
//
// # 工程文档溯源
//
// 本包依据 design/0004 §二.2 与 §四.5、design/0033、spec/0014 §3.1 与 runbook/0001 落地，
// 仅在应用装配边界使用 bamboo-base-go/application/v2 与 foundation/v2 底座。
//
// # 模块装配与启停顺序
//
//   - [New] 依次完成配置归一化校验、JWT 密钥加载/生成（0600）、TOTP HKDF 加密器与 Passkey 提供器初始化、
//     双驱动存储打开与 v1..v4 迁移、可选 VERDOR_HUB_OWNER_* 首启主账号幂等引导，以及
//     [relay.TicketBroker]、[relay.DaemonControlHub]、[token.Service]、[directory.Service]、
//     [webui.Handler] 与 [transport.Server] 的装配（此时尚未绑定网络端口）；
//   - [Runtime.Run] 将核心资源清理器（hubCoreTool）与单端口 HTTP/WSS 工作协程（hubHTTPWorker）
//     注册至 bamboo-base/application/v2，并在收到 ctx 取消或进程信号时按超时预算有序执行优雅关机。
package app
