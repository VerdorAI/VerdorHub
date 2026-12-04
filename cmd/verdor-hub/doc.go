// Command verdor-hub 是幽篁（Verdor）零知识中继与极简账号节点中心的单一可执行程序。
//
// 支持子命令：
//   - serve（默认）：启动单端口 HTTP/h2c + WebSocket 零知识中继服务；
//   - init-owner：在首次部署或唯一账号模式下初始化主账号；
//   - token：离线签发、列出或吊销 vhub_* Relay 中心令牌；
//   - node：查看或解绑数据库登记的 Daemon 节点目录；
//   - version：输出构建版本与 Go 运行时信息。
package main
