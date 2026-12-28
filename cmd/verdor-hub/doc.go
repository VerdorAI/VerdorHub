// Command verdor-hub 是幽篁（Verdor）零知识中继（Relay）与极简账号节点中心的单一可执行程序。
//
// 本入口依据 spec/0002、spec/0004、spec/0014、design/0004、design/0033、design/0035 与 design/0085
// 提供纯 Go（CGO_ENABLED=0）单二进制服务端与本地离线运维子命令，绝不引入 verdor.core.v1、
// flynn/noise、hashicorp/yamux 或 CGO SQLite 驱动。
//
// # 支持子命令
//
//   - serve（默认）：启动单端口 HTTP/h2c + WebSocket 零知识中继与内嵌管理控制台服务；
//   - init-owner：在首次部署或唯一账号模式（closed_single_owner）下初始化唯一主账号；
//   - token：离线查看或吊销已兑换的长期 vhub_ 节点令牌（list | revoke；签发统一走网页临时链接兑换）；
//   - node：离线查看或解绑数据库登记的 Daemon 节点目录（list | remove；remove 会在无共享节点引用时级联吊销独占 vhub_ 令牌）；
//   - mfa：宿主机应急巡检或重置账号全部 MFA 因子与刷新令牌（status | reset）；
//   - version：输出构建版本号、Git Commit 与 Go 运行时架构信息。
//
// # 配置与运维约定
//
// 配置加载优先级为：CLI Flag > VERDOR_HUB_* 环境变量 > JSON 配置文件 > 安全默认值（127.0.0.1:8787）。
// 完整容器部署、反代分流与应急止血流程见 runbook/0001。
package main
