// Package directory 实现 VerdorHub 的账号节点目录业务服务，负责将持久化节点目录与
// 内存实时在线态融合为统一节点视图，并提供节点解绑踢下线与中继会话申请协调能力。
//
// 本包仅依赖 Go 标准库与 internal/contracts，严格与底层数据库驱动及 WebSocket 实现解耦。
package directory
