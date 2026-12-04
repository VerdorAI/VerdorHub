# VerdorHub

幽篁（Verdor）的零知识中继（Relay）与极简账号节点中心（Go 1.26 单二进制 `verdor-hub`），提供 `verdor.hub.v1` 控制面 RPC（`connect-go` + `h2c`）与 `/bridge/v1/relay/*` 1:1 WSS 密文盲转发。

## 工作前

- **零知识与协议解耦硬红线**：生产代码（`./cmd/verdor-hub` 可达依赖树）**严禁**导入 `verdor.core.v1`、`github.com/flynn/noise`、`github.com/hashicorp/yamux` 与 `github.com/mattn/go-sqlite3`；数据面 WSS 仅做纯 Binary 帧盲转发，绝不解密或解析载荷。
- **禁止手改生成代码**：`gen/` 全部由 `proto/` 经 `buf generate` 产出，严禁手工编辑；`internal/contracts` 保持纯标准库契约（零第三方依赖）。
- **权限与安全红线**：数据目录 `0700`、敏感配置与 JWT 密钥文件 `0600`、拒绝符号链接；密码（Argon2id）、Refresh Token 与 `vhub_` Relay 令牌一律哈希落盘，日志严禁打印任何明文密钥或票据。
- **双驱动与迁移红线**：SQLite（默认纯 Go WAL 单写者）+ PostgreSQL（可选纯 Go `pgx/v5`）严格走手工版本化 `schema_migrations`，严禁使用 GORM `AutoMigrate`。
- **依赖库治理硬门禁**：须遵守 `../VerdorDocument/engineering/spec/0009-stack-dependency-governance-and-oss-reuse.md` 与 `../VerdorDocument/engineering/spec/0014-stack-hub-library-registry.md`（严禁擅自 `go get` 引入未登记依赖；坚守 `CGO_ENABLED=0` 纯 Go 基线；`go.mod` 含本地 `../../bamboo-service/bamboo-base` `replace`）。
- **常用校验**：`buf lint`（在 `proto/` 下）、`CGO_ENABLED=0 go build ./cmd/verdor-hub`、`go list -deps ./cmd/verdor-hub`、`go vet ./...`、`go test -race ./...`、`go doc ./...`。

## 按需阅读

- 仓级目录、代码地图与修改入口：[项目知识索引](./INITDEEP.md)。
- 模块依赖拓扑与跨层边界：[架构总览](./ARCHITECTURE.md)。
- 权威架构设计：[design/0004](../VerdorDocument/engineering/design/0004-hub-relay-bridge-architecture.md) · 依赖台账：[spec/0014](../VerdorDocument/engineering/spec/0014-stack-hub-library-registry.md)。
