<!-- init-deep:synced@fb4d0e4 -->

# internal · 知识索引

## 概述

`VerdorHub` 的全部 Go 后端核心实现：涵盖纯标准库领域契约、安全配置与密钥守卫、SQLite/PostgreSQL 双驱动持久化、账号/MFA/OAuth2/节点配对认证、长期 `vhub_` 令牌管理、节点目录融合、零知识中继（ControlHub + TicketBroker + BlindPipe）、嵌入式前端分发与单端口多协议传输层，以及 `bamboo-base/application/v2` 运行时装配。

## 目录结构

```text
internal/
├── contracts/   # 纯标准库领域实体、哨兵错误、常量与跨层接口（严禁第三方依赖）
├── config/      # JSON + VERDOR_HUB_* 配置加载、0700/0600 权限与防符号链接、JWT 密钥生成
├── storage/     # SQLite（默认 WAL）+ PostgreSQL（pgx/v5）双驱动仓储与 v1..v4 手工迁移
├── auth/        # Argon2id、HS256 JWT（四态 scope）、TOTP/Passkey/恢复码、Daemon 配对与 OAuth2 PKCE
├── token/       # vhub_ 中心令牌 SHA-256 核验、last_used 节流刷新与吊销踢下线联动
├── directory/   # 节点持久化目录与内存实时在线态融合、原子解绑与 OpenRelaySession 协调
├── relay/       # DaemonControlHub（conn_gen 围栏）、TicketBroker（4408 超时）与 1:1 BlindPipe
├── webui/       # //go:embed all:dist 嵌入式静态管理前端与 fallback.html 降级路由
├── transport/   # 单端口路由（/bridge/v1/relay/* WSS 优先 + h2c connect-go + /oauth/*）、JWT 拦截与限流
└── app/         # bamboo-base/application/v2 生命周期插件装配、首启主账号引导与优雅关机
```

## 导航指南

| 任务 | 位置 | 说明 |
| --- | --- | --- |
| 新增/修改领域实体、错误或跨层接口 | `contracts/types.go`、`contracts/errors.go`、`contracts/repos.go`、`contracts/services.go` | 保持纯标准库零第三方依赖 |
| 增改配置项或环境变量映射 | `config/config.go`、`config/loader.go`、`config/secret.go` | 优先级：Flag > `VERDOR_HUB_*` > JSON > 默认值 |
| 修改数据库表结构或迁移 | `storage/migrations.go`、`storage/db.go` | 仅可追加 `vN` 迁移并同步 SQLite/Postgres DDL |
| 调整登录、MFA（TOTP/Passkey/恢复码） | `auth/service.go`、`auth/mfa_service.go`、`auth/jwt.go`、`auth/totp.go`、`auth/passkey.go`、`auth/recovery.go` | 四态 scope：`full` / `oauth` / `mfa_verify` / `mfa_enroll` |
| 调整节点一次性配对或 OAuth2 PKCE | `auth/daemon_pairing_service.go`、`auth/oauth_service.go`、`transport/oauth_http.go` | 临时码 `vhubn_` → 长期 `vhub_`；OAuth2 授权码 `vhuba_` |
| 调整 `vhub_` 令牌核验与吊销 | `token/service.go`、`storage/relay_token_repo.go` | 明文仅生成一次，库内只存 SHA-256 十六进制哈希 |
| 调整节点在线列表、解绑或中继调度 | `directory/service.go` | 解绑在单事务内删节点并吊销其独占 `vhub_` 令牌 |
| 修改控制帧协议或数据面盲转发 | `relay/protocol.go`、`relay/control_hub.go`、`relay/ticket_broker.go`、`relay/blind_pipe.go` | 数据面仅放行 Binary 帧，严禁解析/记录密文 |
| 调整单端口路由、鉴权拦截、CORS 或限流 | `transport/server.go`、`transport/auth_interceptor.go`、`transport/ws_handlers.go`、`transport/rpc_handlers.go`、`transport/cors.go`、`transport/ratelimit.go` | `/bridge/v1/relay/*` 必须绕过 `h2c` 直交原生 WS |
| 调整嵌入式前端托管或降级页 | `webui/embed.go`、`webui/fallback.html` | `/assets/*` 缺失直接 404，不回落 HTML |
| 调整模块装配或启停超时 | `app/app.go` | `hubCoreTool` + `hubHTTPWorker` 注册到 `application.New` |

## 代码地图

| 符号 | 类型 | 位置 | 作用 |
| --- | --- | --- | --- |
| `Runtime` / `New` | 结构体/函数 | `app/app.go` | 装配全套业务服务与 `transport.Server`，接入 `bamboo-base` 生命周期 |
| `Config` / `Load` / `LoadOrCreateJWTSecret` | 结构体/函数 | `config/config.go`、`loader.go`、`secret.go` | 配置加载校验与 `0600` 高熵密钥自动落盘 |
| `DBStore` / `Open` / `Migrate` | 结构体/方法 | `storage/db.go`、`migrations.go` | SQLite 单写锁 WAL / Postgres 连接池与 `v1..v4` 迁移 |
| `JWTSigner` | 结构体 | `auth/jwt.go` | HS256 JWT 签发与 `mfa_*` 票据 5 次失败自动作废跟踪 |
| `Service` | 结构体 | `auth/service.go` | 认证、MFA、Daemon 配对与 OAuth2 PKCE 聚合服务 |
| `DaemonControlHub` | 结构体 | `relay/control_hub.go` | 在线 Daemon 常驻控制连接、`conn_gen` 代际围栏与踢下线 |
| `TicketBroker` | 结构体 | `relay/ticket_broker.go` | 32 字节一次性双侧票据签发、账号隧道配额（默认 16）与 `4408` 超时清理 |
| `pipeWebSockets` | 函数 | `relay/blind_pipe.go` | 1:1 Binary WebSocket 双向盲拷贝 + 协议层 Ping 保活 |
| `NewServer` | 函数 | `transport/server.go` | 组装 WS mux、Connect RPC mux、`/oauth/*` 与嵌入式 WebUI |
| `NewAuthAndRateLimitInterceptor` | 函数 | `transport/auth_interceptor.go` | 公开路由放行、IP/账号限流、JWT 四态 scope 与 `vhub_` 白名单隔离 |

## 约定

- **包内分区与中文 GoDoc**：每个子包自带 `doc.go`，源文件以 `// ==============================` 划分导出与私有区域，全部导出符号使用简体中文 GoDoc。
- **契约纯洁性**：`internal/contracts` 只允许导入 Go 标准库；`internal/relay` 不直接接触 `*gorm.DB` 或 SQL，通过 `contracts.NodeRepository` 回调落盘。
- **零知识与传输隔离**：
  - 数据面（`/bridge/v1/relay/daemon/data` 与 `/bridge/v1/relay/client`）仅转发 Binary 帧，遇到 Text 帧立即以 `StatusUnsupportedData` 关闭；`Options.Tap` 生产环境必须为 `nil`。
  - 控制帧（`MaxControlFrameBytes = 64 KiB`）仅处理 JSON 控制信令（`register_control` / `register_ack` / `connect_request` / `ping` / `pong` / `revoke_notice`），`DaemonStaticPubKey` 严格校验 32 字节 Curve25519 公钥。
- **安全权限与哈希落盘**：
  - 数据目录 `0700`、密钥与 SQLite 文件 `0600`，所有关键路径调用 `config.RejectSymlink`。
  - 密码采用 Argon2id；Refresh Token（`vhr_`）、Relay 长期令牌（`vhub_`）、临时配对码（`vhubn_`）、OAuth 授权码（`vhuba_`）均仅存 SHA-256 哈希；TOTP 密钥经 `jwtSecret` 派生密钥加密存储。
- **SQLite 串行写入与迁移**：SQLite 强制单连接（`MaxOpenConns=1`、`WAL`、`foreign_keys=ON`、`busy_timeout=5000`）并通过 `writeMu` 串行写事务；表结构变更严格走 `schema_migrations`，禁止 GORM `AutoMigrate`。
- **令牌作用域硬隔离**：`vhub_` 与 `scope=oauth` 仅可访问 `ListMyNodes` 与 `OpenRelaySession`；`mfa_enroll` 与 `mfa_verify` 各自仅放行对应 MFA 过程 RPC，禁止调用 `RefreshToken`。

## 反模式

- **将 `/bridge/v1/relay/*` 经过 `h2c` 包装**：HTTP/2 明文升级处理器会破坏原生 WebSocket `Upgrade` 握手；务必保持 `transport/server.go` 中前缀直通 `wsMux`。
- **在 `internal/relay` 或 `internal/transport` 引入 `verdor.core.v1` / `flynn/noise` / `hashicorp/yamux`**：生产构建禁止触及端到端加密或内层多路复用（`e2ee_integration_test.go` 仅限测试包验证）。
- **解绑节点时忘记同步吊销关联 `vhub_` 令牌或通知 `pending` 连接**：会造成 10 秒注册窗口内 TOCTOU 或旧令牌自动重连复活；须走 `directory.Service.RemoveMyNode`（单事务 `DeleteNodeAndRevokeToken` + `DisconnectNode` + `DisconnectByTokenID`）。
- **在 SQLite 模式下直接复用并发 `*gorm.DB` 写操作而不经 `withWriteLock`**：易触发 `SQLITE_BUSY`；新增仓储写方法须与 `storage/*.go` 现有锁模式保持一致。

## 调试路径

1. **WebSocket 握手或配对失败（401 / 4408）**：先查 `transport/ws_handlers.go` 的 `Authorization: Bearer vhub_*` 校验或 `?ticket=` 参数，再核对 `relay/ticket_broker.go` 的 `TicketTTL`（30s）与 `PairTimeout`（15s，关闭码 `4408`）。
2. **RPC 报 `permission_denied` / `unauthenticated`**：核对 `transport/auth_interceptor.go` 的 `isPublicProcedure`、`isRelayTokenAllowedProcedure`、`isProcedureAllowedForScope` 与 `auth/jwt.go` 中 `MaxMfaTokenFailures`（5 次作废）。
3. **E2EE 或竞态问题定位**：运行 `CGO_ENABLED=1 go test -race ./internal/relay ./internal/transport ./internal/auth`；`internal/relay/e2ee_integration_test.go` 覆盖完整 Noise NK + yamux 盲穿透闭环。
4. **存储迁移或方言报错**：用 `go test ./internal/storage/...` 校验 `MigrationSQL("sqlite")` 与 `MigrationSQL("postgres")` 生成语句及 `schema_migrations` 幂等性。

## 引用

- [项目根索引](../INITDEEP.md) — 全仓目录、CLI 子命令与部署验证
- [架构总览](../ARCHITECTURE.md) — 分层依赖有向图与跨层硬边界
- [协议契约](../proto/verdor/hub/v1/hub.proto) — 6 个 Connect/gRPC 服务原始定义
- [前端索引](../web/INITDEEP.md) — 内嵌管理控制台与 OAuth2 授权页面源码
