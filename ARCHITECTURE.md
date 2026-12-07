# VerdorHub 架构总览

`VerdorHub` 是幽篁（Verdor）体系按需选配的零知识中继与极简账号节点中心，采用单一可执行二进制（`verdor-hub`）与单端口 HTTP/h2c + WebSocket 服务形态。

## 分层依赖有向图

```mermaid
flowchart TB
  CMD["cmd/verdor-hub<br/>(标准库 CLI 子命令分发)"]
  APP["internal/app<br/>(bamboo-base/application/v2 装配与优雅关机)"]
  WEBUI["internal/webui<br/>(//go:embed all:dist 嵌入式纯管理前端)"]
  TRANS["internal/transport<br/>(单端口 WSS 优先分流 + h2c connect-go + WebUI + JWT/限流)"]
  AUTH["internal/auth<br/>(注册策略 · Argon2id · JWT · Refresh 轮换)"]
  TOKEN["internal/token<br/>(vhub_ 令牌签发 · SHA-256 核验 · 即时吊销)"]
  DIR["internal/directory<br/>(节点目录融合 · 解绑踢下线 · OpenRelaySession)"]
  RELAY["internal/relay<br/>(ControlHub · conn_gen · TicketBroker · BlindPipe)"]
  STORE["internal/storage<br/>(bamboo-base database/v2 · SQLite/Postgres 双驱动)"]
  CFG["internal/config<br/>(config.json + VERDOR_HUB_* · 0700/0600 守卫)"]
  GEN["gen/verdor/hub/v1<br/>(buf 自动生成 · 严禁手改)"]
  CONTRACTS["internal/contracts<br/>(纯标准库领域实体、哨兵错误与接口)"]

  CMD --> APP
  CMD --> CFG
  CMD --> STORE
  CMD --> AUTH
  CMD --> TOKEN
  APP --> CFG
  APP --> STORE
  APP --> AUTH
  APP --> TOKEN
  APP --> DIR
  APP --> RELAY
  APP --> WEBUI
  APP --> TRANS
  TRANS --> GEN
  TRANS --> CONTRACTS
  TRANS --> RELAY
  AUTH --> CONTRACTS
  TOKEN --> CONTRACTS
  DIR --> CONTRACTS
  RELAY --> CONTRACTS
  STORE --> CONTRACTS
  CFG --> CONTRACTS
```

## 跨层硬边界

1. **`internal/contracts` 纯洁性**：仅允许导入 Go 标准库，严禁导入任何第三方包或 `internal/*`。
2. **中继核心与数据库解耦**：`internal/relay` 仅依赖 `internal/contracts`、`github.com/coder/websocket`、`github.com/google/uuid` 与 Go 标准库，不直接持有 `*gorm.DB` 或 SQL 句柄；在线节点落盘通过 `contracts.NodeRepository` 抽象接口回调。
3. **单端口多协议分流**：`internal/transport` 顶层路由器**优先将 `/bridge/v1/relay/*` 直交原生 `net/http` WebSocket 处理器**，避免 `h2c` 明文 HTTP/2 包装干扰 WebSocket `Upgrade`；其余 `/healthz` 与 `/verdor.hub.v1.*` 走 `h2c`（支持 HTTP/2 gRPC、Connect 与 gRPC-Web）。
4. **生产依赖禁区**：`go list -deps ./cmd/verdor-hub` 严禁出现 `verdor/core/v1`、`github.com/flynn/noise`、`github.com/hashicorp/yamux` 与 `github.com/mattn/go-sqlite3`。`flynn/noise` 与 `hashicorp/yamux` 仅限 `internal/relay/e2ee_integration_test.go` 验证零知识端到端穿透。
