<!-- init-deep:synced@fb4d0e4 -->

# VerdorHub · 项目知识索引

## 概述

`VerdorHub`（幽篁中继与极简账号节点中心）是 Go 1.26 纯 Go 零 CGO 单二进制后端（`verdor-hub`），通过单端口多协议路由器同时承载 `/bridge/v1/relay/*` 1:1 零知识 WebSocket 盲转发、`verdor.hub.v1.*` Connect/gRPC 控制面 RPC、`/oauth/*` PKCE 授权端点与 `//go:embed` 内建纯管理前端。

## 目录结构

```text
VerdorHub/
├── AGENTS.md                         # 本仓红线与门禁命令
├── ARCHITECTURE.md                   # 模块依赖拓扑与跨层边界
├── INITDEEP.md                       # 本文件
├── go.mod / go.sum                   # go 1.26.0, CGO_ENABLED=0
├── Dockerfile                        # 多阶段（Node 22 pnpm + Go 1.26 alpine）零 CGO 非 root 容器构建
├── docker-compose.yml / docker-compose.build.yml  # SQLite（默认）与 PostgreSQL profile 部署编排
├── .github/workflows/                # CI 门禁（ci.yml）与多架构/二进制发版（release.yml）
├── proto/
│   ├── buf.yaml                      # buf v2 STANDARD lint + FILE breaking
│   ├── buf.gen.yaml                  # protoc-gen-go + protoc-gen-connect-go
│   └── verdor/hub/v1/hub.proto       # 唯一对外 RPC 契约
├── gen/verdor/hub/v1/                # 自动生成产物（严禁手改）
├── deploy/                           # config / .env / Caddy / Nginx（含独立 SPA 与内嵌模式）部署样例
├── web/                              # 自带纯管理前端源码（Vite + React + Tailwind + Connect JSON）→ 见 web/INITDEEP.md
├── cmd/verdor-hub/                   # CLI 入口（serve / init-owner / token / node / mfa / version）
└── internal/                         # Go 后端核心实现 → 见 internal/INITDEEP.md
    ├── contracts/                    # 纯标准库领域实体、哨兵错误与接口
    ├── config/                       # JSON + VERDOR_HUB_* 配置与 0700/0600 密钥管理
    ├── storage/                      # SQLite（默认）+ PostgreSQL（可选）双驱动与手工版本迁移
    ├── auth/                         # 注册模式、Argon2id、JWT Access、MFA、一次性配对与轮换刷新
    ├── token/                        # vhub_ Relay 中心令牌签发、核验与吊销联动
    ├── directory/                    # 节点目录融合、解绑与 OpenRelaySession 协调
    ├── relay/                        # DaemonControlHub（conn_gen）、TicketBroker（4408）与 BlindPipe
    ├── webui/                        # //go:embed all:dist 嵌入式静态前端与 SPA 安全头路由
    ├── transport/                    # 单端口路由（WSS + h2c connect-go + WebUI）、JWT 拦截器与限流
    └── app/                          # bamboo-base/application/v2 生命周期装配与优雅关机
```

## 导航指南

| 任务 | 位置 | 说明 |
| --- | --- | --- |
| 修改 CLI 子命令或应急运维指令 | [cmd/verdor-hub/main.go](./cmd/verdor-hub/main.go) | 支持 `serve`（默认）、`init-owner`、`token`、`node`、`mfa`、`version` |
| 修改 RPC 协议契约或消息字段 | [proto/verdor/hub/v1/hub.proto](./proto/verdor/hub/v1/hub.proto) | 改后执行 `buf lint && buf generate`，严禁手改 `gen/` |
| 改动后端业务、存储、中继或传输层 | [internal/INITDEEP.md](./internal/INITDEEP.md) | 覆盖 10 个 `internal/*` 子包的导航、符号与边界 |
| 改动管理控制台或 OAuth2 授权页面 | [web/INITDEEP.md](./web/INITDEEP.md) | React 19 + Vite 前端，构建直出 `internal/webui/dist` |
| 调整容器编排或反代模板 | [docker-compose.yml](./docker-compose.yml)、`deploy/` | 支持内嵌 WebUI 与独立 Web SPA 两种反代拓扑 |
| 核对 CI 门禁与发版构建要求 | `.github/workflows/ci.yml`、`.github/workflows/release.yml` | 含 `go.mod` 本地 `replace` 禁入与依赖禁区检查 |

## 代码地图

| 符号 / 端点 | 类型 | 位置 | 作用 |
| --- | --- | --- | --- |
| `run` | 函数 | `cmd/verdor-hub/main.go` | 标准库 CLI 分发器（无参数默认启动 `serve`） |
| `app.New` / `Runtime.Run` | 函数/方法 | `internal/app/app.go` | 装配全模块并托管于 `bamboo-base/application/v2` |
| `transport.NewServer` | 函数 | `internal/transport/server.go` | 单端口按前缀分流 WS 与 `h2c` Connect-Go / `/oauth/*` / WebUI |
| `AuthService` ~ `OAuthService` | Protobuf 服务 | `proto/verdor/hub/v1/hub.proto` | 6 组控制面 RPC：`Auth`、`Mfa`、`RelayToken`、`NodeDirectory`、`DaemonPairing`、`OAuth` |
| `/bridge/v1/relay/{daemon/control,daemon/data,client}` | WebSocket 路由 | `internal/contracts/types.go` | 固定控制面与双侧 1:1 盲转发数据面路径 |
| `/oauth/token`、`/oauth/revoke` | HTTP 端点 | `internal/transport/oauth_http.go` | RFC 6749 PKCE S256 换码/刷新与 RFC 7009 吊销 |

## 约定

- **零知识与协议彻底解耦**：`./cmd/verdor-hub` 可达依赖树严禁出现 `verdor.core.v1`、`github.com/flynn/noise`、`github.com/hashicorp/yamux` 与 `github.com/mattn/go-sqlite3`；数据面只做 Binary 帧盲转发。
- **单二进制优先，构建联动**：完整构建二进制需先执行 `pnpm --dir web run build` 生成 `internal/webui/dist`，再执行 `CGO_ENABLED=0 go build ./cmd/verdor-hub`（未建前端时自动退回 `internal/webui/fallback.html`）。
- **配置优先级与默认安全基线**：`CLI Flag > VERDOR_HUB_* 环境变量 > JSON 配置文件 > 安全默认值`（默认绑定 `127.0.0.1:8787`、数据目录 `~/.verdor/hub` 权限 `0700`、密钥文件 `0600`、关闭公开注册 `closed_single_owner`、强制 MFA `mfa_required=true`）。
- **本地开发 `replace` 提醒**：若 `go.mod` 在联调期存在 `=> ../../bamboo-service/bamboo-base` 本地 `replace`，推送前必须移除（CI `verify` 作业会自动拦截）；独立构建如 `Dockerfile` 亦要求无本地路径依赖。
- **跨层边界遵循架构总览**：调整包间依赖或协议路径前须先核对 [ARCHITECTURE.md](./ARCHITECTURE.md) 与 [AGENTS.md](./AGENTS.md)。

## 反模式

- **手工修改 `gen/verdor/hub/v1/*`**：任何手工改动都会被 `buf generate` 覆盖或与前端/客户端脱节，必须从 `proto/` 单源生成。
- **用 `go run` / 裸 `go build` 直接产出发布包而忽略前端产物**：会导致线上访问根路径只看到简陋降级提示页；发布或容器验证前务必构建 `web/`。
- **在非 TLS 环境下对管理控制台启用 Passkey**：WebAuthn 要求安全上下文（HTTPS 或 `localhost`）且后端须显式配置 `VERDOR_HUB_WEBAUTHN_RP_ID` 与 `VERDOR_HUB_WEBAUTHN_RP_ORIGINS`。
- **忘记 `trusted_proxies` 导致限流误伤**：当 `VerdorHub` 部署在 Caddy / Nginx 后方时，若未配置 `VERDOR_HUB_TRUSTED_PROXIES`（如 `127.0.0.1/32,::1/128`），登录与 MFA 限流器会把反代 IP 当成同一客户端限流。

## 常用命令

```bash
# 1. 协议 Lint 与代码生成
(cd proto && buf lint && buf generate)

# 2. 构建内嵌 Web 管理前端（产物写入 internal/webui/dist）
pnpm --dir web install --frozen-lockfile && pnpm --dir web run typecheck && pnpm --dir web run build

# 3. 纯 Go 零 CGO 编译与生产依赖禁区校验
CGO_ENABLED=0 go build ./cmd/verdor-hub
go list -deps ./cmd/verdor-hub | grep -E 'verdor/core/v1|flynn/noise|hashicorp/yamux|mattn/go-sqlite3' && exit 1 || true

# 4. 静态分析、并发竞态测试与 GoDoc 核查
go vet ./...
CGO_ENABLED=1 go test -race ./...
go doc ./...
```

## 调试路径

1. **Docker / Compose 部署无法连接或 `/healthz` 失败**：先确认挂载卷 `/var/lib/verdor-hub` 对非 root UID `10001` 可写、端口 `8787` 绑定正常，并检查容器内 `wget -q -O /dev/null http://127.0.0.1:8787/healthz`；本地构建可用 [Dockerfile](./Dockerfile) 冒烟。
2. **账号锁死或忘记 MFA**：使用宿主机本地应急 CLI 子命令诊断与重置（直连本地数据库，离线生效）：
   - `verdor-hub mfa status --data-dir <dir> --username <user>`
   - `verdor-hub mfa reset --data-dir <dir> --username <user>`
3. **怀疑旧 `vhub_` 令牌或孤儿节点残留**：使用 `verdor-hub token list --username <user>`、`verdor-hub token revoke --token-id <id>` 与 `verdor-hub node list --username <user>` / `verdor-hub node remove --username <user> --daemon-id <id>` 核查清理。
4. **控制面 / 中继 / 存储细节排障**：分别下钻阅读 [internal/INITDEEP.md](./internal/INITDEEP.md) 与 [web/INITDEEP.md](./web/INITDEEP.md)。

## 引用

- [internal](./internal/INITDEEP.md) — Go 后端核心子包（契约/配置/存储/认证/令牌/目录/中继/传输/装配）
- [web](./web/INITDEEP.md) — 内嵌管理控制台与 OAuth2 PKCE 前端
- [ARCHITECTURE.md](./ARCHITECTURE.md) — 分层依赖有向图与跨层硬边界
- [AGENTS.md](./AGENTS.md) — 本仓开发红线与硬门禁清单
