<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/VerdorAI/.github/main/profile/assets/verdor-banner-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/VerdorAI/.github/main/profile/assets/verdor-banner-light.png" />
  <img alt="VerdorHub · 幽篁零知识中继" src="https://raw.githubusercontent.com/VerdorAI/.github/main/profile/assets/verdor-banner-light.png" width="100%" />
</picture>

<h1>VerdorHub</h1>

<p>
  <strong>幽篁（Verdor）可选自托管的零知识中继（Relay）与极简账号节点中心</strong><br />
  纯 Go 零 CGO 单二进制 · 1:1 WSS 密文盲转发 · 内建 Web 管理控制台 · OAuth2 PKCE / Passkey / MFA
</p>

<p>
  <strong>简体中文</strong> · <a href="./README.en.md">English</a>
</p>

<p>
  <a href="https://github.com/VerdorAI/VerdorHub/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/VerdorAI/VerdorHub/ci.yml?branch=master&style=flat-square&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/VerdorAI/VerdorHub/releases"><img src="https://img.shields.io/github/v/release/VerdorAI/VerdorHub?include_prereleases&style=flat-square&color=2B5B84" alt="Release" /></a>
  <img src="https://img.shields.io/badge/Go-1.26%20(CGO__ENABLED%3D0)-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26" />
  <a href="https://ghcr.io/verdorai/verdor-hub"><img src="https://img.shields.io/badge/Container-GHCR-3B4252?style=flat-square&logo=docker&logoColor=white" alt="GHCR Image" /></a>
  <a href="https://github.com/VerdorAI/.github/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-4A6B5D?style=flat-square" alt="MIT License" /></a>
</p>

<p>
  <a href="#核心特性">核心特性</a> ·
  <a href="#系统架构">系统架构</a> ·
  <a href="#快速部署">快速部署</a> ·
  <a href="#运维命令行参考">运维 CLI</a> ·
  <a href="#本地开发与门禁校验">本地开发</a> ·
  <a href="#幽篁生态">幽篁生态</a>
</p>

</div>

---

## 简介

**VerdorHub**（二进制名 `verdor-hub`）是 **幽篁（Verdor，`verdor.dev`）** 体系中**按需选配、可完全私有自托管**的零知识中继与账号节点中心。当你希望跨公网 NAT 远程访问家中或实验室的多台 `VerdorDaemon` 主机、而又不想在开发机暴露公网入站端口时，`VerdorHub` 作为单端口轻量中继在客户端与守护进程之间建立 1:1 加密盲转发隧道——**服务端永不解密业务流量，也无法窥探任何代码、对话提示词或模型密钥**。

---

## 核心特性

- **真正零知识与协议解耦红线**：
  - 生产二进制（`./cmd/verdor-hub`）依赖树经 CI 强制门禁，**绝不引入** `verdor.core.v1`、`noise` 或 `yamux`；
  - 数据面 `/bridge/v1/relay/*` 仅执行纯 WebSocket Binary 帧 1:1 盲转发，端到端加密（Noise `NK` + `yamux` + TOFU 公钥钉扎）完全在客户端与 `VerdorDaemon` 之间闭环完成。
- **单二进制与单端口多协议路由器**：
  - 默认监听 `127.0.0.1:8787`，顶层路由原生优先分流 WebSocket 升级与 `h2c` ConnectRPC / gRPC / gRPC-Web；
  - 通过 `//go:embed all:dist` 内建 React 19 + Vite 管理控制台与 OAuth2 授权确认页，无需额外部署静态服务器（同时支持独立 SPA 反代拆分）。
- **默认私有安全基线**：
  - 默认启用 `closed_single_owner`（唯一主账号模式，关闭公开注册）与强制 MFA（`mfa_required=true`，支持 TOTP、Passkey WebAuthn 与 10 格一次性恢复码）；
  - 密码（Argon2id）、Refresh Token 轮换与 `vhub_` 中继令牌一律单向哈希落盘，数据目录强制 `0700`、密钥文件 `0600` 并拒绝符号链接；支持 `OAuth2 PKCE S256` 授权登录与一次性守护配对换取长期令牌。
- **双存储驱动（零配置 SQLite / 扩展 PostgreSQL）**：
  - 默认采用纯 Go **SQLite WAL** 单写者模式，个人与私有团队开箱即用；
  - 可选切换纯 Go **`pgx/v5` PostgreSQL** 面向公网多用户并发场景，统一使用手工版本化 `schema_migrations`。
- **离线应急运维 CLI**：内建 `init-owner`、`token`、`node`、`mfa` 子命令，账号锁死或忘记 MFA 时可直接在宿主机离线重置。

---

## 系统架构

```mermaid
flowchart LR
  Clients["多端客户端<br/>VerdorDesktop / Web SPA / VerdorCLI / VerdorMobile"]
  Daemon["宿主机 VerdorDaemon<br/>(仅出站连接，零公网端口暴露)"]

  subgraph Hub["VerdorHub 单端口服务 (:8787，建议前置 Caddy / Nginx 终结 TLS)"]
    Router["单端口分流路由 (internal/transport)"]
    BlindPipe["数据面 1:1 盲转发<br/>/bridge/v1/relay/*<br/>(纯密文 Binary 帧，零解密)"]
    RPC["控制面 RPC & OAuth2<br/>/verdor.hub.v1.* · /oauth/*<br/>Auth / MFA / Token / Node / Pairing"]
    WebUI["内嵌管理前端 (//go:embed)<br/>控制台 · OAuth2 PKCE 授权"]
    DB["SQLite WAL (默认) / PostgreSQL<br/>Argon2id · 哈希令牌 · 节点目录"]
  end

  Clients -- "OAuth2 / ConnectRPC" --> Router
  Clients -- "WSS (Noise NK + yamux 密文)" --> Router
  Daemon -- "出站 WSS (vhub_ 令牌)" --> Router
  Router --> BlindPipe
  Router --> RPC
  Router --> WebUI
  RPC --> DB
  BlindPipe -. "只配对转发，绝不解密" .-> Daemon
```

详细的包依赖拓扑与安全边界请参阅 [ARCHITECTURE.md](./ARCHITECTURE.md)、[INITDEEP.md](./INITDEEP.md) 及 [部署与运维手册](https://github.com/VerdorAI/VerdorDocument/blob/master/engineering/runbook/0001-hub-deployment-and-operations.md)。

---

## 快速部署

### 方式一：Docker Compose（推荐，默认 SQLite 零配置）

仓库提供生产级 [docker-compose.yml](./docker-compose.yml)（默认只读根文件系统、`cap_drop: ALL`、仅监听回环 `127.0.0.1:8787` 交由反代终结 HTTPS）：

```bash
git clone https://github.com/VerdorAI/VerdorHub.git
cd VerdorHub

# 1. 复制并按需编辑环境变量（可配置首启主账号、WebAuthn 域名与反代受信任 IP）
cp deploy/.env.example .env

# 2. 启动 VerdorHub（默认拉取 ghcr.io/verdorai/verdor-hub:latest）
docker compose up -d

# 3. 检查健康状态
curl -fsS http://127.0.0.1:8787/healthz
```

**PostgreSQL 多用户模式：**

```bash
docker compose --profile postgres up -d verdor-hub-postgres postgres
```

> 反向代理样例（含 WebSocket 升级与 HTTPS 配置）位于 [`deploy/caddy/`](./deploy/caddy/) 与 [`deploy/nginx/`](./deploy/nginx/)。在反代后部署时请务必配置 `VERDOR_HUB_TRUSTED_PROXIES`（默认 `127.0.0.1/32,::1/128`），避免限流器误判来源 IP；启用 Passkey 需在 HTTPS 下配置 `VERDOR_HUB_WEBAUTHN_RP_ID` 与 `VERDOR_HUB_WEBAUTHN_RP_ORIGINS`。

### 方式二：一键安装原生二进制

**macOS / Linux：**

```bash
curl -fsSL https://verdor.dev/install.sh | VERDOR_APP=hub bash
verdor-hub init-owner
verdor-hub serve
```

**Windows (PowerShell)：**

```powershell
$env:VERDOR_APP="hub"; irm https://verdor.dev/install.ps1 | iex
```

---

## 运维命令行参考

配置优先级：`CLI Flag > VERDOR_HUB_* 环境变量 > config.json > 安全默认值`。

| 命令 | 说明 |
| --- | --- |
| `verdor-hub serve [--config <file>] [--data-dir <dir>] [--listen 127.0.0.1:8787]` | 启动单端口 RPC、管理控制台与零知识中继服务（默认子命令） |
| `verdor-hub init-owner [--data-dir <dir>]` | 初始化唯一主账号 |
| `verdor-hub token <list\|revoke>` | 查看或即时吊销指定用户的 `vhub_` 中继中心令牌 |
| `verdor-hub node <list\|remove>` | 查看或强制解绑已登记的 `VerdorDaemon` 节点 |
| `verdor-hub mfa <status\|reset>` | 宿主机本地应急查询或重置账号 MFA 因子（离线生效） |
| `verdor-hub version` | 输出版本、提交哈希与 Go 运行时信息 |

---

## 目录结构

```text
VerdorHub/
├── cmd/verdor-hub/        # CLI 入口（serve / init-owner / token / node / mfa / version）
├── proto/verdor/hub/v1/   # hub.proto 唯一控制面协议源（buf v2）
├── gen/verdor/hub/v1/     # buf generate 自动生成代码（严禁手改）
├── web/                   # React 19 + Vite 管理控制台与 OAuth2 PKCE 前端源码
├── internal/
│   ├── app/               # bamboo-base/application/v2 装配与优雅关机
│   ├── transport/         # 单端口 WSS 优先分流、h2c ConnectRPC、OAuth2 HTTP、JWT 与限流
│   ├── relay/             # DaemonControlHub、TicketBroker 与 BlindPipe 密文管道
│   ├── auth/              # 注册模式、Argon2id、JWT、Passkey/TOTP MFA 与 Refresh 轮换
│   ├── token/             # vhub_ 中继令牌签发、SHA-256 核验与吊销联动
│   ├── directory/         # 节点目录融合、解绑踢下线与隧道协调
│   ├── storage/           # SQLite / PostgreSQL 双驱动与手工版本化迁移
│   ├── webui/             # //go:embed all:dist 嵌入式静态资源与安全头
│   ├── config/            # JSON + VERDOR_HUB_* 配置加载与 0700/0600 守卫
│   └── contracts/         # 纯标准库领域实体、哨兵错误与接口
├── deploy/                # .env / config / Caddy / Nginx 生产部署样例
├── Dockerfile             # 多阶段（Node 22 + Go 1.26 Alpine）零 CGO 非特权镜像
└── docker-compose.yml     # SQLite（默认）与 PostgreSQL profile 编排
```

---

## 本地开发与门禁校验

前置要求：**Go 1.26+**、**Node.js 22+**、**pnpm**（修改协议需安装 **buf**）：

```bash
# 1. 协议检查与代码生成（修改 proto/ 后执行）
(cd proto && buf lint && buf generate)

# 2. 构建内嵌管理控制台（产物输出至 internal/webui/dist）
pnpm --dir web install --frozen-lockfile
pnpm --dir web run typecheck
pnpm --dir web run build

# 3. 纯 Go 零 CGO 编译
CGO_ENABLED=0 go build ./cmd/verdor-hub

# 4. 生产依赖禁区硬校验（严禁出现 core/v1、noise、yamux 或 cgo sqlite）
go list -deps ./cmd/verdor-hub | grep -E 'verdor/core/v1|flynn/noise|hashicorp/yamux|mattn/go-sqlite3' && exit 1 || true

# 5. 静态分析、竞态测试与 GoDoc 检查
go vet ./...
go test -race ./...
go doc ./...
```

---

## 幽篁生态

| 项目 | 说明 |
| --- | --- |
| **[VerdorDaemon](https://github.com/VerdorAI/VerdorDaemon)** | Go 1.26 本地守护进程与多智能体执行内核 |
| **[VerdorDesktop](https://github.com/VerdorAI/VerdorDesktop)** | Electron 45 + React 19 桌面端与纯 Web SPA 工作台 |
| **[VerdorCLI](https://github.com/VerdorAI/VerdorCLI)** | Rust 命令行、REPL 与全屏 TUI 客户端 |
| **[VerdorPlugins](https://github.com/VerdorAI/VerdorPlugins)** | 官方插件市场、参考实现与社区插件注册表 |
| **[VerdorIndex](https://github.com/VerdorAI/VerdorIndex)** | `verdor.dev` 官方门户、安装脚本与五端更新中心 |
| **[VerdorDocument](https://github.com/VerdorAI/VerdorDocument)** | 中央工程文档、架构设计、部署手册与规范 |

---

## 参与贡献、安全与协议

- **依赖治理与开发红线**：修改前请阅读 [AGENTS.md](./AGENTS.md)、[ARCHITECTURE.md](./ARCHITECTURE.md) 与 [VerdorHub 依赖库登记规范](https://github.com/VerdorAI/VerdorDocument/blob/master/engineering/spec/0014-stack-hub-library-registry.md)。
- **贡献与行为准则**：见 [CONTRIBUTING.md](https://github.com/VerdorAI/.github/blob/main/CONTRIBUTING.md) 与 [CODE_OF_CONDUCT.md](https://github.com/VerdorAI/.github/blob/main/CODE_OF_CONDUCT.md)。
- **安全漏洞上报**：请勿公开披露未修复漏洞，详见 [SECURITY.md](https://github.com/VerdorAI/.github/blob/main/SECURITY.md)。
- **开源协议**：本项目遵循 [MIT License](https://github.com/VerdorAI/.github/blob/main/LICENSE)。
