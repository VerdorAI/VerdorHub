# VerdorHub · 项目知识索引

## 目录结构与修改入口

```text
VerdorHub/
├── AGENTS.md                         # 本仓红线与门禁命令
├── ARCHITECTURE.md                   # 模块依赖拓扑与跨层边界
├── INITDEEP.md                       # 本文件
├── go.mod / go.sum                   # go 1.26.0, CGO_ENABLED=0
├── proto/
│   ├── buf.yaml                      # buf v2 STANDARD lint + FILE breaking
│   ├── buf.gen.yaml                  # protoc-gen-go + protoc-gen-connect-go
│   └── verdor/hub/v1/hub.proto       # 唯一对外 RPC 契约
├── gen/verdor/hub/v1/                # 自动生成产物（严禁手改）
├── web/                              # 自带纯管理前端源码（Vite + React + Tailwind + Connect JSON）
├── cmd/verdor-hub/                   # CLI 入口（serve / init-owner / token / node / mfa / version）
└── internal/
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

## 常用开发与验证命令

```bash
# 1. 协议 Lint 与代码生成
(cd proto && buf lint && buf generate)

# 2. 纯 Go 零 CGO 编译与生产依赖禁区校验
CGO_ENABLED=0 go build ./cmd/verdor-hub
go list -deps ./cmd/verdor-hub | grep -E 'verdor/core/v1|flynn/noise|hashicorp/yamux|mattn/go-sqlite3' && exit 1 || true

# 3. 静态分析、并发竞态测试与 GoDoc 核查
go vet ./...
go test -race ./...
go doc ./...
```
