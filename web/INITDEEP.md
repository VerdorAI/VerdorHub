<!-- init-deep:synced@fb4d0e4 -->

# web · 知识索引

## 概述

`VerdorHub` 内建的零外部依赖管理控制台与 OAuth2 PKCE 授权前端：基于 React 19 + TypeScript 5.8 + Vite 8 + Tailwind CSS v4，通过 Connect-JSON 协议直接通信同源 Hub 后端，并将构建产物输出至 `../internal/webui/dist` 由 Go 二进制 `//go:embed` 内嵌托管（亦支持独立静态部署）。

## 目录结构

```text
web/
├── index.html                        # SPA 入口页（含 VerdorHub 标题与挂载点）
├── package.json / pnpm-lock.yaml     # pnpm 11 管理，React 19 + lucide-react + uqr
├── tsconfig.json                     # TypeScript 编译配置
├── vite.config.ts                    # 构建输出至 ../internal/webui/dist 并保留 .gitkeep
└── src/
    ├── main.tsx                      # React 19 createRoot 挂载入口
    ├── App.tsx                       # 根路由与状态：登录态恢复、#vhubn_ 片段提取、/oauth/authorize 识别、主题切换
    ├── index.css                     # Tailwind v4 与 light/dark 语义 CSS 变量
    ├── api/
    │   └── hub.ts                    # Connect-JSON RPC 客户端、令牌自动续期、Passkey WebAuthn 封装与中文错误映射
    ├── lib/
    │   └── magicLink.ts              # `verdor://hub/pair` 魔术地址构造与 `verdor://` 协议识别纯辅助
    └── components/
        ├── AuthScreen.tsx            # 登录/注册、强制 MFA 首次绑定（mfa_enroll）与二次验证（mfa_verify）流程
        ├── ConsoleDashboard.tsx      # 控制台三页签：nodes（节点目录/配对链接/vhub_ 令牌/一键客户端唤起）、oauth、security
        ├── OAuthConsentCard.tsx      # /oauth/authorize PKCE S256 授权确认页（兼容 loopback 与 verdor://oauth/callback）
        ├── PairingHashBanner.tsx     # 检测并展示 URL #vhubn_* 一次性节点配对链接横幅（支持一键桌面端唤起与复制兜底）
        └── QrMatrixSvg.tsx           # 基于 uqr 的 TOTP 二维码纯 SVG 渲染组件
```

## 导航指南

| 任务 | 位置 | 说明 |
| --- | --- | --- |
| 修改后端 RPC 调用或鉴权刷新逻辑 | `src/api/hub.ts` | 使用 `Connect-Protocol-Version: 1` 的 JSON POST |
| 调整登录、注册、TOTP/Passkey/恢复码流转 | `src/components/AuthScreen.tsx` | 区分 `credentials` / `mfa_verify` / `mfa_enroll` / `recovery_codes` |
| 修改节点列表、配对链接签发与一键轮换 | `src/components/ConsoleDashboard.tsx` | 覆盖 `nodes` / `oauth` / `security` 三个页签 |
| 调整桌面端/CLI/移动端 OAuth2 授权确认 | `src/components/OAuthConsentCard.tsx` | 校验 `response_type=code`、`client_id` 与 `code_challenge_method=S256` |
| 修改一次性配对链接 `#vhubn_` 提取与魔术地址唤起策略 | `src/App.tsx`、`src/lib/magicLink.ts`、`src/components/PairingHashBanner.tsx` | 提取后立即 `history.replaceState` 抹除地址栏片段；点击按需拼装 `verdor://hub/pair` 且保留复制兜底 |
| 修改构建输出目录或本地开发代理 | `vite.config.ts` | 输出至 `../internal/webui/dist`；本地代理 `/verdor.hub.v1.` 与 `/healthz` |

## 约定

- **Connect-JSON 轻量直调**：`src/api/hub.ts` 直接以 `fetch('/<Service>/<Method>', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Connect-Protocol-Version': '1' } })` 调用 `verdor.hub.v1.*`，不引入厚重 gRPC-Web 浏览器生成运行时，字段名遵循 Protobuf JSON 小驼峰约定。
- **令牌内存 + `sessionStorage` 隔离**：Access Token 仅驻留内存变量（`accessTokenMem`），Refresh Token 与脱敏用户信息存 `sessionStorage`（`verdor_hub_admin_refresh` / `verdor_hub_admin_user`），关闭标签页自动清理。
- **敏感 Hash 片段即读即抹**：`App.tsx` 在初始化时读取 `#vhubn_...` 后立即通过 `window.history.replaceState` 从地址栏清除，避免在浏览器历史或 Referrer 中残留临时配对密钥。
- **构建产物内嵌联动**：`vite.config.ts` 将打包产物直接写入 `../internal/webui/dist`（`emptyOutDir: true`）并由自定义插件补写 `.gitkeep`，确保 `go:embed all:dist` 在源码态与完整构建态均可通过编译。
- **包管理器锁定**：严格使用 `pnpm`（`pnpm-lock.yaml`），CI 固定 `pnpm install --frozen-lockfile`。

## 反模式

- **在 `vite.config.ts` 改动 `outDir` 或删除 `.gitkeep` 保护插件**：会导致 `internal/webui/embed.go` 的 `//go:embed all:dist` 找不到目录而编译失败。
- **将 `verdor-hub` 长期 Access Token 写入 `localStorage`**：后台管理员令牌拥有 `scope=full` 全权管理能力，严禁突破当前内存 + `sessionStorage` 会话边界。
- **在本地 Vite dev 调试 OAuth2 回调时忽略代理路径**：`vite.config.ts` 目前只代理 `/verdor.hub.v1.` 与 `/healthz`；若本地直调 `/oauth/token` 等 HTTP 端点需确认经过同一后端端口或补充代理规则。

## 调试路径

1. **前端类型或构建异常**：在 `web/` 下执行 `pnpm run typecheck && pnpm run build`，确认输出目录 `../internal/webui/dist/index.html` 生成成功。
2. **Go 二进制访问 `/` 仅显示降级页**：说明编译 Go 前未构建 `web/`（触发了 `internal/webui/fallback.html`），重新执行 `pnpm --dir web run build` 后再重新 `go build ./cmd/verdor-hub`。
3. **Passkey 按钮不可用**：检查 `ServerPolicy.passkeyEnabled`（需后端配置 `VERDOR_HUB_WEBAUTHN_RP_ID` 与 `RPOrigins`）以及浏览器当前是否为 HTTPS 或 `localhost` 安全上下文。

## 引用

- [项目根索引](../INITDEEP.md) — 全仓目录、CLI 与部署说明
- [后端核心索引](../internal/INITDEEP.md) — `internal/webui` 托管策略与 `internal/transport` 路由细节
- [嵌入式静态托管](../internal/webui/embed.go) — Go 端 `//go:embed` 路由与安全响应头实现
