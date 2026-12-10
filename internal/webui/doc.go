// Package webui 负责将 VerdorHub 内建纯管理前端静态产物嵌入单一二进制并提供只读 HTTP 托管路由。
//
// # 工程文档溯源
//
// 本包依据 design/0004 §一、design/0033 v3、spec/0014 §3.5 与 runbook/0001 §3 落地：
// 通过 Go 标准库 //go:embed all:dist 与 net/http 直接嵌入由 web/ 构建的静态管理控制台，
// 不引入任何第三方 Web 框架或 CGO 依赖，且绝不包含 Agent 工作台或 verdor.core.v1 契约。
//
// # 路由与降级行为
//
//   - 仅响应 GET 与 HEAD 请求，显式拒绝 /verdor.* 与 /bridge/* 前缀，避免遮蔽 RPC 或中继错误；
//   - 命中 dist/ 静态文件时按路径设置缓存策略：/assets/* 下发强不可变长缓存，其余文件统一 no-store；
//   - /assets/* 或带扩展名的未知文件缺失时直接返回 404，杜绝 Vite 分片 404 回落 HTML 导致 MIME 报错；
//   - SPA 前端路由（如 / 与 /oauth/authorize）返回 dist/index.html；若仅源码编译而未构建 web/，
//     自动退回内嵌 fallback.html 引导提示页。
//
// # 安全响应头
//
// 所有静态资产与 HTML 响应均注入 X-Content-Type-Options: nosniff、X-Frame-Options: DENY
// 与 Referrer-Policy: no-referrer（配合 URL #vhubn_ 片段防止配对密钥经 Referer 外泄）。
package webui
