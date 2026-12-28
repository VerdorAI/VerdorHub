// Package transport 实现 VerdorHub 的单端口 HTTP/h2c + WebSocket 传输接入层。
//
// # 工程文档溯源
//
// 本包依据 design/0001、design/0004 §三.2、design/0033 §三.2、design/0080、design/0085、
// spec/0002、spec/0014 与 runbook/0001 §3–§5 落地，承担单端口多协议分流、四态 JWT 与 vhub_ 权限隔离、
// CORS 精确白名单校验（含 X-Verdor-Locale 语言协商头放行）、客户端 IP 提取及令牌桶防爆破限流。
//
// # 单端口多协议路由分流
//
// [NewServer] 构造的顶层路由器严格分离两条链路：
//
//   - /bridge/v1/relay/*：绕过 h2c 明文 HTTP/2 包装，直交原生 net/http WebSocket 处理器
//     （[RelayWSHandlers]），保障 Upgrade: websocket 握手在直连与反向代理下均正常完成；
//   - 其余路径：经 CORS 中间件（[NewCORSMiddleware]）与可选 h2c（非 TLS 且未显式禁用时）分发至
//     /healthz、/verdor.hub.v1.*（connect-go 同时承载 gRPC、Connect 与 gRPC-Web）、
//     /oauth/token 与 /oauth/revoke（[OAuthHTTPHandlers]），以及根路径内嵌 WebUI。
//
// # 鉴权与作用域硬隔离
//
// [NewAuthAndRateLimitInterceptor] 对非公开 RPC 强制执行凭证校验与权限收口：
//
//   - Bearer vhub_* 长期节点令牌与 scope=oauth 控制端令牌仅放行 NodeDirectoryService.ListMyNodes
//     与 OpenRelaySession（其中 scope=oauth 实时校验 oauth_grant 未吊销）；
//   - scope=mfa_enroll 与 scope=mfa_verify 受限票据仅放行各自 MFA 过程 RPC，严禁调用 RefreshToken；
//   - 领域错误通过内部映射统一转换为标准 Connect/gRPC 错误码（或 RFC 6749 OAuth2 错误响应）。
package transport
