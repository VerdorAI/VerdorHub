// Package transport 实现 VerdorHub 的单端口 HTTP/h2c + WebSocket 传输接入层。
//
// 顶层路由严格分离两条路径：
//   - /bridge/v1/relay/*：优先直交原生 net/http WebSocket 处理器，避免 h2c 包装干扰 Upgrade；
//   - /healthz 与 /verdor.hub.v1.*：通过 connect-go 与 h2c 同端口支持 HTTP/2 gRPC、Connect 与 gRPC-Web。
//
// 同时统一承载 JWT 鉴权拦截器、领域错误码映射以及基于令牌桶的 IP/账号限流保护。
package transport
