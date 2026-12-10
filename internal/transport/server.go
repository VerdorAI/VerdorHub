package transport

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1/hubv1connect"
	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/relay"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"golang.org/x/time/rate"
)

// ==============================
// 导出单端口 HTTP/h2c + WSS 服务器
// ==============================

// ServerConfig 聚合构造单端口传输层 [Server] 所需的全部业务与安全依赖。
type ServerConfig struct {
	Config        *config.Config                 // 归一化后的全局运行配置
	Signer        contracts.TokenSigner          // HS256 JWT 签发与校验器
	Auth          contracts.AuthService          // 账号认证业务服务
	MFA           contracts.MfaService           // 二次验证（MFA）业务服务
	Tokens        contracts.RelayTokenService    // Relay 中心令牌管理与核验服务
	Directory     contracts.NodeDirectoryService // 节点目录融合与中继会话调度服务
	DaemonPairing contracts.DaemonPairingService // 守护端临时配对链接兑换服务
	OAuth         contracts.OAuthService         // OAuth2 PKCE 授权中心服务
	Users         contracts.UserRepository       // 账号仓储（供 vhub_ 鉴权查核用户启用状态）
	ControlHub    *relay.DaemonControlHub        // 在线 Daemon 控制连接枢纽
	Broker        *relay.TicketBroker            // 一次性票据与盲转发代理
	WebUI         http.Handler                   // 可选：内置纯静态管理前端处理器（处理非 RPC 的 GET/HEAD 请求）
	Logger        *slog.Logger                   // 结构化日志器
	OnListen      func(addr net.Addr)            // TCP 监听绑定成功回调
	DisableH2C    bool                           // 仅在 TLS 启用或特殊测试场景按需关闭 h2c
}

// Server 承载 VerdorHub 的单端口路由分流、HTTP 服务器与优雅停机能力。
type Server struct {
	cfg     ServerConfig // 服务端依赖与监听配置
	handler http.Handler // 已完成 WS/h2c 分流装配的顶层 HTTP 处理器

	mu         sync.Mutex   // 保护 httpServer 与 listener 生命周期状态
	httpServer *http.Server // 底层 HTTP/h2c/TLS 服务器实例
	listener   net.Listener // 绑定后的 TCP 监听器
}

// NewServer 按 design/0004 §三.2 与 design/0033 组装单端口多协议路由器（优先直交 WSS，其余走 h2c + connect-go）。
func NewServer(cfg ServerConfig) *Server {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	cfg.Logger = logger

	var (
		trustedProxies     []string
		corsAllowedOrigins []string
	)
	loginPerMin := config.DefaultLoginRatePerMinute
	loginBurst := config.DefaultLoginBurst
	relayPerSec := config.DefaultRelayRatePerSecond
	relayBurst := config.DefaultRelayBurst
	useTLS := false

	if cfg.Config != nil {
		trustedProxies = cfg.Config.Security.TrustedProxies
		corsAllowedOrigins = cfg.Config.Security.CORSAllowedOrigins
		loginPerMin = cfg.Config.Security.LoginRatePerMinute
		loginBurst = cfg.Config.Security.LoginBurst
		relayPerSec = cfg.Config.Security.RelayRatePerSecond
		relayBurst = cfg.Config.Security.RelayBurst
		useTLS = cfg.Config.Server.TLSCertFile != "" && cfg.Config.Server.TLSKeyFile != ""
	}

	ipExtractor := NewClientIPExtractor(trustedProxies)
	loginLimiter := NewKeyedLimiter(rate.Limit(float64(loginPerMin)/60.0), loginBurst)
	mfaLimiter := NewKeyedLimiter(rate.Limit(float64(loginPerMin)/60.0), loginBurst)
	relayLimiter := NewKeyedLimiter(rate.Limit(float64(relayPerSec)), relayBurst)

	var relayVerifier contracts.RelayTokenVerifier
	if v, ok := cfg.Tokens.(contracts.RelayTokenVerifier); ok {
		relayVerifier = v
	}

	interceptor := NewAuthAndRateLimitInterceptor(InterceptorConfig{
		Signer:        cfg.Signer,
		OAuthVerifier: cfg.OAuth,
		RelayVerifier: relayVerifier,
		Users:         cfg.Users,
		LoginLimiter:  loginLimiter,
		MfaLimiter:    mfaLimiter,
		RelayLimiter:  relayLimiter,
	})
	connectOpts := []connect.HandlerOption{
		connect.WithInterceptors(interceptor),
	}

	// 1. WebSocket 专用原生路由器（绝不经 h2c 包装，保障标准 Upgrade: websocket 握手）。
	wsHandlers := &RelayWSHandlers{
		TokenVerifier: cfg.Tokens,
		ControlHub:    cfg.ControlHub,
		Broker:        cfg.Broker,
		Logger:        logger,
	}
	wsMux := http.NewServeMux()
	wsMux.HandleFunc(contracts.RelayDaemonControlWSPath, wsHandlers.HandleDaemonControl)
	wsMux.HandleFunc(contracts.RelayDaemonDataWSPath, wsHandlers.HandleDaemonData)
	wsMux.HandleFunc(contracts.RelayClientWSPath, wsHandlers.HandleClientData)

	// 2. RPC 与探针路由器（挂载 /healthz 与 verdor.hub.v1.*）。
	rpcMux := http.NewServeMux()
	rpcMux.HandleFunc("GET /healthz", handleHealthz)

	if cfg.Auth != nil {
		path, h := hubv1connect.NewAuthServiceHandler(&AuthRPCHandler{svc: cfg.Auth}, connectOpts...)
		rpcMux.Handle(path, h)
	}
	if cfg.MFA != nil {
		path, h := hubv1connect.NewMfaServiceHandler(&MfaRPCHandler{svc: cfg.MFA}, connectOpts...)
		rpcMux.Handle(path, h)
	}
	if cfg.Tokens != nil {
		path, h := hubv1connect.NewRelayTokenServiceHandler(&RelayTokenRPCHandler{svc: cfg.Tokens}, connectOpts...)
		rpcMux.Handle(path, h)
	}
	if cfg.Directory != nil {
		path, h := hubv1connect.NewNodeDirectoryServiceHandler(&NodeDirectoryRPCHandler{svc: cfg.Directory}, connectOpts...)
		rpcMux.Handle(path, h)
	}
	if cfg.DaemonPairing != nil {
		path, h := hubv1connect.NewDaemonPairingServiceHandler(&DaemonPairingRPCHandler{svc: cfg.DaemonPairing}, connectOpts...)
		rpcMux.Handle(path, h)
	}
	if cfg.OAuth != nil {
		path, h := hubv1connect.NewOAuthServiceHandler(&OAuthRPCHandler{svc: cfg.OAuth}, connectOpts...)
		rpcMux.Handle(path, h)

		oauthHTTP := &OAuthHTTPHandlers{
			Auth:         cfg.Auth,
			OAuth:        cfg.OAuth,
			Signer:       cfg.Signer,
			LoginLimiter: loginLimiter,
		}
		rpcMux.HandleFunc("/oauth/token", oauthHTTP.HandleToken)
		rpcMux.HandleFunc("/oauth/revoke", oauthHTTP.HandleRevoke)
	}
	if cfg.WebUI != nil {
		rpcMux.Handle("/", cfg.WebUI)
	}

	var rpcHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := WithClientIP(r.Context(), ipExtractor.Extract(r))
		rpcMux.ServeHTTP(w, r.WithContext(ctx))
	})
	rpcHandler = NewCORSMiddleware(corsAllowedOrigins, rpcHandler)
	if !useTLS && !cfg.DisableH2C {
		rpcHandler = h2c.NewHandler(rpcHandler, &http2.Server{})
	}

	rootHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/bridge/v1/relay/") {
			wsMux.ServeHTTP(w, r)
			return
		}
		rpcHandler.ServeHTTP(w, r)
	})

	return &Server{
		cfg:     cfg,
		handler: rootHandler,
	}
}

// Handler 返回可直接挂载到 httptest.NewServer 或自定义监听器的顶层 http.Handler。
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Listen 绑定配置指定的 TCP 监听地址，成功后触发 OnListen 回调并准备就绪供 [Server.Serve] 运行。
func (s *Server) Listen() (net.Addr, error) {
	addr := config.DefaultListenAddr
	if s.cfg.Config != nil && s.cfg.Config.Server.ListenAddr != "" {
		addr = s.cfg.Config.Server.ListenAddr
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}

	httpSrv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpServer = httpSrv
	s.mu.Unlock()

	if s.cfg.OnListen != nil {
		s.cfg.OnListen(ln.Addr())
	}
	return ln.Addr(), nil
}

// Serve 在已绑定的监听器上阻塞提供 HTTP/h2c（或原生 TLS）与 WSS 服务，直至收到优雅停机或不可恢复错误。
func (s *Server) Serve() error {
	s.mu.Lock()
	srv := s.httpServer
	ln := s.listener
	s.mu.Unlock()

	if srv == nil || ln == nil {
		if _, err := s.Listen(); err != nil {
			return err
		}
		s.mu.Lock()
		srv = s.httpServer
		ln = s.listener
		s.mu.Unlock()
	}

	var err error
	if s.cfg.Config != nil && s.cfg.Config.Server.TLSCertFile != "" && s.cfg.Config.Server.TLSKeyFile != "" {
		err = srv.ServeTLS(ln, s.cfg.Config.Server.TLSCertFile, s.cfg.Config.Server.TLSKeyFile)
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown 按给定上下文预算优雅停止 HTTP 服务器监听与在途请求。
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.httpServer
	ln := s.listener
	s.mu.Unlock()

	if srv != nil {
		return srv.Shutdown(ctx)
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// ==============================
// 私有健康探针处理器
// ==============================

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}
