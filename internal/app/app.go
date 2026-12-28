package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/auth"
	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/directory"
	"github.com/VerdorAI/VerdorHub/internal/relay"
	"github.com/VerdorAI/VerdorHub/internal/storage"
	"github.com/VerdorAI/VerdorHub/internal/token"
	"github.com/VerdorAI/VerdorHub/internal/transport"
	"github.com/VerdorAI/VerdorHub/internal/webui"
	"github.com/bamboo-services/bamboo-base-go/application/v2"
	"github.com/bamboo-services/bamboo-base-go/foundation/v2/apperr"
	"github.com/bamboo-services/bamboo-base-go/foundation/v2/ctxkey"
)

// ==============================
// 导出运行时选项、句柄与生命周期方法
// ==============================

// bamboo-base/application/v2 生命周期插件注册键。
const (
	pluginKeyHubCore ctxkey.Key = "verdor_hub_core" // 核心资源（ControlHub/TicketBroker/DBStore）清理插件键
	pluginKeyHubHTTP ctxkey.Key = "verdor_hub_http" // 单端口 HTTP/h2c + WSS 服务工作插件键
)

// Options 配置 [New] 构造 [Runtime] 时的可选注入项（多用于日志与集成测试夹具）。
type Options struct {
	Logger *slog.Logger  // 结构化日志器（默认 slog.Default）
	Tap    relay.TapFunc // 仅测试期使用的盲转发只读探针，生产环境必须为 nil
}

// Runtime 聚合 VerdorHub 运行期全部模块并由 bamboo-base/application/v2 驱动生命周期。
type Runtime struct {
	cfg        *config.Config          // 已校验归一化的运行时配置
	opts       Options                 // 运行时可选注入项
	store      *storage.DBStore        // 双驱动持久化存储实例
	signer     *auth.JWTSigner         // HS256 JWT 签发与防爆破跟踪器
	authSvc    *auth.Service           // 账号、MFA、节点配对与 OAuth2 聚合服务
	tokenSvc   *token.Service          // Relay 中心令牌服务
	broker     *relay.TicketBroker     // 一次性中继票据与 1:1 盲转发代理
	controlHub *relay.DaemonControlHub // 在线 Daemon 控制面枢纽
	dirSvc     *directory.Service      // 节点目录融合服务
	server     *transport.Server       // 单端口 HTTP/h2c + WSS 传输服务器

	mu         sync.RWMutex     // 保护 baseApp 与 listenAddr 并发访问
	baseApp    *application.App // bamboo-base/application/v2 生命周期宿主
	listenAddr string           // 实际绑定成功的 TCP 监听地址
	readyCh    chan struct{}    // 监听就绪后关闭的通知通道
	readyOnce  sync.Once        // 确保 readyCh 仅关闭一次
}

// New 依据配置装配 VerdorHub 全套内部模块（含打开数据库与执行迁移），但不立即监听网络端口
// （依据 design/0004 §二.2 与 design/0033 装配拓扑）。
// 若配置提供了 VERDOR_HUB_OWNER_USERNAME/PASSWORD 且当前库内尚无账号，自动幂等初始化唯一主账号。
func New(cfg *config.Config, opts Options) (*Runtime, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: config cannot be nil", contracts.ErrConfigInvalid)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	jwtSecret, err := config.LoadOrCreateJWTSecret(cfg)
	if err != nil {
		return nil, fmt.Errorf("load jwt secret: %w", err)
	}
	signer, err := auth.NewJWTSigner(jwtSecret, cfg.AccessTokenTTL())
	if err != nil {
		return nil, fmt.Errorf("init jwt signer: %w", err)
	}
	totpCipher, err := auth.NewTOTPCipher(jwtSecret)
	if err != nil {
		return nil, fmt.Errorf("init totp cipher: %w", err)
	}
	passkeyProvider, err := auth.NewPasskeyProvider(cfg.WebAuthn)
	if err != nil {
		return nil, fmt.Errorf("init passkey provider: %w", err)
	}

	store, err := storage.Open(cfg.Storage)
	if err != nil {
		return nil, fmt.Errorf("open storage: %w", err)
	}

	authSvc := auth.NewService(auth.ServiceConfig{
		Users:            store,
		RefreshTokens:    store,
		MFA:              store,
		DaemonPairing:    store,
		OAuth:            store,
		Signer:           signer,
		TOTPCipher:       totpCipher,
		Passkey:          passkeyProvider,
		RegistrationMode: cfg.Auth.RegistrationMode,
		MfaRequired:      cfg.Auth.MfaRequired,
		RefreshTokenTTL:  cfg.RefreshTokenTTL(),
		TOTPIssuer:       cfg.WebAuthn.RPName,
		HubVersion:       cfg.Server.Version,
	})

	// 若部署者通过环境变量提供了首启主账号，幂等引导初始化。
	if cfg.Auth.BootstrapOwnerUser != "" && cfg.Auth.BootstrapOwnerPass != "" {
		bootCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, bootErr := authSvc.InitOwner(bootCtx, cfg.Auth.BootstrapOwnerUser, cfg.Auth.BootstrapOwnerPass)
		cancel()
		if bootErr != nil && !errors.Is(bootErr, contracts.ErrConflict) {
			_ = store.Close()
			return nil, fmt.Errorf("bootstrap owner account: %w", bootErr)
		}
	}

	broker := relay.NewTicketBroker(relay.BrokerConfig{
		TicketTTL:            cfg.TicketTTL(),
		PairTimeout:          cfg.PairTimeout(),
		MaxTunnelsPerAccount: cfg.Relay.MaxTunnelsPerAccount,
		MaxFrameBytes:        cfg.Relay.MaxFrameBytes,
		HeartbeatInterval:    cfg.HeartbeatInterval(),
		Tap:                  opts.Tap,
	})
	controlHub := relay.NewDaemonControlHub(relay.ControlHubConfig{
		NodeRepo:          store,
		Broker:            broker,
		RegisterTimeout:   cfg.ControlRegisterTimeout(),
		HeartbeatInterval: cfg.HeartbeatInterval(),
		ReadTimeout:       cfg.ControlReadTimeout(),
		Logger:            opts.Logger,
	})
	tokenSvc := token.NewService(token.ServiceConfig{
		Repo:     store,
		Notifier: controlHub,
	})
	dirSvc := directory.NewService(store, controlHub, controlHub, controlHub)

	rt := &Runtime{
		cfg:        cfg,
		opts:       opts,
		store:      store,
		signer:     signer,
		authSvc:    authSvc,
		tokenSvc:   tokenSvc,
		broker:     broker,
		controlHub: controlHub,
		dirSvc:     dirSvc,
		readyCh:    make(chan struct{}),
	}

	rt.server = transport.NewServer(transport.ServerConfig{
		Config:        cfg,
		Signer:        signer,
		Auth:          authSvc,
		MFA:           authSvc,
		Tokens:        tokenSvc,
		Directory:     dirSvc,
		DaemonPairing: authSvc,
		OAuth:         authSvc,
		Users:         store,
		ControlHub:    controlHub,
		Broker:        broker,
		WebUI:         webui.Handler(),
		Logger:        opts.Logger,
		OnListen: func(addr net.Addr) {
			rt.mu.Lock()
			rt.listenAddr = addr.String()
			rt.mu.Unlock()
			rt.readyOnce.Do(func() { close(rt.readyCh) })
			opts.Logger.Info(
				"verdor-hub listening",
				"addr", addr.String(),
				"driver", store.Driver(),
				"registration_mode", cfg.Auth.RegistrationMode,
				"mfa_required", cfg.Auth.MfaRequired,
				"passkey_enabled", passkeyProvider.Enabled(),
			)
		},
	})

	return rt, nil
}

// Handler 返回底层顶层 HTTP 处理器，便于集成测试使用 httptest 直接挂载全栈服务。
func (r *Runtime) Handler() http.Handler {
	return r.server.Handler()
}

// Ready 返回在端口绑定监听就绪后关闭的只读通知通道。
func (r *Runtime) Ready() <-chan struct{} {
	return r.readyCh
}

// ListenAddr 返回实际绑定的监听地址（支持 :0 动态端口测试读取）。
func (r *Runtime) ListenAddr() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.listenAddr
}

// AuthService 返回内部账号认证服务实例。
func (r *Runtime) AuthService() contracts.AuthService { return r.authSvc }

// MfaService 返回内部二次验证（MFA）业务服务实例。
func (r *Runtime) MfaService() contracts.MfaService { return r.authSvc }

// RelayTokenService 返回内部 Relay 中心令牌服务实例。
func (r *Runtime) RelayTokenService() contracts.RelayTokenService { return r.tokenSvc }

// NodeDirectoryService 返回内部节点目录服务实例。
func (r *Runtime) NodeDirectoryService() contracts.NodeDirectoryService { return r.dirSvc }

// DaemonPairingService 返回内部节点临时配对链接与长期 vhub_ 兑换服务实例。
func (r *Runtime) DaemonPairingService() contracts.DaemonPairingService { return r.authSvc }

// OAuthService 返回内部 OAuth2 + PKCE 授权中心业务服务实例。
func (r *Runtime) OAuthService() contracts.OAuthService { return r.authSvc }

// Broker 返回内部一次性中继票据与盲转发代理实例（便于观测并发计数）。
func (r *Runtime) Broker() *relay.TicketBroker { return r.broker }

// ControlHub 返回内部 Daemon 控制面枢纽实例。
func (r *Runtime) ControlHub() *relay.DaemonControlHub { return r.controlHub }

// Close 释放中继代理与数据库连接（当测试直接使用 Handler 而不调用 Run 时使用）。
func (r *Runtime) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return r.closeWithContext(ctx)
}

func (r *Runtime) closeWithContext(ctx context.Context) error {
	var errs []error
	if r.controlHub != nil {
		if err := r.controlHub.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if r.broker != nil {
		if err := r.broker.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if r.store != nil {
		if err := r.store.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Shutdown 幂等触发底层 bamboo-base 应用的优雅停机。
func (r *Runtime) Shutdown() error {
	r.mu.RLock()
	a := r.baseApp
	r.mu.RUnlock()
	if a == nil {
		return r.Close()
	}
	if appErr := a.Shutdown(); appErr != nil {
		return appErr
	}
	return nil
}

// Run 基于 bamboo-base/application/v2 启动服务并阻塞运行，直至 ctx 取消、调用 Shutdown 或收到进程信号。
func (r *Runtime) Run(ctx context.Context) error {
	baseApp := application.New(
		application.WithStartTimeout(15*time.Second),
		application.WithGraceTimeout(5*time.Second),
		application.WithCleanupTimeout(5*time.Second),
		application.WithShutdownTimeout(15*time.Second),
	)
	r.mu.Lock()
	r.baseApp = baseApp
	r.mu.Unlock()

	if err := baseApp.RegisterTool(application.PluginInfo{
		Key:  pluginKeyHubCore,
		Name: "VerdorHubCore",
	}, func() application.Plugin {
		return &hubCoreTool{rt: r}
	}); err != nil {
		return err
	}

	if err := baseApp.RegisterWorker(application.PluginInfo{
		Key:      pluginKeyHubHTTP,
		Name:     "VerdorHubHTTP",
		Requires: []ctxkey.Key{pluginKeyHubCore},
	}, func() application.RunnablePlugin {
		return &hubHTTPWorker{rt: r}
	}); err != nil {
		return err
	}

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = r.Shutdown()
			case <-stopWatch:
			}
		}()
	}

	if appErr := baseApp.Run(); appErr != nil {
		return appErr
	}
	return nil
}

// ==============================
// 私有 bamboo-base 生命周期插件适配
// ==============================

type hubCoreTool struct {
	rt *Runtime // 关联的 VerdorHub 运行时实例
}

// Start 实现 [application.Plugin] 启动钩子；核心资源已在 [New] 阶段完成初始化，此处无需重复动作。
func (t *hubCoreTool) Start(_ context.Context) *apperr.Error {
	return nil
}

// Stop 实现 [application.Plugin] 停机钩子，在上下文预算内有序关闭控制枢纽、票据代理与数据库连接。
func (t *hubCoreTool) Stop(ctx context.Context) *apperr.Error {
	if err := t.rt.closeWithContext(ctx); err != nil {
		return apperr.From(apperr.FrameworkInternalError, "close verdor-hub core resources failed", err)
	}
	return nil
}

type hubHTTPWorker struct {
	rt *Runtime // 关联的 VerdorHub 运行时实例
}

// Start 实现 [application.RunnablePlugin] 启动钩子，提前绑定单端口 TCP 监听器并触发就绪通知。
func (w *hubHTTPWorker) Start(_ context.Context) *apperr.Error {
	if _, err := w.rt.server.Listen(); err != nil {
		return apperr.From(apperr.FrameworkInternalError, "listen verdor-hub server failed", err)
	}
	return nil
}

// Run 实现 [application.RunnablePlugin] 主工作循环，阻塞提供 HTTP/h2c + WSS 服务并在 ctx 取消时优雅退出。
func (w *hubHTTPWorker) Run(ctx context.Context) *apperr.Error {
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- w.rt.server.Serve()
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = w.rt.server.Shutdown(shutCtx)
		<-serveErrCh
		return nil
	case err := <-serveErrCh:
		if err != nil {
			return apperr.From(apperr.FrameworkInternalError, "verdor-hub http server exited unexpectedly", err)
		}
		return nil
	}
}

// Stop 实现 [application.RunnablePlugin] 停机钩子，按预算排空并关闭底层 HTTP 服务器。
func (w *hubHTTPWorker) Stop(ctx context.Context) *apperr.Error {
	if err := w.rt.server.Shutdown(ctx); err != nil {
		return apperr.From(apperr.FrameworkInternalError, "shutdown verdor-hub http server failed", err)
	}
	return nil
}
