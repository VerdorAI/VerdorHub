package transport

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/relay"
	"github.com/coder/websocket"
)

// ==============================
// 导出中继 WebSocket HTTP 处理器
// ==============================

// RelayWSHandlers 承载控制面与双侧盲转发数据面的三个固定 WebSocket 入口。
type RelayWSHandlers struct {
	TokenVerifier contracts.RelayTokenVerifier
	ControlHub    *relay.DaemonControlHub
	Broker        *relay.TicketBroker
	Logger        *slog.Logger
}

// HandleDaemonControl 处理 /bridge/v1/relay/daemon/control 入口。
// 在 WebSocket Upgrade 前先验证 Authorization: Bearer vhub_* 令牌，非法或已吊销令牌直接返回 HTTP 401/403。
func (h *RelayWSHandlers) HandleDaemonControl(w http.ResponseWriter, r *http.Request) {
	if h.TokenVerifier == nil || h.ControlHub == nil {
		http.Error(w, "relay control unavailable", http.StatusServiceUnavailable)
		return
	}
	plaintext, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		http.Error(w, "missing relay bearer token", http.StatusUnauthorized)
		return
	}

	tok, err := h.TokenVerifier.VerifyRelayToken(r.Context(), plaintext)
	if err != nil {
		if errors.Is(err, contracts.ErrTokenRevoked) {
			http.Error(w, "relay token revoked", http.StatusUnauthorized)
			return
		}
		http.Error(w, "invalid relay token", http.StatusUnauthorized)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}

	// Hijack 后使用独立于短 HTTP 请求取消语义的上下文，连接生命周期由对端断开与 ControlHub.Shutdown 统一管理。
	wsCtx := context.WithoutCancel(r.Context())
	if err := h.ControlHub.ServeControlConn(wsCtx, conn, tok); err != nil && h.Logger != nil {
		h.Logger.Debug("daemon control connection closed", "user_id", tok.UserID, "token_id", tok.ID, "err", err)
	}
}

// HandleDaemonData 处理 /bridge/v1/relay/daemon/data 入口。
// 在 WebSocket Upgrade 前先原子核销一次性 daemon_ticket，无效或重放票据直接返回 HTTP 401。
func (h *RelayWSHandlers) HandleDaemonData(w http.ResponseWriter, r *http.Request) {
	h.handleBlindData(w, r, contracts.RelaySideDaemon)
}

// HandleClientData 处理 /bridge/v1/relay/client 入口。
// 在 WebSocket Upgrade 前先原子核销一次性 client_ticket，无效或重放票据直接返回 HTTP 401。
func (h *RelayWSHandlers) HandleClientData(w http.ResponseWriter, r *http.Request) {
	h.handleBlindData(w, r, contracts.RelaySideClient)
}

// ==============================
// 私有盲转发数据面公共接入实现
// ==============================

func (h *RelayWSHandlers) handleBlindData(w http.ResponseWriter, r *http.Request, side contracts.RelaySide) {
	if h.Broker == nil {
		http.Error(w, "relay broker unavailable", http.StatusServiceUnavailable)
		return
	}
	ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if ticket == "" {
		http.Error(w, "missing relay ticket", http.StatusUnauthorized)
		return
	}

	claimed, err := h.Broker.ClaimTicket(side, ticket)
	if err != nil {
		http.Error(w, "invalid or expired relay ticket", http.StatusUnauthorized)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		claimed.Release()
		return
	}

	wsCtx := context.WithoutCancel(r.Context())
	if err := claimed.Pipe(wsCtx, conn); err != nil {
		_ = conn.CloseNow()
		if h.Logger != nil {
			h.Logger.Debug("relay blind pipe closed", "side", side, "err", err)
		}
	}
}
