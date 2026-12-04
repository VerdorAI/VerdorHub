package relay

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出控制流帧类型常量与结构定义
// ==============================

// 冻结的 Daemon 控制连接（/bridge/v1/relay/daemon/control）JSON 文本帧类型与边界常量。
const (
	// FrameTypeRegisterControl 表示 Daemon 上线后发送的首包节点注册帧。
	FrameTypeRegisterControl = "register_control"
	// FrameTypeRegisterAck 表示 Hub 核验并登记在线后回复的确认帧。
	FrameTypeRegisterAck = "register_ack"
	// FrameTypeConnectRequest 表示 Hub 指示 Daemon 反向拨入数据 WSS 的调度帧。
	FrameTypeConnectRequest = "connect_request"
	// FrameTypePing 表示 Hub 下发的应用层心跳探针帧。
	FrameTypePing = "ping"
	// FrameTypePong 表示 Daemon 回复的应用层心跳应答帧。
	FrameTypePong = "pong"
	// FrameTypeRevokeNotice 表示 Hub 在主动断开控制连接前下发的吊销/替换通知帧。
	FrameTypeRevokeNotice = "revoke_notice"

	// MaxControlFrameBytes 锁定控制通道单条 JSON 文本帧的最大读取字节数（64 KiB）。
	MaxControlFrameBytes = 64 * 1024
	// MaxDaemonIDLen 锁定 daemon_id 字段允许的最大长度。
	MaxDaemonIDLen = 128
	// MaxHostnameLen 锁定 hostname 字段允许的最大长度。
	MaxHostnameLen = 256
	// MaxOSArchLen 锁定 os_arch 字段允许的最大长度。
	MaxOSArchLen = 64
)

// ControlFrameEnvelope 用于在不解析完整载荷前探测控制帧的 type 判别字段。
type ControlFrameEnvelope struct {
	Type string `json:"type"`
}

// RegisterControlFrame 表示 Daemon 建立控制连接后必须在注册窗口内发送的首包帧。
type RegisterControlFrame struct {
	Type               string `json:"type"`
	DaemonID           string `json:"daemon_id"`
	Hostname           string `json:"hostname"`
	OSArch             string `json:"os_arch"`
	DaemonStaticPubKey string `json:"daemon_static_pubkey"` // 标准 Base64 编码的 32 字节 Curve25519 公钥
}

// RegisterAckFrame 表示 Hub 完成节点登记后回复给 Daemon 的上线确认帧。
type RegisterAckFrame struct {
	Type                 string `json:"type"`
	ConnGen              uint64 `json:"conn_gen"`
	HeartbeatIntervalSec int64  `json:"heartbeat_interval_sec"`
}

// ConnectRequestFrame 表示 Hub 通知 Daemon 反向拨入数据面盲转发端点的调度指令帧。
type ConnectRequestFrame struct {
	Type            string `json:"type"`
	SessionID       string `json:"session_id"`
	DaemonTicket    string `json:"daemon_ticket"`
	RelayWSPath     string `json:"relay_ws_path"`
	ExpiresAtUnixMs int64  `json:"expires_at_unix_ms"`
}

// PingFrame 表示 Hub 周期性下发给 Daemon 的应用层心跳帧。
type PingFrame struct {
	Type string `json:"type"`
	TsMs int64  `json:"ts_ms"`
}

// PongFrame 表示 Daemon 响应心跳探针的应用层应答帧。
type PongFrame struct {
	Type string `json:"type"`
	TsMs int64  `json:"ts_ms"`
}

// RevokeNoticeFrame 表示 Hub 在强制断开控制连接前发送的原因通知帧。
type RevokeNoticeFrame struct {
	Type   string                 `json:"type"`
	Reason contracts.RevokeReason `json:"reason"`
}

// ==============================
// 导出控制帧编解码与合法性校验函数
// ==============================

// DecodeControlFrameType 解析 JSON 文本帧中的 type 字段，非法 JSON 或缺少 type 时返回 [contracts.ErrInvalidArgument]。
func DecodeControlFrameType(raw []byte) (string, error) {
	var env ControlFrameEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", fmt.Errorf("%w: malformed control frame json: %v", contracts.ErrInvalidArgument, err)
	}
	env.Type = strings.TrimSpace(env.Type)
	if env.Type == "" {
		return "", fmt.Errorf("%w: control frame type cannot be empty", contracts.ErrInvalidArgument)
	}
	return env.Type, nil
}

// DecodeRegisterControl 解码并严格校验 Daemon 首包 register_control 帧，
// 返回归一化后的帧结构与严格 32 字节的 Curve25519 静态公钥字节切片。
func DecodeRegisterControl(raw []byte) (RegisterControlFrame, []byte, error) {
	var frame RegisterControlFrame
	if err := json.Unmarshal(raw, &frame); err != nil {
		return RegisterControlFrame{}, nil, fmt.Errorf("%w: malformed register_control frame: %v", contracts.ErrInvalidArgument, err)
	}
	pubKey, err := frame.ValidateAndDecode()
	if err != nil {
		return RegisterControlFrame{}, nil, err
	}
	return frame, pubKey, nil
}

// ValidateAndDecode 对 [RegisterControlFrame] 执行字段边界检查，并解码标准 Base64 的 32 字节公钥。
func (f *RegisterControlFrame) ValidateAndDecode() ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: register_control frame is nil", contracts.ErrInvalidArgument)
	}
	f.Type = strings.TrimSpace(f.Type)
	if f.Type != FrameTypeRegisterControl {
		return nil, fmt.Errorf("%w: expected frame type %q, got %q", contracts.ErrInvalidArgument, FrameTypeRegisterControl, f.Type)
	}

	f.DaemonID = strings.TrimSpace(f.DaemonID)
	if f.DaemonID == "" {
		return nil, fmt.Errorf("%w: daemon_id cannot be empty", contracts.ErrInvalidArgument)
	}
	if len(f.DaemonID) > MaxDaemonIDLen {
		return nil, fmt.Errorf("%w: daemon_id length %d exceeds limit %d", contracts.ErrInvalidArgument, len(f.DaemonID), MaxDaemonIDLen)
	}

	f.Hostname = strings.TrimSpace(f.Hostname)
	if len(f.Hostname) > MaxHostnameLen {
		return nil, fmt.Errorf("%w: hostname length %d exceeds limit %d", contracts.ErrInvalidArgument, len(f.Hostname), MaxHostnameLen)
	}

	f.OSArch = strings.TrimSpace(f.OSArch)
	if len(f.OSArch) > MaxOSArchLen {
		return nil, fmt.Errorf("%w: os_arch length %d exceeds limit %d", contracts.ErrInvalidArgument, len(f.OSArch), MaxOSArchLen)
	}

	rawPub := strings.TrimSpace(f.DaemonStaticPubKey)
	if rawPub == "" {
		return nil, fmt.Errorf("%w: daemon_static_pubkey cannot be empty", contracts.ErrInvalidArgument)
	}
	pubKey, err := base64.StdEncoding.DecodeString(rawPub)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 daemon_static_pubkey: %v", contracts.ErrInvalidArgument, err)
	}
	if err := contracts.ValidatePubKey(pubKey); err != nil {
		return nil, err
	}
	return pubKey, nil
}

// DecodePongFrame 解码并校验 Daemon 上报的 pong 心跳帧。
func DecodePongFrame(raw []byte) (PongFrame, error) {
	var frame PongFrame
	if err := json.Unmarshal(raw, &frame); err != nil {
		return PongFrame{}, fmt.Errorf("%w: malformed pong frame: %v", contracts.ErrInvalidArgument, err)
	}
	if strings.TrimSpace(frame.Type) != FrameTypePong {
		return PongFrame{}, fmt.Errorf("%w: expected frame type %q, got %q", contracts.ErrInvalidArgument, FrameTypePong, frame.Type)
	}
	return frame, nil
}

// EncodeControlFrame 将控制帧结构体编码为 UTF-8 JSON 字节切片。
func EncodeControlFrame(frame any) ([]byte, error) {
	data, err := json.Marshal(frame)
	if err != nil {
		return nil, fmt.Errorf("encode control frame: %w", err)
	}
	return data, nil
}
