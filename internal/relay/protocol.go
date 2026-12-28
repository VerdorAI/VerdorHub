package relay

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出控制流帧类型常量与结构定义
// ==============================

// 冻结的 Daemon 控制连接（/bridge/v1/relay/daemon/control）JSON 文本帧类型与边界常量（依据 design/0004 §三.4 与 design/0085）。
const (
	// FrameTypeRegisterControl 表示 Daemon 上线后发送的首包节点注册帧。
	FrameTypeRegisterControl = "register_control"
	// FrameTypeRegisterAck 表示 Hub 核验并登记在线后回复的确认帧。
	FrameTypeRegisterAck = "register_ack"
	// FrameTypeConnectRequest 表示 Hub 指示 Daemon 反向拨入数据 WSS 的调度帧。
	FrameTypeConnectRequest = "connect_request"
	// FrameTypeEndpointsUpdated 表示 Daemon 在线期间主动推送的直连候选端点增量更新帧。
	FrameTypeEndpointsUpdated = "endpoints_updated"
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

	// MaxDirectEndpoints 锁定单节点可宣告的候选直连端点数量上限。
	MaxDirectEndpoints = 8
	// MaxDirectEndpointAddrLen 锁定单条候选直连地址字符串的最大字节长度。
	MaxDirectEndpointAddrLen = 128
	// DirectCertSHA256HexLen 锁定直连叶证书 SHA-256 十六进制摘要的精确字符长度。
	DirectCertSHA256HexLen = 64
	// MaxDirectMetaSigBytes 锁定直连元数据不透明签名载荷解码后的最大字节数。
	MaxDirectMetaSigBytes = 512
)

// ControlFrameEnvelope 用于在不解析完整载荷前探测控制帧的 type 判别字段。
type ControlFrameEnvelope struct {
	Type string `json:"type"` // 冻结的控制帧类型标识
}

// DirectEndpointHint 描述控制帧中单个候选直连地址提示的 JSON 线缆结构。
type DirectEndpointHint struct {
	Kind string `json:"kind"` // 端点类别（"lan" | "tailscale" | "custom"）
	Addr string `json:"addr"` // 候选直连地址（"ip:port" 或 "[ipv6]:port"）
}

// RegisterControlFrame 表示 Daemon 建立控制连接后必须在注册窗口内发送的首包帧。
type RegisterControlFrame struct {
	Type               string               `json:"type"`                         // 固定为 "register_control"
	DaemonID           string               `json:"daemon_id"`                    // 节点稳定标识（不超过 128 字节）
	Hostname           string               `json:"hostname"`                     // 宿主机名（不超过 256 字节）
	OSArch             string               `json:"os_arch"`                      // 操作系统与架构（如 darwin/arm64）
	DaemonStaticPubKey string               `json:"daemon_static_pubkey"`         // 标准 Base64 编码的 32 字节 Curve25519 公钥
	DirectEndpoints    []DirectEndpointHint `json:"direct_endpoints,omitempty"`   // 可选候选直连端点提示（上限 8 条）
	DirectCertSHA256   string               `json:"direct_cert_sha256,omitempty"` // 可选直连叶证书 SHA-256（空或 64 位小写 hex）
	DirectMetaTsMs     int64                `json:"direct_meta_ts_ms,omitempty"`  // 可选直连元数据签名时间戳（Unix 毫秒）
	DirectMetaSig      string               `json:"direct_meta_sig,omitempty"`    // 可选标准 Base64 编码的不透明签名载荷（解码上限 512 字节）

	decodedDirectMetaSig []byte // 经 ValidateAndDecode 校验并解码后的不透明直连签名载荷（不序列化）
}

// DecodedDirectMetaSig 返回经 [RegisterControlFrame.ValidateAndDecode] 解码后的不透明直连签名载荷副本。
func (f *RegisterControlFrame) DecodedDirectMetaSig() []byte {
	if f == nil {
		return nil
	}
	return cloneBytes(f.decodedDirectMetaSig)
}

// EndpointsUpdatedFrame 表示 Daemon 在线期间主动上报的候选直连元数据增量更新帧（仅更新内存快照，绝不落盘）。
type EndpointsUpdatedFrame struct {
	Type             string               `json:"type"`                         // 固定为 "endpoints_updated"
	DirectEndpoints  []DirectEndpointHint `json:"direct_endpoints,omitempty"`   // 候选直连端点提示（上限 8 条）
	DirectCertSHA256 string               `json:"direct_cert_sha256,omitempty"` // 直连叶证书 SHA-256（空或 64 位小写 hex）
	DirectMetaTsMs   int64                `json:"direct_meta_ts_ms,omitempty"`  // 直连元数据签名时间戳（Unix 毫秒）
	DirectMetaSig    string               `json:"direct_meta_sig,omitempty"`    // 标准 Base64 编码的不透明签名载荷（解码上限 512 字节）
}

// RegisterAckFrame 表示 Hub 完成节点登记后回复给 Daemon 的上线确认帧。
type RegisterAckFrame struct {
	Type                 string `json:"type"`                   // 固定为 "register_ack"
	ConnGen              uint64 `json:"conn_gen"`               // 服务端分配的单调递增连接代际号
	HeartbeatIntervalSec int64  `json:"heartbeat_interval_sec"` // 期望的应用层心跳间隔（秒）
}

// ConnectRequestFrame 表示 Hub 通知 Daemon 反向拨入数据面盲转发端点的调度指令帧。
type ConnectRequestFrame struct {
	Type            string `json:"type"`               // 固定为 "connect_request"
	SessionID       string `json:"session_id"`         // 本次 1:1 盲转发会话 UUID
	DaemonTicket    string `json:"daemon_ticket"`      // Daemon 侧 30s 一次性数据面票据
	RelayWSPath     string `json:"relay_ws_path"`      // 固定 "/bridge/v1/relay/daemon/data"
	ExpiresAtUnixMs int64  `json:"expires_at_unix_ms"` // 票据绝对过期时间戳（Unix 毫秒）
}

// PingFrame 表示 Hub 周期性下发给 Daemon 的应用层心跳帧。
type PingFrame struct {
	Type string `json:"type"`  // 固定为 "ping"
	TsMs int64  `json:"ts_ms"` // 服务端发送时刻（Unix 毫秒）
}

// PongFrame 表示 Daemon 响应心跳探针的应用层应答帧。
type PongFrame struct {
	Type string `json:"type"`  // 固定为 "pong"
	TsMs int64  `json:"ts_ms"` // 原样或更新的应答时间戳（Unix 毫秒）
}

// RevokeNoticeFrame 表示 Hub 在强制断开控制连接前发送的原因通知帧。
type RevokeNoticeFrame struct {
	Type   string                 `json:"type"`   // 固定为 "revoke_notice"
	Reason contracts.RevokeReason `json:"reason"` // 断开原因（token_revoked / node_removed / replaced_by_new_connection）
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

// ValidateAndDecode 对 [RegisterControlFrame] 执行字段边界检查，并解码标准 Base64 的 32 字节公钥
// 与可选候选直连元数据（零知识边界：绝不解析或验签 DirectMetaSig，仅做长度与格式上限校验）。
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

	endpoints, certSHA256, sigBytes, err := validateAndDecodeDirectMeta(
		f.DirectEndpoints,
		f.DirectCertSHA256,
		f.DirectMetaSig,
	)
	if err != nil {
		return nil, err
	}
	f.DirectEndpoints = endpoints
	f.DirectCertSHA256 = certSHA256
	f.DirectMetaSig = strings.TrimSpace(f.DirectMetaSig)
	f.decodedDirectMetaSig = sigBytes
	return pubKey, nil
}

// DecodeEndpointsUpdated 解码并严格校验 Daemon 在线期间上报的 endpoints_updated 帧，
// 返回归一化后的帧结构与解码后的不透明签名字节切片（零知识边界：绝不解析或验签 DirectMetaSig）。
func DecodeEndpointsUpdated(raw []byte) (EndpointsUpdatedFrame, []byte, error) {
	var frame EndpointsUpdatedFrame
	if err := json.Unmarshal(raw, &frame); err != nil {
		return EndpointsUpdatedFrame{}, nil, fmt.Errorf("%w: malformed endpoints_updated frame: %v", contracts.ErrInvalidArgument, err)
	}
	sigBytes, err := frame.ValidateAndDecode()
	if err != nil {
		return EndpointsUpdatedFrame{}, nil, err
	}
	return frame, sigBytes, nil
}

// ValidateAndDecode 对 [EndpointsUpdatedFrame] 执行严格边界校验，并解码不透明签名载荷。
func (f *EndpointsUpdatedFrame) ValidateAndDecode() ([]byte, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: endpoints_updated frame is nil", contracts.ErrInvalidArgument)
	}
	f.Type = strings.TrimSpace(f.Type)
	if f.Type != FrameTypeEndpointsUpdated {
		return nil, fmt.Errorf("%w: expected frame type %q, got %q", contracts.ErrInvalidArgument, FrameTypeEndpointsUpdated, f.Type)
	}
	endpoints, certSHA256, sigBytes, err := validateAndDecodeDirectMeta(
		f.DirectEndpoints,
		f.DirectCertSHA256,
		f.DirectMetaSig,
	)
	if err != nil {
		return nil, err
	}
	f.DirectEndpoints = endpoints
	f.DirectCertSHA256 = certSHA256
	f.DirectMetaSig = strings.TrimSpace(f.DirectMetaSig)
	return sigBytes, nil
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

// ==============================
// 私有候选直连元数据边界校验与转换辅助函数
// ==============================

// validateAndDecodeDirectMeta 严格校验候选直连端点数量/类别/地址长度、64 位十六进制证书指纹与不透明签名长度上限。
// 严守零知识红线：不解析、不验证 sigB64 的密码学语义，仅做标准 Base64 解码与字节长度门禁。
func validateAndDecodeDirectMeta(
	endpoints []DirectEndpointHint,
	certSHA256 string,
	sigB64 string,
) ([]DirectEndpointHint, string, []byte, error) {
	if len(endpoints) > MaxDirectEndpoints {
		return nil, "", nil, fmt.Errorf("%w: direct_endpoints count %d exceeds limit %d", contracts.ErrInvalidArgument, len(endpoints), MaxDirectEndpoints)
	}

	var normalizedEndpoints []DirectEndpointHint
	if len(endpoints) > 0 {
		normalizedEndpoints = make([]DirectEndpointHint, 0, len(endpoints))
		for i, ep := range endpoints {
			kind := strings.TrimSpace(ep.Kind)
			switch kind {
			case "lan", "tailscale", "custom":
			default:
				return nil, "", nil, fmt.Errorf("%w: invalid direct_endpoints[%d].kind %q", contracts.ErrInvalidArgument, i, ep.Kind)
			}
			addr := strings.TrimSpace(ep.Addr)
			if addr == "" {
				return nil, "", nil, fmt.Errorf("%w: direct_endpoints[%d].addr cannot be empty", contracts.ErrInvalidArgument, i)
			}
			if len(addr) > MaxDirectEndpointAddrLen {
				return nil, "", nil, fmt.Errorf("%w: direct_endpoints[%d].addr length %d exceeds limit %d", contracts.ErrInvalidArgument, i, len(addr), MaxDirectEndpointAddrLen)
			}
			normalizedEndpoints = append(normalizedEndpoints, DirectEndpointHint{
				Kind: kind,
				Addr: addr,
			})
		}
	}

	cert := strings.TrimSpace(certSHA256)
	if cert != "" {
		if len(cert) != DirectCertSHA256HexLen {
			return nil, "", nil, fmt.Errorf("%w: direct_cert_sha256 length %d must be %d hex chars", contracts.ErrInvalidArgument, len(cert), DirectCertSHA256HexLen)
		}
		if _, err := hex.DecodeString(cert); err != nil {
			return nil, "", nil, fmt.Errorf("%w: invalid hex direct_cert_sha256: %v", contracts.ErrInvalidArgument, err)
		}
		cert = strings.ToLower(cert)
	}

	var sigBytes []byte
	rawSig := strings.TrimSpace(sigB64)
	if rawSig != "" {
		decoded, err := base64.StdEncoding.DecodeString(rawSig)
		if err != nil {
			return nil, "", nil, fmt.Errorf("%w: invalid base64 direct_meta_sig: %v", contracts.ErrInvalidArgument, err)
		}
		if len(decoded) > MaxDirectMetaSigBytes {
			return nil, "", nil, fmt.Errorf("%w: direct_meta_sig decoded length %d exceeds limit %d", contracts.ErrInvalidArgument, len(decoded), MaxDirectMetaSigBytes)
		}
		if len(decoded) > 0 {
			sigBytes = decoded
		}
	}

	return normalizedEndpoints, cert, sigBytes, nil
}

// toContractDirectEndpoints 将控制帧线缆结构转换为领域契约切片。
func toContractDirectEndpoints(src []DirectEndpointHint) []contracts.DirectEndpointHint {
	if len(src) == 0 {
		return nil
	}
	dst := make([]contracts.DirectEndpointHint, len(src))
	for i, ep := range src {
		dst[i] = contracts.DirectEndpointHint{
			Kind: ep.Kind,
			Addr: ep.Addr,
		}
	}
	return dst
}
