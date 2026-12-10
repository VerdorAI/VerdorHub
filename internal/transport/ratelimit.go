package transport

import (
	"cmp"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// ==============================
// 导出限流器与可信反代客户端 IP 提取器
// ==============================

// KeyedLimiter 基于 golang.org/x/time/rate 为不同键（如客户端 IP 或账号 ID）提供有界内存的令牌桶限流
// （依据 design/0004 §四.3 与 spec/0014 限流基线）。
type KeyedLimiter struct {
	limit      rate.Limit    // 每秒令牌填充速率
	burst      int           // 突发容量上限
	maxEntries int           // 内存分桶条数上限（防洪泛 OOM）
	idleTTL    time.Duration // 分桶空闲过期回收阈值

	mu      sync.Mutex               // 保护 entries 与 lastGC 的互斥锁
	entries map[string]*limiterEntry // 按 key 索引的令牌桶表
	lastGC  time.Time                // 上次清理空闲分桶时间戳
}

type limiterEntry struct {
	limiter  *rate.Limiter // 单键令牌桶实例
	lastSeen time.Time     // 最近一次触发 Allow 的时间戳
}

// NewKeyedLimiter 构造按键分桶的令牌桶限流器。
// 当 limit <= 0 或 burst <= 0 时返回禁用限流（始终放行）的空操作实例。
func NewKeyedLimiter(limit rate.Limit, burst int) *KeyedLimiter {
	return &KeyedLimiter{
		limit:      limit,
		burst:      burst,
		maxEntries: 8192,
		idleTTL:    10 * time.Minute,
		entries:    make(map[string]*limiterEntry),
		lastGC:     time.Now(),
	}
}

// Allow 检查指定 key 在当前时刻是否允许通过一次请求。
func (l *KeyedLimiter) Allow(key string) bool {
	if l == nil || l.limit <= 0 || l.burst <= 0 {
		return true
	}
	if key == "" {
		key = "unknown"
	}

	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastGC) >= time.Minute || len(l.entries) >= l.maxEntries {
		l.gcLocked(now)
	}

	entry, ok := l.entries[key]
	if !ok {
		entry = &limiterEntry{
			limiter:  rate.NewLimiter(l.limit, l.burst),
			lastSeen: now,
		}
		l.entries[key] = entry
	} else {
		entry.lastSeen = now
	}
	return entry.limiter.AllowN(now, 1)
}

func (l *KeyedLimiter) gcLocked(now time.Time) {
	l.lastGC = now
	for k, e := range l.entries {
		if now.Sub(e.lastSeen) > l.idleTTL {
			delete(l.entries, k)
		}
	}
	if len(l.entries) < l.maxEntries {
		return
	}
	// 极端高频洪泛下按 O(N log N) 排序驱逐最久未活跃的一半条目，确保内存与锁耗时均有界。
	type kv struct {
		key      string
		lastSeen time.Time
	}
	items := make([]kv, 0, len(l.entries))
	for k, e := range l.entries {
		items = append(items, kv{key: k, lastSeen: e.lastSeen})
	}
	slices.SortFunc(items, func(a, b kv) int {
		return cmp.Compare(a.lastSeen.UnixNano(), b.lastSeen.UnixNano())
	})
	evictCount := len(items) - l.maxEntries/2
	for i := 0; i < evictCount; i++ {
		delete(l.entries, items[i].key)
	}
}

// ClientIPExtractor 根据可选的可信反向代理 CIDR 白名单安全提取真实客户端 IP（依据 design/0004 §四.3 与 runbook/0001 §5.4）。
// 默认（白名单为空）始终直取 r.RemoteAddr，杜绝攻击者伪造 X-Forwarded-For 绕过限流。
type ClientIPExtractor struct {
	trusted []netip.Prefix // 允许采信 X-Forwarded-For 的可信反向代理网段集合
}

// NewClientIPExtractor 解析可信反向代理 IP/CIDR 列表并构造提取器。
func NewClientIPExtractor(cidrs []string) *ClientIPExtractor {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if p, err := netip.ParsePrefix(entry); err == nil {
				prefixes = append(prefixes, p)
			}
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			prefixes = append(prefixes, netip.PrefixFrom(addr, bits))
		}
	}
	return &ClientIPExtractor{trusted: prefixes}
}

// Extract 从 HTTP 请求中提取用于限流的客户端 IP 地址字符串。
func (e *ClientIPExtractor) Extract(r *http.Request) string {
	remoteIP := parseRemoteIP(r.RemoteAddr)
	if !remoteIP.IsValid() {
		return r.RemoteAddr
	}
	if e == nil || len(e.trusted) == 0 || !e.isTrusted(remoteIP) {
		return remoteIP.String()
	}

	// 按 RFC 语义汇总全部 X-Forwarded-For 头，从最右端向左扫描第一个不在可信反代白名单内的 IP；
	// 遇到畸形非法片段立即停止向左信任并回退 remoteIP，防多头注入绕过。
	headers := r.Header.Values("X-Forwarded-For")
	if len(headers) == 0 {
		return remoteIP.String()
	}
	for h := len(headers) - 1; h >= 0; h-- {
		parts := strings.Split(headers[h], ",")
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			if candidate == "" {
				return remoteIP.String()
			}
			addr, err := netip.ParseAddr(candidate)
			if err != nil {
				return remoteIP.String()
			}
			addr = addr.Unmap()
			if !e.isTrusted(addr) {
				return addr.String()
			}
		}
	}
	return remoteIP.String()
}

// ==============================
// 私有可信代理判定与地址解析助手
// ==============================

func (e *ClientIPExtractor) isTrusted(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range e.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseRemoteIP(remoteAddr string) netip.Addr {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}
