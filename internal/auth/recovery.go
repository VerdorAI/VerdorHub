package auth

import (
	"crypto/rand"
	"fmt"
	"strings"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出一次性恢复码生成与哈希函数
// ==============================

// 一次性恢复码数量、分段长度与无混淆字符集常量（依据 runbook/0001 §5.2，固定签发 10 组）。
const (
	RecoveryCodeCount    = 10                                 // 每次签发的一次性恢复码组数
	recoveryCodeRawLen   = 8                                  // 去除短横线后的字符长度（XXXX-XXXX）
	recoveryCodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // 32 字符无混淆字母表，显式排除 0/O/1/I
)

// GenerateRecoveryCodes 生成 count 组互不重复的高熵一次性恢复码（格式 XXXX-XXXX）。
// 明文仅在签发当次展示给用户，持久化层严禁落盘明文。
func GenerateRecoveryCodes(count int) ([]string, error) {
	if count <= 0 {
		count = RecoveryCodeCount
	}
	codes := make([]string, 0, count)
	seen := make(map[string]struct{}, count)

	for len(codes) < count {
		code, err := generateSingleRecoveryCode()
		if err != nil {
			return nil, err
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		codes = append(codes, code)
	}
	return codes, nil
}

// NormalizeRecoveryCode 将用户输入的恢复码归一化为大写 XXXX-XXXX 格式。
// 忽略首尾空白、空格与短横线；字符数不等于 8 或含非法字符时返回 [contracts.ErrMfaCodeInvalid]。
func NormalizeRecoveryCode(raw string) (string, error) {
	var b strings.Builder
	b.Grow(recoveryCodeRawLen)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == ' ' || ch == '-' || ch == '\t' || ch == '\r' || ch == '\n' {
			continue
		}
		if ch >= 'a' && ch <= 'z' {
			ch = ch - 'a' + 'A'
		}
		if !strings.ContainsRune(recoveryCodeAlphabet, rune(ch)) {
			return "", contracts.ErrMfaCodeInvalid
		}
		b.WriteByte(ch)
	}
	cleaned := b.String()
	if len(cleaned) != recoveryCodeRawLen {
		return "", contracts.ErrMfaCodeInvalid
	}
	return cleaned[:4] + "-" + cleaned[4:], nil
}

// HashRecoveryCode 对恢复码执行归一化后计算 SHA-256 十六进制哈希。
func HashRecoveryCode(raw string) (string, error) {
	normalized, err := NormalizeRecoveryCode(raw)
	if err != nil {
		return "", err
	}
	return sha256Hex(normalized), nil
}

// ==============================
// 私有单组恢复码随机生成助手
// ==============================

func generateSingleRecoveryCode() (string, error) {
	buf := make([]byte, recoveryCodeRawLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate recovery code entropy: %w", err)
	}
	var out [recoveryCodeRawLen + 1]byte
	for i := 0; i < recoveryCodeRawLen; i++ {
		// alphabet 长度恰好为 32（2^5），按低 5 位映射零模偏差。
		ch := recoveryCodeAlphabet[buf[i]&0x1f]
		if i < 4 {
			out[i] = ch
		} else {
			out[i+1] = ch
		}
	}
	out[4] = '-'
	return string(out[:]), nil
}
