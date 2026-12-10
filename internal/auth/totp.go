package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 RFC 6238 TOTP 算法与加密落盘器
// ==============================

// TOTP RFC 6238 与密钥派生常量（依据 design/0033 与 runbook/0001 §5.4）。
const (
	TOTPPeriodSeconds = 30          // 标准 30 秒时间步长
	TOTPDigits        = 6           // 标准 6 位十进制验证码
	TOTPSkewSteps     = 1           // 允许 ±1 个步长（±30 秒）时钟漂移容错
	TOTPSecretBytes   = 20          // 160-bit 随机种子（RFC 4226 推荐）
	DefaultTOTPIssuer = "VerdorHub" // 验证器展示的默认发行方名称

	totpHKDFSalt = "verdor-hub-totp-key-salt-v1"          // HKDF 固定盐值
	totpHKDFInfo = "verdor-hub:totp-secret-encryption:v1" // HKDF 上下文隔离标识
)

var base32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

// TOTPCipher 负责使用从主密钥经 HKDF-SHA256 派生的独立 AES-256-GCM 密钥加密与解密 TOTP 种子。
type TOTPCipher struct {
	aead cipher.AEAD // AES-256-GCM 认证加密原语
}

// NewTOTPCipher 使用 HKDF-SHA256 从至少 32 字节的主密钥派生独立 AES-256-GCM 加密器。
func NewTOTPCipher(masterSecret []byte) (*TOTPCipher, error) {
	if len(masterSecret) < MinJWTSecretBytes {
		return nil, fmt.Errorf("%w: master secret for TOTP cipher must be at least %d bytes", contracts.ErrConfigInvalid, MinJWTSecretBytes)
	}
	derived, err := hkdf.Key(sha256.New, masterSecret, []byte(totpHKDFSalt), totpHKDFInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive totp encryption key: %w", err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init aes-gcm: %w", err)
	}
	return &TOTPCipher{aead: aead}, nil
}

// EncryptSecret 使用 AES-256-GCM 加密 TOTP 原始种子字节，并将 userID 绑定为 AAD 防跨账号密文移植。
func (c *TOTPCipher) EncryptSecret(userID string, plaintext []byte) (ciphertext, nonce []byte, err error) {
	if c == nil || c.aead == nil {
		return nil, nil, fmt.Errorf("%w: totp cipher is not initialized", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(userID) == "" || len(plaintext) == 0 {
		return nil, nil, fmt.Errorf("%w: user_id and totp secret are required", contracts.ErrInvalidArgument)
	}
	nonce = make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate totp nonce: %w", err)
	}
	ciphertext = c.aead.Seal(nil, nonce, plaintext, []byte(userID))
	return ciphertext, nonce, nil
}

// DecryptSecret 使用与加密时一致的 userID AAD 解密并鉴权 TOTP 原始种子字节。
func (c *TOTPCipher) DecryptSecret(userID string, ciphertext, nonce []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, fmt.Errorf("%w: totp cipher is not initialized", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(userID) == "" || len(ciphertext) == 0 || len(nonce) != c.aead.NonceSize() {
		return nil, fmt.Errorf("%w: invalid totp ciphertext or nonce", contracts.ErrInvalidArgument)
	}
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, []byte(userID))
	if err != nil {
		return nil, fmt.Errorf("decrypt totp secret failed: %w", err)
	}
	return plaintext, nil
}

// GenerateTOTPSecret 生成 160-bit 随机 TOTP 种子及其无填充大写 Base32 编码文本。
func GenerateTOTPSecret() (raw []byte, secretBase32 string, err error) {
	raw = make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("generate totp secret entropy: %w", err)
	}
	return raw, base32NoPadding.EncodeToString(raw), nil
}

// BuildOTPAuthURI 按 Key Uri Format 构造标准 otpauth://totp/ 二维码链接。
func BuildOTPAuthURI(issuer, accountName, secretBase32 string) string {
	iss := strings.TrimSpace(issuer)
	if iss == "" {
		iss = DefaultTOTPIssuer
	}
	acct := strings.TrimSpace(accountName)
	label := url.PathEscape(iss) + ":" + url.PathEscape(acct)
	q := url.Values{}
	q.Set("secret", secretBase32)
	q.Set("issuer", iss)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPStepForTime 返回给定时刻对应的 RFC 6238 30 秒时间步长（floor(unix / 30)）。
func TOTPStepForTime(at time.Time) int64 {
	return at.UTC().Unix() / TOTPPeriodSeconds
}

// GenerateTOTPCode 计算给定种子在指定时刻的 6 位 RFC 6238 动态码与对应时间步长。
func GenerateTOTPCode(secret []byte, at time.Time) (code string, step int64) {
	step = TOTPStepForTime(at)
	return GenerateTOTPCodeForStep(secret, step), step
}

// GenerateTOTPCodeForStep 按 RFC 4226 HMAC-SHA1 动态截断算法计算指定时间步长的 6 位十进制验证码。
func GenerateTOTPCodeForStep(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	return fmt.Sprintf("%06d", truncated%1_000_000)
}

// VerifyTOTPCode 在 [step-skew, step+skew] 窗口内以常量时间比对 6 位 TOTP 验证码。
//
// 校验通过返回命中的时间步长与 true，供调用方执行 last_used_step 防重放推进。
func VerifyTOTPCode(secret []byte, rawCode string, at time.Time, skew int64) (matchedStep int64, ok bool) {
	normalized, valid := normalizeTOTPCode(rawCode)
	if !valid || len(secret) == 0 {
		return 0, false
	}
	if skew < 0 {
		skew = 0
	}

	currentStep := TOTPStepForTime(at)
	codeBytes := []byte(normalized)

	var (
		found     bool
		foundStep int64
	)
	for delta := -skew; delta <= skew; delta++ {
		candidateStep := currentStep + delta
		if candidateStep < 0 {
			continue
		}
		expected := GenerateTOTPCodeForStep(secret, candidateStep)
		if subtle.ConstantTimeCompare(codeBytes, []byte(expected)) == 1 && !found {
			found = true
			foundStep = candidateStep
		}
	}
	return foundStep, found
}

// ==============================
// 私有 TOTP 码清洗助手
// ==============================

func normalizeTOTPCode(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(TOTPDigits)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == ' ' || ch == '-' || ch == '\t' || ch == '\r' || ch == '\n' {
			continue
		}
		if ch < '0' || ch > '9' {
			return "", false
		}
		b.WriteByte(ch)
	}
	cleaned := b.String()
	return cleaned, len(cleaned) == TOTPDigits
}
