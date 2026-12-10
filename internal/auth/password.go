package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 Argon2id 参数基线与密码哈希函数
// ==============================

// Argon2id 密码哈希参数与口令长度边界常量（依据 design/0004 §二.3 与 spec/0014 锁定）。
const (
	Argon2Memory     uint32 = 64 * 1024 // 64 MiB（65536 KiB）
	Argon2Time       uint32 = 3         // 迭代次数
	Argon2Threads    uint8  = 1         // 并行度
	Argon2KeyLen     uint32 = 32        // 输出密钥长度（字节）
	Argon2SaltLen           = 16        // 每密码独立随机盐长度（字节）
	MinPasswordBytes        = 8         // 明文密码最短字节数
	MaxPasswordBytes        = 256       // 明文密码最长字节数
)

// dummyPasswordHash 为预构造的标准参数 PHC 哈希（16 字节盐 + 32 字节摘要），
// 仅在登录查无账号时执行同等成本的 Argon2id 计算以缓解用户名枚举时序侧信道。
const dummyPasswordHash = "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// HashPassword 使用 Argon2id 与 16 字节密码学随机盐对明文密码进行哈希，
// 返回标准 PHC 格式编码串（$argon2id$v=19$m=65536,t=3,p=1$<b64-salt>$<b64-hash>）。
//
// 密码长度须在 [MinPasswordBytes, MaxPasswordBytes] 字节区间内，否则返回 [contracts.ErrInvalidArgument]。
func HashPassword(password string) (string, error) {
	if err := validatePasswordLength(password); err != nil {
		return "", err
	}

	salt := make([]byte, Argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}

	derived := argon2.IDKey(
		[]byte(password),
		salt,
		Argon2Time,
		Argon2Memory,
		Argon2Threads,
		Argon2KeyLen,
	)

	encodedSalt := base64.RawStdEncoding.EncodeToString(salt)
	encodedHash := base64.RawStdEncoding.EncodeToString(derived)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		Argon2Memory,
		Argon2Time,
		Argon2Threads,
		encodedSalt,
		encodedHash,
	), nil
}

// VerifyPassword 解析标准 PHC 编码的 Argon2id 密码哈希，并使用常量时间比对验证明文密码是否匹配。
func VerifyPassword(encodedHash, password string) (bool, error) {
	params, salt, expectedHash, err := parsePHCArgon2id(encodedHash)
	if err != nil {
		return false, err
	}

	derived := argon2.IDKey(
		[]byte(password),
		salt,
		params.timeCost,
		params.memory,
		params.threads,
		uint32(len(expectedHash)),
	)
	matched := subtle.ConstantTimeCompare(derived, expectedHash) == 1
	return matched, nil
}

// ==============================
// 私有密码校验与 PHC 解析助手
// ==============================

type argon2Params struct {
	memory   uint32
	timeCost uint32
	threads  uint8
}

func validatePasswordLength(password string) error {
	n := len(password)
	if n < MinPasswordBytes || n > MaxPasswordBytes {
		return fmt.Errorf(
			"%w: password length must be between %d and %d bytes",
			contracts.ErrInvalidArgument,
			MinPasswordBytes,
			MaxPasswordBytes,
		)
	}
	return nil
}

func parsePHCArgon2id(encoded string) (argon2Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return argon2Params{}, nil, nil, errors.New("invalid argon2id PHC hash format")
	}

	versionStr, ok := strings.CutPrefix(parts[2], "v=")
	if !ok {
		return argon2Params{}, nil, nil, errors.New("missing argon2id version field")
	}
	version, err := strconv.Atoi(versionStr)
	if err != nil || version != argon2.Version {
		return argon2Params{}, nil, nil, fmt.Errorf("unsupported argon2id version %q", parts[2])
	}

	var (
		params argon2Params
		hasM   bool
		hasT   bool
		hasP   bool
	)
	for _, kv := range strings.Split(parts[3], ",") {
		key, val, found := strings.Cut(kv, "=")
		if !found {
			return argon2Params{}, nil, nil, fmt.Errorf("invalid argon2id parameter %q", kv)
		}
		parsed, convErr := strconv.ParseUint(val, 10, 32)
		if convErr != nil || parsed == 0 {
			return argon2Params{}, nil, nil, fmt.Errorf("invalid argon2id parameter value %q", kv)
		}
		switch key {
		case "m":
			params.memory = uint32(parsed)
			hasM = true
		case "t":
			params.timeCost = uint32(parsed)
			hasT = true
		case "p":
			if parsed > 255 {
				return argon2Params{}, nil, nil, fmt.Errorf("argon2id parallelism out of range: %d", parsed)
			}
			params.threads = uint8(parsed)
			hasP = true
		default:
			return argon2Params{}, nil, nil, fmt.Errorf("unknown argon2id parameter %q", key)
		}
	}
	if !hasM || !hasT || !hasP {
		return argon2Params{}, nil, nil, errors.New("incomplete argon2id parameters")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return argon2Params{}, nil, nil, errors.New("invalid argon2id salt encoding")
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) == 0 {
		return argon2Params{}, nil, nil, errors.New("invalid argon2id hash encoding")
	}

	return params, salt, expectedHash, nil
}
