// Package auth 实现 VerdorHub 的账号认证、密码哈希、短期 JWT 签发校验与可轮换刷新令牌业务。
//
// 本包强制执行安全认证基线：
//   - 密码统一使用 Argon2id（PHC 编码）加每用户独立 16 字节随机盐，常量时间比对，并在登录查无用户时执行虚拟校验防范时序侧信道；
//   - Access Token 使用 HS256 JWT，严格校验 SigningMethodHMAC 防止算法降级；
//   - Refresh Token 采用 vhr_* 高熵随机串与 SHA-256 落盘，支持单次原子轮换与重放检测整族吊销。
package auth
