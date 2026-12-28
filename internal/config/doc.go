// Package config 负责加载、校验与归一化 VerdorHub 运行时配置及敏感密钥文件。
//
// # 工程文档溯源
//
// 本包依据 design/0004 §二.5、design/0033、design/0085、spec/0004 与 runbook/0001 §2.4 实现配置策略、
// 环境变量映射及宿主机文件系统安全守卫。
//
// # 配置加载优先级
//
// 调用 [Load] 按以下确定性优先级叠加覆盖：
//
//   - 命令行参数（[LoadOptions.DataDir] / [LoadOptions.ListenAddr] / [LoadOptions.ConfigPath]）；
//   - VERDOR_HUB_* 环境变量（含 VERDOR_HUB_CONFIG、VERDOR_HUB_MFA_REQUIRED、VERDOR_HUB_WEBAUTHN_RP_* 等）；
//   - JSON 配置文件（默认位于 <data_dir>/config.json，缺省不报错）；
//   - 安全默认值（[DefaultConfig]：绑定 127.0.0.1:8787、closed_single_owner、mfa_required=true、
//     sqlite、单账号并发隧道默认配额 [DefaultMaxTunnelsPerAccount] = 32）。
//
// # 文件权限与安全基线
//
// 所有本地数据目录强制使用 [DirPerm]（0700）权限，配置文件、SQLite 数据库文件与自动生成的
// JWT 签名密钥文件强制使用 [FilePerm]（0600）权限，并通过 [RejectSymlink] 拒绝目标及直接父目录为符号链接。
// 跨域配置（security.cors_allowed_origins）严格校验精确 scheme://host[:port]，禁止通配符 "*"。
package config
