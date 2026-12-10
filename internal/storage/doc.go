// Package storage 提供 VerdorHub 的 SQLite（默认）与 PostgreSQL（可选）双驱动持久化实现。
//
// # 工程文档溯源
//
// 本包依据 design/0004 §三.1、design/0033 §三.1、spec/0009 与 spec/0014 约束构建：
// 坚守纯 Go（CGO_ENABLED=0）零 mattn/go-sqlite3 基线，禁止使用 GORM AutoMigrate 隐式改表。
//
// # 双驱动装配与并发控制
//
// 通过 bamboo-base-go/plugins/database/v2 适配器装配底层连接池：
//
//   - SQLite 模式（默认）：使用纯 Go modernc.org/sqlite，强制单连接池、开启 WAL（非内存库）、
//     foreign_keys=ON 与 busy_timeout=5000，并通过进程内互斥锁（writeMu）串行化全部写入事务；
//     非内存数据库文件严格校验 0700 目录、0600 文件权限并拒绝符号链接；
//   - PostgreSQL 模式（可选）：使用纯 Go pgx/v5 适配器并配置标准连接池，多因子并发变更通过
//     SELECT ... FOR UPDATE 行级锁串行防竞态。
//
// # 手工版本化迁移（v1..v4）
//
// [DBStore.Migrate] 按序幂等执行 v1（账号、刷新令牌、Relay 令牌与节点目录）、v2（TOTP、Passkey 与恢复码）、
// v3（已废弃的旧版客户端配对表过渡结构）与 v4（design/0033 新增 daemon_pairing_codes、oauth_grants、
// oauth_auth_codes，作废遗留 scope='client' 会话并清理废弃旧表）。
package storage
