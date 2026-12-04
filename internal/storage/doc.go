// Package storage 提供 VerdorHub 的 SQLite（默认）与 PostgreSQL（可选）双驱动持久化实现。
//
// 本包通过 bamboo-base-go 的纯 Go 数据库方言适配器装配 GORM 连接，
// 强制使用手工版本化 schema_migrations 建表与演进（严禁 AutoMigrate），
// 并在 SQLite 模式下通过单连接池、WAL 日志模式与进程内写锁串行化保障并发安全。
package storage
