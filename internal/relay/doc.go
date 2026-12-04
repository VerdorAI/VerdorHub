// Package relay 实现 VerdorHub 的零知识中继内存核心，涵盖冻结的 Daemon 控制流信令编解码、
// 一次性双侧配对票据代理（TicketBroker）、1:1 WebSocket 二进制盲转发管线，
// 以及带 conn_gen 代际围栏的在线节点控制枢纽（DaemonControlHub）。
//
// 本包严守零知识与版本解耦红线：不依赖数据库驱动（gorm）、不感知 verdor.core.v1，
// 也不引入 Noise 或 yamux，仅对密文二进制帧做无状态双向转发。
package relay
