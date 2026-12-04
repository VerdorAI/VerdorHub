// Package app 基于 bamboo-base-go/application/v2 编排 VerdorHub 的完整运行态生命周期。
//
// 负责将 config、storage、auth、token、relay、directory 与 transport 装配为有序启停的插件图，
// 支持可选的环境变量首次主账号自动引导，并统一协调优雅关机预算。
package app
