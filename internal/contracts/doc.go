// Package contracts 定义 VerdorHub 跨模块共享的领域实体、语义哨兵错误与抽象服务接口。
//
// 本包严格保持纯 Go 标准库依赖（零第三方包、零对其他 internal/* 的导入），
// 作为 storage、auth、token、directory、relay、transport、config 与 app 之间的稳定契约边界。
package contracts
