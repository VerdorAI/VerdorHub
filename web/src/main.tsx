/**
 * `[Web]` VerdorHub 内嵌纯管理前端 React 19 SPA 挂载入口。
 *
 * @remarks
 * 本入口运行于浏览器纯静态沙盒（构建产物输出至 `internal/webui/dist` 并由 `//go:embed` 托管），
 * 依据 `design/0033` 与 `spec/0008` 挂载根组件 {@link App} 至 `#root` 容器；
 * 不包含任何 Agent 工作台或 `verdor.core.v1` 协议代码。
 *
 * @packageDocumentation
 */

import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import './index.css';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
