package webui

import (
	"embed"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var embeddedDist embed.FS

//go:embed fallback.html
var fallbackHTML []byte

// ==============================
// 导出内嵌 Web 管理控制台 HTTP 处理器
// ==============================

// Handler 返回挂载于 VerdorHub 根路径的只读静态管理前端处理器（依据 design/0033 与 runbook/0001 §3）。
//
// 路由行为：
//   - 仅放行 GET / HEAD 请求，且拒绝 /verdor.* / /bridge/* 等协议路径以免混淆 API 报错；
//   - 精确命中 dist 内静态资源（如 /assets/*.js）时直接输出并附强不可变缓存头；
//   - /assets/* 或带扩展名资源缺失时明确返回 404，绝不回落 HTML；
//   - 其余前端路由（如 /、/oauth/authorize）返回 index.html（若仅源码编译未构建前端则回落 fallback.html，no-store）。
func Handler() http.Handler {
	sub, err := fs.Sub(embeddedDist, "dist")
	if err != nil {
		panic("webui: embedded dist missing: " + err.Error())
	}
	return newHandlerFromFS(sub, fallbackHTML)
}

// ==============================
// 私有嵌入式文件路由与安全响应头助手
// ==============================

func newHandlerFromFS(dist fs.FS, fallback []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/verdor.") || strings.HasPrefix(r.URL.Path, "/bridge/") {
			http.NotFound(w, r)
			return
		}

		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath == "" || cleanPath == "." {
			serveIndexHTML(w, r, dist, fallback)
			return
		}

		if f, err := dist.Open(cleanPath); err == nil {
			info, statErr := f.Stat()
			if statErr == nil && !info.IsDir() {
				_ = f.Close()
				serveStaticFile(w, r, dist, cleanPath)
				return
			}
			_ = f.Close()
		}

		// 明确缺失的静态构建资产返回 404，防止 Vite chunk 404 回落 HTML 引发 MIME 错误。
		if strings.HasPrefix(cleanPath, "assets/") || strings.Contains(path.Base(cleanPath), ".") {
			http.NotFound(w, r)
			return
		}

		serveIndexHTML(w, r, dist, fallback)
	})
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

func serveStaticFile(w http.ResponseWriter, r *http.Request, dist fs.FS, filePath string) {
	setSecurityHeaders(w)
	if strings.HasPrefix(filePath, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	http.ServeFileFS(w, r, dist, filePath)
}

func serveIndexHTML(w http.ResponseWriter, r *http.Request, dist fs.FS, fallback []byte) {
	var data []byte
	if f, err := dist.Open("index.html"); err == nil {
		defer func() { _ = f.Close() }()
		readBytes, readErr := io.ReadAll(f)
		if readErr != nil {
			http.Error(w, "failed to load hub ui", http.StatusInternalServerError)
			return
		}
		data = readBytes
	} else if len(fallback) > 0 {
		data = fallback
	} else {
		http.NotFound(w, r)
		return
	}

	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}
