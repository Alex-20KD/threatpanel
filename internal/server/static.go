package server

import (
	"bytes"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

var webContentTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".htm":         "text/html; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".txt":         "text/plain; charset=utf-8",
	".xml":         "application/xml; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".jpeg":        "image/jpeg",
	".gif":         "image/gif",
	".webp":        "image/webp",
	".ico":         "image/x-icon",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".wasm":        "application/wasm",
	".webmanifest": "application/manifest+json",
}

func contentTypeFor(name string, data []byte) string {
	ext := strings.ToLower(path.Ext(name))
	if ct, ok := webContentTypes[ext]; ok {
		return ct
	}
	if ct := mime.TypeByExtension(ext); ct != "" {
		return ct
	}
	return http.DetectContentType(data)
}

// handleStatic serves the embedded single-page application. Hashed Vite
// assets under /assets/ are cached immutably; index.html and other root files
// are revalidated; extensionless routes fall back to index.html; missing
// assets or missing paths with an extension return 404.
func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "método no permitido")
		return
	}

	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" || name == "." {
		name = "index.html"
	}

	if strings.HasPrefix(name, "assets/") {
		s.serveWebFile(w, r, name, "public, max-age=31536000, immutable")
		return
	}

	if info, err := fs.Stat(s.webFS, name); err == nil && !info.IsDir() {
		s.serveWebFile(w, r, name, "no-cache")
		return
	}

	if path.Ext(name) != "" {
		writeError(w, http.StatusNotFound, "recurso no encontrado")
		return
	}

	// SPA fallback: client-side routes such as /stream or /sources.
	s.serveWebFile(w, r, "index.html", "no-cache")
}

// serveWebFile writes one file from WebFS with an explicit Content-Type via
// http.ServeContent (Range and conditional requests included). A missing file
// yields a 404 JSON error.
func (s *Server) serveWebFile(w http.ResponseWriter, r *http.Request, name, cacheControl string) {
	data, err := fs.ReadFile(s.webFS, name)
	if err != nil {
		writeError(w, http.StatusNotFound, "recurso no encontrado")
		return
	}
	var modTime time.Time
	if info, err := fs.Stat(s.webFS, name); err == nil {
		modTime = info.ModTime()
	}
	h := w.Header()
	h.Set("Content-Type", contentTypeFor(name, data))
	h.Set("Cache-Control", cacheControl)
	http.ServeContent(w, r, path.Base(name), modTime, bytes.NewReader(data))
}
