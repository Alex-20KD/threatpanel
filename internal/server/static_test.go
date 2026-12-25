package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func indexBytes(env *testEnv) []byte {
	return env.webFS["index.html"].Data
}

func TestStaticIndexAndAssets(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)
	index := indexBytes(env)
	js := env.webFS["assets/app-abc123.js"].Data
	css := env.webFS["assets/app-abc123.css"].Data
	svg := env.webFS["favicon.svg"].Data

	cases := []struct {
		name       string
		path       string
		wantBody   []byte
		wantCT     string
		wantCache  string
		wantRanges string
	}{
		{"raíz", "/", index, "text/html; charset=utf-8", "no-cache", "bytes"},
		{"index explícito", "/index.html", index, "text/html; charset=utf-8", "no-cache", "bytes"},
		{"asset js", "/assets/app-abc123.js", js, "text/javascript; charset=utf-8", "public, max-age=31536000, immutable", "bytes"},
		{"asset css", "/assets/app-abc123.css", css, "text/css; charset=utf-8", "public, max-age=31536000, immutable", "bytes"},
		{"favicon", "/favicon.svg", svg, "image/svg+xml", "no-cache", "bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.get(t, tc.path)
			expectStatus(t, resp, body, http.StatusOK)
			if string(body) != string(tc.wantBody) {
				t.Fatalf("cuerpo=%q, se esperaba %q", body, tc.wantBody)
			}
			if got := resp.Header.Get("Content-Type"); got != tc.wantCT {
				t.Fatalf("Content-Type=%q, se esperaba %q", got, tc.wantCT)
			}
			if got := resp.Header.Get("Cache-Control"); got != tc.wantCache {
				t.Fatalf("Cache-Control=%q, se esperaba %q", got, tc.wantCache)
			}
			if got := resp.Header.Get("Accept-Ranges"); got != tc.wantRanges {
				t.Fatalf("Accept-Ranges=%q, se esperaba %q", got, tc.wantRanges)
			}
			if resp.Header.Get("Last-Modified") == "" {
				t.Fatal("falta Last-Modified")
			}
			checkSecurityHeaders(t, resp.Header)
		})
	}
}

func TestStaticConditionalAndRange(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)
	index := indexBytes(env)
	js := env.webFS["assets/app-abc123.js"].Data

	// If-Modified-Since igual al ModTime → 304 sin cuerpo.
	since := testNow.UTC().Format(http.TimeFormat)
	resp, body := h.raw(t, http.MethodGet, "/", "", map[string]string{"If-Modified-Since": since})
	expectStatus(t, resp, body, http.StatusNotModified)
	if len(body) != 0 {
		t.Fatalf("304 no debe llevar cuerpo: %q", body)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control en 304=%q", got)
	}
	checkSecurityHeaders(t, resp.Header)

	// If-Modified-Since posterior también → 304.
	future := testNow.Add(24 * time.Hour).UTC().Format(http.TimeFormat)
	resp, body = h.raw(t, http.MethodGet, "/assets/app-abc123.js", "", map[string]string{"If-Modified-Since": future})
	expectStatus(t, resp, body, http.StatusNotModified)
	if got := resp.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("Cache-Control en 304 de asset=%q", got)
	}

	// If-Modified-Since anterior → 200 completo.
	old := testNow.Add(-time.Hour).UTC().Format(http.TimeFormat)
	resp, body = h.raw(t, http.MethodGet, "/", "", map[string]string{"If-Modified-Since": old})
	expectStatus(t, resp, body, http.StatusOK)
	if string(body) != string(index) {
		t.Fatalf("cuerpo tras IMS antiguo=%q", body)
	}

	// Range válido → 206 con Content-Range y el tipo/caché correctos.
	resp, body = h.raw(t, http.MethodGet, "/assets/app-abc123.js", "", map[string]string{"Range": "bytes=0-6"})
	expectStatus(t, resp, body, http.StatusPartialContent)
	if string(body) != "console" {
		t.Fatalf("cuerpo range=%q, se esperaba %q", body, "console")
	}
	if got := resp.Header.Get("Content-Range"); got != "bytes 0-6/"+strconv.Itoa(len(js)) {
		t.Fatalf("Content-Range=%q, se esperaba bytes 0-6/%d", got, len(js))
	}
	if got := resp.Header.Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Fatalf("Content-Type en range=%q", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("Cache-Control en range=%q", got)
	}
	checkSecurityHeaders(t, resp.Header)

	// Range insatisfacible → 416.
	resp, body = h.raw(t, http.MethodGet, "/assets/app-abc123.js", "", map[string]string{"Range": "bytes=99999-100000"})
	expectStatus(t, resp, body, http.StatusRequestedRangeNotSatisfiable)
	if got := resp.Header.Get("Content-Range"); got != "bytes */"+strconv.Itoa(len(js)) {
		t.Fatalf("Content-Range en 416=%q", got)
	}

	// HEAD: cabecera Content-Length y sin cuerpo.
	for _, tc := range []struct {
		path string
		data []byte
		ct   string
	}{
		{"/assets/app-abc123.js", js, "text/javascript; charset=utf-8"},
		{"/", index, "text/html; charset=utf-8"},
	} {
		resp, body := h.raw(t, http.MethodHead, tc.path, "", nil)
		expectStatus(t, resp, body, http.StatusOK)
		if len(body) != 0 {
			t.Fatalf("HEAD %s devolvió cuerpo: %q", tc.path, body)
		}
		if resp.ContentLength != int64(len(tc.data)) {
			t.Fatalf("HEAD %s Content-Length=%d, se esperaba %d", tc.path, resp.ContentLength, len(tc.data))
		}
		if got := resp.Header.Get("Content-Type"); got != tc.ct {
			t.Fatalf("HEAD %s Content-Type=%q", tc.path, got)
		}
	}
}

func TestStaticSPAFallbackAndContentTypes(t *testing.T) {
	env := newTestEnv(t, nil)
	// Ficheros adicionales: extensión desconocida y fichero sin extensión.
	env.webFS["blob.tpbin"] = &fstest.MapFile{
		Data:    []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x00},
		ModTime: testNow,
	}
	env.webFS["LICENSE"] = &fstest.MapFile{Data: []byte("MIT License\n"), ModTime: testNow}
	h := env.startHTTP(t)
	index := indexBytes(env)

	for _, path := range []string{"/stream", "/items/abc", "/foo/bar", "/settings/", "/items/abc/", "/assets"} {
		t.Run("fallback "+path, func(t *testing.T) {
			resp, body := h.get(t, path)
			expectStatus(t, resp, body, http.StatusOK)
			if string(body) != string(index) {
				t.Fatalf("fallback %s devolvió %q", path, body)
			}
			if got := resp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
				t.Fatalf("Content-Type=%q", got)
			}
			if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
				t.Fatalf("Cache-Control=%q, no debe ser inmutable", got)
			}
			checkSecurityHeaders(t, resp.Header)
		})
	}

	// HEAD de una ruta SPA.
	resp, body := h.raw(t, http.MethodHead, "/stream", "", nil)
	expectStatus(t, resp, body, http.StatusOK)
	if len(body) != 0 || resp.ContentLength != int64(len(index)) {
		t.Fatalf("HEAD /stream len=%d content-length=%d", len(body), resp.ContentLength)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("HEAD /stream Content-Type=%q", got)
	}

	// Extensión desconocida presente en WebFS: DetectContentType (PNG).
	resp, body = h.get(t, "/blob.tpbin")
	expectStatus(t, resp, body, http.StatusOK)
	if got := resp.Header.Get("Content-Type"); got != "image/png" {
		t.Fatalf("Content-Type blob=%q, se esperaba image/png", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control blob=%q", got)
	}

	// Fichero sin extensión existente: se sirve él mismo, no index.
	resp, body = h.get(t, "/LICENSE")
	expectStatus(t, resp, body, http.StatusOK)
	if string(body) != "MIT License\n" {
		t.Fatalf("LICENSE=%q", body)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/plain; charset=utf-8" {
		t.Fatalf("Content-Type LICENSE=%q", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control LICENSE=%q", got)
	}
}

func TestStaticMissingAndMethods(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)

	missing := []string{
		"/assets/missing.js",
		"/assets/missing",
		"/assets/app-abc123.js/extra",
		"/missing.js",
		"/robots.txt",
		"/favicon.ico",
	}
	for _, path := range missing {
		t.Run("404 "+path, func(t *testing.T) {
			resp, body := h.get(t, path)
			expectAPIError(t, resp, body, http.StatusNotFound, "recurso no encontrado")
			checkSecurityHeaders(t, resp.Header)
		})
	}

	// La API desconocida tampoco cae al fallback de la SPA.
	resp, body := h.get(t, "/api/no-existe")
	expectAPIError(t, resp, body, http.StatusNotFound, "endpoint no encontrado")

	// Métodos no soportados en estáticos → 405 JSON con Allow.
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/"},
		{http.MethodPut, "/stream"},
		{http.MethodDelete, "/assets/app-abc123.js"},
		{http.MethodPatch, "/favicon.svg"},
	} {
		t.Run("405 "+c.method+" "+c.path, func(t *testing.T) {
			resp, body := h.raw(t, c.method, c.path, "", nil)
			expectAPIError(t, resp, body, http.StatusMethodNotAllowed, "método no permitido")
			if got := resp.Header.Get("Allow"); got != "GET, HEAD" {
				t.Fatalf("Allow=%q, se esperaba %q", got, "GET, HEAD")
			}
			checkSecurityHeaders(t, resp.Header)
		})
	}

	// Travesía con .. dentro de /assets/ no debe dar caché inmutable.
	t.Run("travesía directa en handleStatic", func(t *testing.T) {
		cases := []struct {
			path      string
			wantBody  []byte
			wantCT    string
			wantCache string
		}{
			{"/assets/../index.html", indexBytes(env), "text/html; charset=utf-8", "no-cache"},
			{"/assets/../favicon.svg", env.webFS["favicon.svg"].Data, "image/svg+xml", "no-cache"},
			{"/assets/../assets/app-abc123.js", env.webFS["assets/app-abc123.js"].Data, "text/javascript; charset=utf-8", "public, max-age=31536000, immutable"},
			{"/../index.html", indexBytes(env), "text/html; charset=utf-8", "no-cache"},
		}
		for _, tc := range cases {
			req := httptest.NewRequest(http.MethodGet, "http://panel.example"+tc.path, nil)
			rec := httptest.NewRecorder()
			env.srv.handleStatic(rec, req)
			res := rec.Result()
			body := rec.Body.Bytes()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s: status=%d body=%q", tc.path, res.StatusCode, body)
			}
			if string(body) != string(tc.wantBody) {
				t.Fatalf("%s: cuerpo inesperado %q", tc.path, body)
			}
			if got := res.Header.Get("Content-Type"); got != tc.wantCT {
				t.Fatalf("%s: Content-Type=%q", tc.path, got)
			}
			if got := res.Header.Get("Cache-Control"); got != tc.wantCache {
				t.Fatalf("%s: Cache-Control=%q, se esperaba %q", tc.path, got, tc.wantCache)
			}
		}
	})

	// A través del mux en vivo: ServeMux limpia la ruta con 301 y el cliente
	// acaba en index.html con no-cache.
	t.Run("travesía vía mux", func(t *testing.T) {
		resp, body := h.get(t, "/assets/../index.html")
		expectStatus(t, resp, body, http.StatusOK)
		if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("Cache-Control=%q", got)
		}
		if resp.Request == nil || resp.Request.URL.Path != "/index.html" {
			t.Fatalf("ruta final inesperada: %v", resp.Request.URL)
		}
	})
}

func TestStaticEmptyWebFS(t *testing.T) {
	env := newTestEnv(t, nil)
	env.srv.webFS = fstest.MapFS{}
	h := env.startHTTP(t)

	for _, path := range []string{"/", "/index.html", "/stream", "/assets/app-abc123.js"} {
		resp, body := h.get(t, path)
		expectAPIError(t, resp, body, http.StatusNotFound, "recurso no encontrado")
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("%s devolvió HTML con WebFS vacío", path)
		}
	}
}
