package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
)

func checkSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'self'",
		"form-action 'self'",
		"frame-ancestors 'none'",
	} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP %q no contiene %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("CSP no debe permitir unsafe-eval: %q", csp)
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q", got)
	}
	if got := h.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options=%q", got)
	}
	if got := h.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy=%q", got)
	}
	if got := h.Get("Permissions-Policy"); got == "" {
		t.Fatal("falta Permissions-Policy")
	}
	if got := h.Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Fatalf("COOP=%q", got)
	}
	if got := h.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("CORP=%q", got)
	}
}

func TestNewValidation(t *testing.T) {
	env := newTestEnv(t, nil)

	if _, err := New(Options{Engine: env.eng, Config: env.cfg}); err == nil {
		t.Fatal("New sin store debería fallar")
	}
	if _, err := New(Options{Store: env.st, Config: env.cfg}); err == nil {
		t.Fatal("New sin motor debería fallar")
	}

	bad := config.Default()
	bad.Server.Listen = "0.0.0.0:8787"
	_, err := New(Options{Store: env.st, Engine: env.eng, Config: bad, WebFS: env.webFS})
	if err == nil || !strings.Contains(err.Error(), "configuración inválida") {
		t.Fatalf("New con config inválida debería fallar, err=%v", err)
	}

	ok := config.Default()
	ok.Server.Listen = "0.0.0.0:8787"
	ok.Auth.Password = "clave-segura"
	srv, err := New(Options{
		Store: env.st, Engine: env.eng, Config: ok, WebFS: env.webFS, Logger: quietLogger(), Now: env.clock.Now,
	})
	if err != nil {
		t.Fatalf("New con config válida: %v", err)
	}
	if srv.version != "dev" {
		t.Fatalf("version por defecto=%q, se esperaba dev", srv.version)
	}
	if !srv.authRequired {
		t.Fatal("authRequired debería ser true con contraseña")
	}
}

func TestHealthEndpointAndHeaders(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)

	resp, body := h.get(t, "/api/health")
	expectStatus(t, resp, body, http.StatusOK)
	if got := resp.Header.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type=%q", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q", got)
	}
	checkSecurityHeaders(t, resp.Header)

	hr := decodeJSONBody[healthResponse](t, body)
	if hr.Status != "ok" || hr.Version != testVersion {
		t.Fatalf("health=%+v", hr)
	}
	if !hr.Time.Equal(testNow) {
		t.Fatalf("health time=%v, se esperaba %v", hr.Time, testNow)
	}
}

func TestProtectedEndpointsRequireAuth(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.Password = "contraseña correcta 123"
	})
	h := env.startHTTP(t)

	checks := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/stats", ""},
		{http.MethodGet, "/api/geo", ""},
		{http.MethodGet, "/api/sources", ""},
		{http.MethodPost, "/api/sources/phishstats/poll", ""},
		{http.MethodGet, "/api/items", ""},
		{http.MethodGet, "/api/items/abc", ""},
		{http.MethodPatch, "/api/items/abc/triage", `{"status":"reviewing"}`},
		{http.MethodGet, "/api/lookup?q=1.2.3.4", ""},
		{http.MethodGet, "/api/kev", ""},
		{http.MethodGet, "/api/attack/tactics", ""},
		{http.MethodGet, "/api/attack/techniques", ""},
		{http.MethodGet, "/api/alerts", ""},
		{http.MethodPost, "/api/alerts/read-all", ""},
		{http.MethodPost, "/api/alerts/abc/read", ""},
		{http.MethodGet, "/api/rules", ""},
		{http.MethodPost, "/api/rules", `{"name":"x"}`},
		{http.MethodPut, "/api/rules/abc", `{"name":"x"}`},
		{http.MethodDelete, "/api/rules/abc", ""},
		{http.MethodPost, "/api/prune", ""},
		{http.MethodGet, "/api/stream", ""},
	}
	for _, c := range checks {
		headers := map[string]string{}
		if c.body != "" {
			headers["Content-Type"] = "application/json"
		}
		resp, body := h.raw(t, c.method, c.path, c.body, headers)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s: status=%d, se esperaba 401 (cuerpo=%q)", c.method, c.path, resp.StatusCode, body)
			continue
		}
		expectAPIError(t, resp, body, http.StatusUnauthorized, "no autenticado")
	}

	// Los endpoints públicos siguen respondiendo sin sesión.
	resp, body := h.get(t, "/api/health")
	expectStatus(t, resp, body, http.StatusOK)
	resp, body = h.get(t, "/api/auth/status")
	expectStatus(t, resp, body, http.StatusOK)
	st := decodeJSONBody[authStatusResponse](t, body)
	if !st.AuthRequired || st.Authenticated || st.Version != testVersion {
		t.Fatalf("auth/status=%+v", st)
	}
}

func TestLoginLogoutFlow(t *testing.T) {
	const password = "contraseña correcta 123"
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.Password = password
	})
	h := env.startHTTP(t)

	// Contraseña incorrecta: 401 y sin cookie.
	resp, body := h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: "mala"}, nil)
	expectAPIError(t, resp, body, http.StatusUnauthorized, "contraseña incorrecta")
	if len(resp.Cookies()) != 0 {
		t.Fatalf("no debería emitir cookie en login fallido: %+v", resp.Cookies())
	}

	// Campo desconocido: JSON estricto → 400.
	resp, body = h.raw(t, http.MethodPost, "/api/auth/login", `{"password":"x","extra":1}`, map[string]string{"Content-Type": "application/json"})
	expectAPIError(t, resp, body, http.StatusBadRequest, "JSON inválido")

	// Login correcto.
	resp, body = h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: password}, nil)
	expectStatus(t, resp, body, http.StatusOK)
	lr := decodeJSONBody[loginResponse](t, body)
	if !lr.OK || !lr.Authenticated {
		t.Fatalf("login=%+v", lr)
	}
	if want := testNow.Add(24 * time.Hour); !lr.ExpiresAt.Equal(want) {
		t.Fatalf("ExpiresAt=%v, se esperaba %v", lr.ExpiresAt, want)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName {
		t.Fatalf("cookies de sesión inesperadas: %+v", cookies)
	}
	ck := cookies[0]
	if ck.Value == "" || !strings.Contains(ck.Value, ".") {
		t.Fatalf("token de sesión inesperado: %q", ck.Value)
	}
	if !ck.HttpOnly || ck.Secure {
		t.Fatalf("flags HttpOnly=%v Secure=%v (sobre HTTP Secure debe ser false)", ck.HttpOnly, ck.Secure)
	}
	if ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.MaxAge != 86400 {
		t.Fatalf("atributos de cookie inesperados: %+v", ck)
	}
	if !ck.Expires.Equal(lr.ExpiresAt) {
		t.Fatalf("Expires de cookie=%v, se esperaba %v", ck.Expires, lr.ExpiresAt)
	}
	token := ck.Value

	// Con la cookie (jar): status autenticado y endpoints protegidos accesibles.
	resp, body = h.get(t, "/api/auth/status")
	expectStatus(t, resp, body, http.StatusOK)
	st := decodeJSONBody[authStatusResponse](t, body)
	if !st.AuthRequired || !st.Authenticated {
		t.Fatalf("auth/status tras login=%+v", st)
	}
	resp, body = h.get(t, "/api/stats")
	expectStatus(t, resp, body, http.StatusOK)
	resp, body = h.get(t, "/api/rules")
	expectStatus(t, resp, body, http.StatusOK)

	// Token manipulado → 401.
	bad := token[:len(token)-1] + "A"
	if bad == token {
		bad = token[:len(token)-1] + "B"
	}
	req, _ := http.NewRequest(http.MethodGet, h.base+"/api/stats", nil)
	req.Header.Set("Cookie", sessionCookieName+"="+bad)
	if resp2, err := h.client.Do(req); err != nil {
		t.Fatalf("petición con cookie manipulada: %v", err)
	} else {
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusUnauthorized {
			t.Fatalf("cookie manipulada: status=%d, se esperaba 401", resp2.StatusCode)
		}
	}

	// Token caducado según el reloj del servidor → 401.
	env.clock.Advance(24*time.Hour + time.Second)
	req, _ = http.NewRequest(http.MethodGet, h.base+"/api/stats", nil)
	req.Header.Set("Cookie", sessionCookieName+"="+token)
	if resp2, err := h.client.Do(req); err != nil {
		t.Fatalf("petición con cookie caducada: %v", err)
	} else {
		resp2.Body.Close()
		if resp2.StatusCode != http.StatusUnauthorized {
			t.Fatalf("cookie caducada: status=%d, se esperaba 401", resp2.StatusCode)
		}
	}
	env.clock.Advance(-24*time.Hour - time.Second)

	// Logout limpia la cookie y corta el acceso.
	resp, body = h.post(t, "/api/auth/logout")
	expectStatus(t, resp, body, http.StatusOK)
	if okr := decodeJSONBody[okResponse](t, body); !okr.OK {
		t.Fatalf("logout=%+v", okr)
	}
	var cleared *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			cleared = c
		}
	}
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("cookie de logout no limpiada: %+v", cleared)
	}
	resp, body = h.get(t, "/api/stats")
	expectAPIError(t, resp, body, http.StatusUnauthorized, "no autenticado")
}

func TestLoginCookieSecureBehindProxy(t *testing.T) {
	const password = "clave-https"
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.Password = password
	})
	h := env.startHTTP(t)

	resp, body := h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: password},
		map[string]string{"X-Forwarded-Proto": "https"})
	expectStatus(t, resp, body, http.StatusOK)
	cookies := resp.Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("cookie tras proxy HTTPS debería ser Secure+HttpOnly: %+v", cookies)
	}

	// Un valor distinto de https no activa Secure.
	resp, body = h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: password},
		map[string]string{"X-Forwarded-Proto": "http"})
	expectStatus(t, resp, body, http.StatusOK)
	if ck := resp.Cookies(); len(ck) != 1 || ck[0].Secure {
		t.Fatalf("cookie con X-Forwarded-Proto http no debe ser Secure: %+v", ck)
	}
}

func TestLoginRateLimit(t *testing.T) {
	const password = "clave-rate-limit"
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.Password = password
	})
	h := env.startHTTP(t)

	for i := 0; i < loginMaxAttempts; i++ {
		resp, body := h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: "mala"}, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("intento %d: status=%d (cuerpo=%q)", i+1, resp.StatusCode, body)
		}
	}

	// Bloqueado incluso con la contraseña correcta.
	resp, body := h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: password}, nil)
	expectAPIError(t, resp, body, http.StatusTooManyRequests, "demasiados intentos")
	if got := resp.Header.Get("Retry-After"); got != "300" {
		t.Fatalf("Retry-After=%q, se esperaba 300", got)
	}

	// Antes de 5 minutos sigue bloqueado.
	env.clock.Advance(loginBlock - time.Second)
	resp, body = h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: password}, nil)
	expectAPIError(t, resp, body, http.StatusTooManyRequests, "demasiados intentos")

	// Cumplido el bloqueo, la contraseña correcta entra y limpia el contador.
	env.clock.Advance(time.Second)
	resp, body = h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: password}, nil)
	expectStatus(t, resp, body, http.StatusOK)
	if lr := decodeJSONBody[loginResponse](t, body); !lr.Authenticated {
		t.Fatalf("login tras bloqueo=%+v", lr)
	}

	// Un login correcto reinicia los fallos: 4 fallos + éxito + 4 fallos no bloquea.
	h2 := env.startHTTP(t)
	for round := 0; round < 2; round++ {
		for i := 0; i < loginMaxAttempts-1; i++ {
			resp, body = h2.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: "mala"}, nil)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("ronda %d fallo %d: status=%d (cuerpo=%q)", round, i+1, resp.StatusCode, body)
			}
		}
		resp, body = h2.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: password}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("ronda %d: login correcto status=%d (cuerpo=%q)", round, resp.StatusCode, body)
		}
	}
}

func TestLoginRateLimitWindowResetAndPerIP(t *testing.T) {
	const password = "clave-por-ip"
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.Password = password
	})
	handler := env.srv.Handler()

	doLogin := func(remoteAddr, forwardedFor, pwd string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(loginRequest{Password: pwd})
		req := httptest.NewRequest(http.MethodPost, "http://panel.example/api/auth/login", strings.NewReader(string(body)))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/json")
		if forwardedFor != "" {
			req.Header.Set("X-Forwarded-For", forwardedFor)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 3 fallos dentro de la ventana, luego expira la ventana de 5m sin bloqueo.
	for i := 0; i < 3; i++ {
		if rec := doLogin("10.0.0.1:5000", "", "mala"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("fallo %d: code=%d", i+1, rec.Code)
		}
	}
	env.clock.Advance(loginWindow + time.Second)
	// Dos fallos más en la nueva ventana no bloquean; el correcto entra.
	for i := 0; i < 2; i++ {
		if rec := doLogin("10.0.0.1:5000", "", "mala"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("fallo nueva ventana %d: code=%d", i+1, rec.Code)
		}
	}
	if rec := doLogin("10.0.0.1:5000", "", password); rec.Code != http.StatusOK {
		t.Fatalf("login correcto tras reinicio de ventana: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Bloquear 10.0.0.1 no afecta a 10.0.0.2; X-Forwarded-For se ignora.
	for i := 0; i < loginMaxAttempts; i++ {
		if rec := doLogin("10.0.0.1:4000", "10.9.9.9", "mala"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("bloqueo fallo %d: code=%d", i+1, rec.Code)
		}
	}
	rec := doLogin("10.0.0.1:9999", "10.0.0.2", password)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "300" {
		t.Fatalf("IP bloqueada: code=%d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if rec := doLogin("10.0.0.2:1234", "", password); rec.Code != http.StatusOK {
		t.Fatalf("otra IP no debe estar bloqueada: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLoginStrictJSONAndBodyLimit(t *testing.T) {
	env := newTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.Password = "clave-json"
	})
	h := env.startHTTP(t)

	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantErr    string
	}{
		{"vacío", "", http.StatusBadRequest, "cuerpo JSON vacío"},
		{"malformado", `{"password":`, http.StatusBadRequest, "JSON inválido"},
		{"campo desconocido", `{"password":"x","admin":true}`, http.StatusBadRequest, "JSON inválido"},
		{"tipo incorrecto", `{"password":123}`, http.StatusBadRequest, "JSON inválido"},
		{"dos objetos", `{"password":"x"}{"password":"y"}`, http.StatusBadRequest, "único objeto"},
		{"demasiado grande", `{"password":"` + strings.Repeat("a", 5000) + `"}`, http.StatusRequestEntityTooLarge, "demasiado grande"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.raw(t, http.MethodPost, "/api/auth/login", tc.body, map[string]string{"Content-Type": "application/json"})
			expectAPIError(t, resp, body, tc.wantStatus, tc.wantErr)
		})
	}

	// Los intentos malformados no bloquean el login correcto.
	resp, body := h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: "clave-json"}, nil)
	expectStatus(t, resp, body, http.StatusOK)
}

func TestLoginWithoutAuthConfigured(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)

	resp, body := h.get(t, "/api/auth/status")
	expectStatus(t, resp, body, http.StatusOK)
	st := decodeJSONBody[authStatusResponse](t, body)
	if st.AuthRequired || !st.Authenticated || st.Version != testVersion {
		t.Fatalf("auth/status sin contraseña=%+v", st)
	}

	resp, body = h.sendJSON(t, http.MethodPost, "/api/auth/login", loginRequest{Password: "cualquiera"}, nil)
	expectAPIError(t, resp, body, http.StatusBadRequest, "autenticación no está configurada")

	// Sin contraseña los endpoints protegidos son accesibles en loopback.
	resp, body = h.get(t, "/api/stats")
	expectStatus(t, resp, body, http.StatusOK)

	resp, body = h.post(t, "/api/auth/logout")
	expectStatus(t, resp, body, http.StatusOK)
}

func TestSameOriginMiddleware(t *testing.T) {
	env := newTestEnv(t, nil) // sin auth para observar si el handler se ejecuta
	h := env.startHTTP(t)
	u, err := url.Parse(h.base)
	if err != nil {
		t.Fatalf("parsear base: %v", err)
	}
	sameOrigin := u.Scheme + "://" + u.Host

	cases := []struct {
		name       string
		method     string
		path       string
		headers    map[string]string
		wantStatus int
		wantErr    string
	}{
		{"cross-site mutación", http.MethodPost, "/api/prune", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden, "origen no permitido"},
		{"cross-site mayúsculas", http.MethodPost, "/api/prune", map[string]string{"Sec-Fetch-Site": "Cross-Site"}, http.StatusForbidden, "origen no permitido"},
		{"origin distinto", http.MethodPost, "/api/prune", map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden, "origen no permitido"},
		{"origin null", http.MethodPost, "/api/prune", map[string]string{"Origin": "null"}, http.StatusForbidden, "origen no permitido"},
		{"origin otro puerto", http.MethodPost, "/api/prune", map[string]string{"Origin": "http://" + u.Hostname() + ":1"}, http.StatusForbidden, "origen no permitido"},
		{"origin coincide", http.MethodPost, "/api/prune", map[string]string{"Origin": sameOrigin}, http.StatusOK, ""},
		{"same-origin", http.MethodPost, "/api/prune", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": sameOrigin}, http.StatusOK, ""},
		{"same-site", http.MethodPost, "/api/prune", map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusOK, ""},
		{"GET cross-site permitido", http.MethodGet, "/api/health", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, http.StatusOK, ""},
		{"login cross-site bloqueado", http.MethodPost, "/api/auth/login", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden, "origen no permitido"},
		{"mutación no API no aplica", http.MethodPost, "/", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, http.StatusMethodNotAllowed, "método no permitido"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := h.raw(t, tc.method, tc.path, "", tc.headers)
			if tc.wantErr != "" {
				expectAPIError(t, resp, body, tc.wantStatus, tc.wantErr)
				return
			}
			expectStatus(t, resp, body, tc.wantStatus)
		})
	}
}

func TestAPINotFoundAndUnknownMethods(t *testing.T) {
	env := newTestEnv(t, nil)
	h := env.startHTTP(t)

	cases := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/desconocido"},
		{http.MethodGet, "/api/"},
		{http.MethodPost, "/api/health"},
		{http.MethodDelete, "/api/stats"},
		{http.MethodPut, "/api/auth/login"},
		{http.MethodPost, "/api/items"},
	}
	for _, c := range cases {
		resp, body := h.raw(t, c.method, c.path, "", nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s: status=%d, se esperaba 404 (cuerpo=%q)", c.method, c.path, resp.StatusCode, body)
			continue
		}
		expectAPIError(t, resp, body, http.StatusNotFound, "endpoint no encontrado")
		checkSecurityHeaders(t, resp.Header)
	}

	// API desconocida con auth configurada: el catch-all no revela rutas.
	authEnv := newTestEnv(t, func(cfg *config.Config) { cfg.Auth.Password = "x" })
	ah := authEnv.startHTTP(t)
	resp, body := ah.get(t, "/api/no-existe")
	expectAPIError(t, resp, body, http.StatusNotFound, "endpoint no encontrado")
}

func TestRecoverMiddleware(t *testing.T) {
	env := newTestEnv(t, nil)

	t.Run("panic devuelve 500 JSON", func(t *testing.T) {
		handler := env.srv.recoverMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic("explota")
		}))
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status=%d, se esperaba 500", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control=%q", cc)
		}
		var er errorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &er); err != nil {
			t.Fatalf("respuesta inválida %q: %v", rec.Body.String(), err)
		}
		if er.Error != "error interno" {
			t.Fatalf("error=%q", er.Error)
		}
		// El middleware sigue sirviendo peticiones normales después.
		okHandler := env.srv.recoverMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, okResponse{OK: true})
		}))
		rec2 := httptest.NewRecorder()
		okHandler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/test", nil))
		if rec2.Code != http.StatusOK {
			t.Fatalf("status tras panic=%d", rec2.Code)
		}
	})

	t.Run("ErrAbortHandler se propaga", func(t *testing.T) {
		handler := env.srv.recoverMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			panic(http.ErrAbortHandler)
		}))
		defer func() {
			rec := recover()
			if rec != http.ErrAbortHandler {
				t.Fatalf("panic recuperado=%v, se esperaba http.ErrAbortHandler", rec)
			}
		}()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		t.Fatal("debería haber hecho panic")
	})
}

func TestDecodeJSONRejectsTrailingData(t *testing.T) {
	body := `{"status":"reviewing"}` + "\n" + `{"status":"dismissed"}`
	req := httptest.NewRequest(http.MethodPatch, "/api/items/x/triage", strings.NewReader(body))
	rec := httptest.NewRecorder()
	if err := decodeJSON(rec, req, &triageRequest{}, 1024); err == nil {
		t.Fatal("decodeJSON debería rechazar un segundo objeto JSON")
	}
}
