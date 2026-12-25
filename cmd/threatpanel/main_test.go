package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var threatpanelEnvVars = []string{
	"THREATPANEL_CONFIG",
	"THREATPANEL_LISTEN",
	"THREATPANEL_DB_PATH",
	"THREATPANEL_ADMIN_PASSWORD",
	"THREATPANEL_SESSION_SECRET",
	"THREATPANEL_NVD_API_KEY",
	"THREATPANEL_ABUSECH_AUTH_KEY",
	"THREATPANEL_OTX_API_KEY",
	"THREATPANEL_PHISHSTATS_API_KEY",
	"THREATPANEL_RANSOMWARE_LIVE_API_KEY",
}

// clearThreatpanelEnv isolates tests from real credentials or config paths in
// the environment.
func clearThreatpanelEnv(t *testing.T) {
	t.Helper()
	for _, name := range threatpanelEnvVars {
		t.Setenv(name, "")
	}
}

// syncBuffer is a goroutine-safe bytes.Buffer for capturing command output
// while the command runs in another goroutine.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("escribir %s: %v", name, err)
	}
	return path
}

const allSourcesDisabledYAML = `
sources:
  cisa_kev:
    enabled: false
  nvd:
    enabled: false
  mitre_attack:
    enabled: false
  epss:
    enabled: false
  otx:
    enabled: false
  threatfox:
    enabled: false
  urlhaus:
    enabled: false
  malwarebazaar:
    enabled: false
  phishstats:
    enabled: false
  ransomware_live:
    enabled: false
  cisa_advisories:
    enabled: false
`

func TestVersionAndUsage(t *testing.T) {
	clearThreatpanelEnv(t)

	t.Run("version", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runContext(context.Background(), []string{"version"}, &out, &errBuf); code != 0 {
			t.Fatalf("code=%d stderr=%q", code, errBuf.String())
		}
		got := out.String()
		if !strings.Contains(got, "threatpanel "+version) || !strings.Contains(got, "commit "+commit) || !strings.Contains(got, "built "+date) {
			t.Fatalf("salida de version inesperada: %q", got)
		}
		if !strings.Contains(got, runtime.Version()) || !strings.Contains(got, runtime.GOOS+"/"+runtime.GOARCH) {
			t.Fatalf("falta el entorno Go en version: %q", got)
		}
		if errBuf.Len() != 0 {
			t.Fatalf("stderr inesperado: %q", errBuf.String())
		}
	})

	t.Run("help", func(t *testing.T) {
		for _, arg := range []string{"help", "--help", "-h"} {
			var out, errBuf bytes.Buffer
			if code := runContext(context.Background(), []string{arg}, &out, &errBuf); code != 0 {
				t.Fatalf("%s: code=%d", arg, code)
			}
			for _, want := range []string{"serve", "doctor", "version", "THREATPANEL_CONFIG", "THREATPANEL_ABUSECH_AUTH_KEY"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("%s: la ayuda no menciona %q:\n%s", arg, want, out.String())
				}
			}
			if errBuf.Len() != 0 {
				t.Fatalf("%s: stderr inesperado: %q", arg, errBuf.String())
			}
		}
	})

	t.Run("sin argumentos", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runContext(context.Background(), nil, &out, &errBuf); code != 2 {
			t.Fatalf("code=%d, se esperaba 2", code)
		}
		if out.Len() != 0 || !strings.Contains(errBuf.String(), "Uso:") {
			t.Fatalf("out=%q stderr=%q", out.String(), errBuf.String())
		}
	})

	t.Run("comando desconocido", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runContext(context.Background(), []string{"inventado"}, &out, &errBuf); code != 2 {
			t.Fatalf("code=%d, se esperaba 2", code)
		}
		if !strings.Contains(errBuf.String(), "comando desconocido") || !strings.Contains(errBuf.String(), "Uso:") {
			t.Fatalf("stderr=%q", errBuf.String())
		}
	})
}

func TestDoctorReportsSourcesWithoutSecrets(t *testing.T) {
	clearThreatpanelEnv(t)
	dir := t.TempDir()
	const password = "contraseña-doctor-super-secreta"
	const otxKey = "clave-otx-de-yaml-987654"
	cfgPath := writeFile(t, dir, "config.yaml", fmt.Sprintf(`
server:
  listen: "127.0.0.1:9999"
auth:
  password: %q
  session_secret: "secreto-de-sesion-largo-para-doctor"
storage:
  path: "%s"
  retention_days: 30
  raw_retention_days: 7
sources:
  otx:
    api_key: %q
`, password, filepath.Join(dir, "ignored-by-flag.db"), otxKey))
	dbPath := filepath.Join(dir, "doctor.db")

	var out, errBuf bytes.Buffer
	code := runContext(context.Background(), []string{"doctor", "--config", cfgPath, "--db", dbPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("doctor code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	got := out.String()
	for _, want := range []string{
		"ThreatPanel doctor",
		"Configuración: OK",
		"escucha:        127.0.0.1:9999",
		"base de datos:  " + dbPath,
		"autenticación:  requerida (auth.password configurada)",
		"firmada con auth.session_secret",
		"retención:      30 días de elementos, 7 días de payloads crudos",
		"Base de datos: OK (" + dbPath + ")",
		"Frontend embebido: OK",
		"Fuentes (11):",
		"configurada",
		"Resumen: 0 elementos (0 en 24h) · 0 alertas (0 sin leer) · 0 reglas",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("la salida de doctor no contiene %q:\n%s", want, got)
		}
	}
	for _, id := range []string{
		"cisa_kev", "nvd", "mitre_attack", "epss", "otx", "threatfox", "urlhaus",
		"malwarebazaar", "phishstats", "ransomware_live", "cisa_advisories",
	} {
		if !strings.Contains(got, id) {
			t.Errorf("doctor no lista la fuente %q", id)
		}
	}
	// OTX tiene clave en el YAML; abuse.ch (3) y Ransomware.live siguen sin ella.
	if n := strings.Count(got, "needs_credentials"); n != 4 {
		t.Errorf("needs_credentials=%d, se esperaba 4:\n%s", n, got)
	}
	// La contraseña y la clave nunca aparecen en la salida.
	for _, secret := range []string{password, otxKey, "secreto-de-sesion-largo-para-doctor"} {
		if strings.Contains(got, secret) {
			t.Errorf("doctor filtró un secreto %q:\n%s", secret, got)
		}
	}
	if errBuf.Len() != 0 {
		t.Errorf("stderr inesperado: %q", errBuf.String())
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Errorf("la base de datos indicada por --db no se creó: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ignored-by-flag.db")); err == nil {
		t.Error("--db debería tener prioridad sobre storage.path del YAML")
	}
}

func TestDoctorEnvOverridesAndMissingSecrets(t *testing.T) {
	clearThreatpanelEnv(t)
	dir := t.TempDir()
	cfgPath := writeFile(t, dir, "config.yaml", "# configuración vacía: todo por defecto + entorno\n")
	dbPath := filepath.Join(dir, "env.db")
	const adminPassword = "admin-pass-por-entorno-123"
	const otxKey = "otx-key-por-entorno-secreta"
	const abuseKey = "abusech-key-por-entorno-secreta"

	t.Setenv("THREATPANEL_CONFIG", cfgPath)
	t.Setenv("THREATPANEL_DB_PATH", dbPath)
	t.Setenv("THREATPANEL_ADMIN_PASSWORD", adminPassword)
	t.Setenv("THREATPANEL_OTX_API_KEY", otxKey)
	t.Setenv("THREATPANEL_ABUSECH_AUTH_KEY", abuseKey)

	var out, errBuf bytes.Buffer
	code := runContext(context.Background(), []string{"doctor"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("doctor code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, "base de datos:  "+dbPath) {
		t.Errorf("THREATPANEL_DB_PATH no se aplicó:\n%s", got)
	}
	if !strings.Contains(got, "autenticación:  requerida") {
		t.Errorf("THREATPANEL_ADMIN_PASSWORD no se aplicó:\n%s", got)
	}
	if n := strings.Count(got, "needs_credentials"); n != 1 {
		t.Errorf("needs_credentials=%d, se esperaba solo ransomware_live:\n%s", n, got)
	}
	if !strings.Contains(got, "THREATPANEL_RANSOMWARE_LIVE_API_KEY") {
		t.Errorf("falta el nombre de la variable de ransomware live:\n%s", got)
	}
	for _, secret := range []string{adminPassword, otxKey, abuseKey} {
		if strings.Contains(got, secret) {
			t.Errorf("doctor filtró el secreto %q:\n%s", secret, got)
		}
	}
}

func TestDoctorErrors(t *testing.T) {
	clearThreatpanelEnv(t)
	dir := t.TempDir()
	emptyCfg := writeFile(t, dir, "empty.yaml", "# vacío\n")
	nonLoopback := writeFile(t, dir, "nonloopback.yaml", "server:\n  listen: \"0.0.0.0:8787\"\n")
	unknownField := writeFile(t, dir, "unknown.yaml", "server:\n  listn: \"127.0.0.1:8787\"\n")
	malformed := writeFile(t, dir, "malformed.yaml", "server: [\n")
	blocker := writeFile(t, dir, "blocker", "no soy un directorio\n")

	configErrors := []struct {
		name string
		args []string
	}{
		{"listen no loopback sin contraseña", []string{"--config", nonLoopback, "--db", filepath.Join(dir, "a.db")}},
		{"campo desconocido", []string{"--config", unknownField, "--db", filepath.Join(dir, "b.db")}},
		{"yaml malformado", []string{"--config", malformed, "--db", filepath.Join(dir, "c.db")}},
		{"archivo inexistente", []string{"--config", filepath.Join(dir, "missing.yaml"), "--db", filepath.Join(dir, "d.db")}},
		{"listen inválido en yaml", []string{"--config", writeFile(t, dir, "badlisten.yaml", "server:\n  listen: \"sin-puerto\"\n"), "--db", filepath.Join(dir, "e.db")}},
	}
	for _, tc := range configErrors {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if code := runContext(context.Background(), append([]string{"doctor"}, tc.args...), &out, &errBuf); code != 1 {
				t.Fatalf("code=%d, se esperaba 1 (stderr=%q)", code, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "configuración inválida") {
				t.Fatalf("stderr=%q", errBuf.String())
			}
			if strings.Contains(out.String(), "Configuración: OK") {
				t.Fatalf("no debería informar configuración OK: %q", out.String())
			}
		})
	}

	t.Run("base de datos inabrible", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		badDB := filepath.Join(blocker, "sub", "tp.db")
		code := runContext(context.Background(), []string{"doctor", "--config", emptyCfg, "--db", badDB}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("code=%d, se esperaba 1 (stdout=%q)", code, out.String())
		}
		if !strings.Contains(errBuf.String(), "no se pudo abrir la base de datos") {
			t.Fatalf("stderr=%q", errBuf.String())
		}
	})

	t.Run("flag desconocido", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runContext(context.Background(), []string{"doctor", "--no-existe"}, &out, &errBuf); code != 2 {
			t.Fatalf("code=%d, se esperaba 2", code)
		}
		if !strings.Contains(errBuf.String(), "flag provided but not defined") {
			t.Fatalf("stderr=%q", errBuf.String())
		}
	})

	t.Run("argumento sobrante", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := runContext(context.Background(), []string{"doctor", "sobra"}, &out, &errBuf); code != 2 {
			t.Fatalf("code=%d, se esperaba 2", code)
		}
		if !strings.Contains(errBuf.String(), "argumentos inesperados") {
			t.Fatalf("stderr=%q", errBuf.String())
		}
	})
}

func TestServeErrorsBeforeListen(t *testing.T) {
	clearThreatpanelEnv(t)
	dir := t.TempDir()
	nonLoopback := writeFile(t, dir, "nonloopback.yaml", "server:\n  listen: \"0.0.0.0:0\"\n")
	emptyCfg := writeFile(t, dir, "empty.yaml", "# vacío\n")
	blocker := writeFile(t, dir, "blocker", "x")

	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{"config inválida", []string{"--config", nonLoopback, "--db", filepath.Join(dir, "a.db")}, 1, "error de configuración"},
		{"listen no loopback por flag", []string{"--config", emptyCfg, "--listen", "0.0.0.0:0", "--db", filepath.Join(dir, "b.db")}, 1, "error de configuración"},
		{"listen ocupado o inválido", []string{"--config", emptyCfg, "--listen", "127.0.0.1:notaport", "--db", filepath.Join(dir, "c.db")}, 1, "no se pudo abrir el puerto"},
		{"base de datos inabrible", []string{"--config", emptyCfg, "--listen", "127.0.0.1:0", "--db", filepath.Join(blocker, "x.db")}, 1, "no se pudo abrir la base de datos"},
		{"flag desconocido", []string{"--config", emptyCfg, "--inventado"}, 2, "flag provided but not defined"},
		{"argumento sobrante", []string{"--config", emptyCfg, "sobra"}, 2, "argumentos inesperados"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runContext(context.Background(), append([]string{"serve"}, tc.args...), &out, &errBuf)
			if code != tc.wantCode {
				t.Fatalf("code=%d, se esperaba %d (stderr=%q)", code, tc.wantCode, errBuf.String())
			}
			if !strings.Contains(errBuf.String(), tc.wantStderr) {
				t.Fatalf("stderr=%q no contiene %q", errBuf.String(), tc.wantStderr)
			}
		})
	}
}

func TestServeLifecycle(t *testing.T) {
	clearThreatpanelEnv(t)
	dir := t.TempDir()
	cfgPath := writeFile(t, dir, "disabled.yaml", allSourcesDisabledYAML)
	dbPath := filepath.Join(dir, "serve.db")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr syncBuffer
	addrCh := make(chan net.Addr, 1)
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- cmdServe(ctx, []string{"--config", cfgPath, "--listen", "127.0.0.1:0", "--db", dbPath},
			&stdout, &stderr, func(addr net.Addr) { addrCh <- addr })
	}()

	var addr net.Addr
	select {
	case addr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout esperando la dirección de escucha; stderr=%s", stderr.String())
	}
	if addr == nil || !strings.HasPrefix(addr.String(), "127.0.0.1:") {
		t.Fatalf("dirección de escucha inesperada: %v", addr)
	}
	base := "http://" + addr.String()
	client := &http.Client{Timeout: 5 * time.Second}

	getJSON := func(path string, dst any) int {
		t.Helper()
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("leer %s: %v", path, err)
		}
		if dst != nil && resp.StatusCode == http.StatusOK {
			if err := json.Unmarshal(body, dst); err != nil {
				t.Fatalf("JSON inválido en %s (%q): %v", path, body, err)
			}
		}
		return resp.StatusCode
	}

	// Salud pública con la versión del binario.
	var health struct {
		Status  string    `json:"status"`
		Version string    `json:"version"`
		Time    time.Time `json:"time"`
	}
	if code := getJSON("/api/health", &health); code != http.StatusOK {
		t.Fatalf("GET /api/health status=%d", code)
	}
	if health.Status != "ok" || health.Version != version || health.Time.IsZero() {
		t.Fatalf("health=%+v", health)
	}

	// Sin contraseña, auth/status indica que no se requiere y la API responde.
	var authStatus struct {
		AuthRequired  bool   `json:"auth_required"`
		Authenticated bool   `json:"authenticated"`
		Version       string `json:"version"`
	}
	if code := getJSON("/api/auth/status", &authStatus); code != http.StatusOK {
		t.Fatalf("GET /api/auth/status status=%d", code)
	}
	if authStatus.AuthRequired || !authStatus.Authenticated || authStatus.Version != version {
		t.Fatalf("auth/status=%+v", authStatus)
	}

	var sources struct {
		Items []struct {
			SourceID string `json:"source_id"`
			Status   string `json:"status"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if code := getJSON("/api/sources", &sources); code != http.StatusOK {
		t.Fatalf("GET /api/sources status=%d", code)
	}
	if sources.Total != 11 || len(sources.Items) != 11 {
		t.Fatalf("sources total=%d len=%d", sources.Total, len(sources.Items))
	}
	for _, src := range sources.Items {
		if src.Status != "disabled" {
			t.Fatalf("la fuente %s debería estar disabled: %+v", src.SourceID, src)
		}
	}

	// La SPA embebida se sirve en la raíz.
	resp, err := client.Get(base + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	indexBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(indexBody), "ThreatPanel") {
		t.Fatalf("GET / status=%d body=%q", resp.StatusCode, indexBody)
	}

	// Dejar un stream SSE abierto: el apagado ordenado no debe colgarse.
	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/stream", nil)
	if err != nil {
		t.Fatalf("crear petición SSE: %v", err)
	}
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("abrir SSE: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("SSE status=%d content-type=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}
	line, err := readLine(sseResp.Body)
	if err != nil || line != "retry: 3000" {
		t.Fatalf("primera línea SSE=%q err=%v", line, err)
	}

	// Cancelar el contexto (equivalente a SIGINT/SIGTERM) y esperar el apagado.
	start := time.Now()
	cancel()
	select {
	case code := <-codeCh:
		if code != 0 {
			t.Fatalf("cmdServe devolvió %d; stderr=%s", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout esperando el apagado ordenado; stderr=%s", stderr.String())
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("el apagado tardó demasiado: %v", elapsed)
	}

	logs := stderr.String()
	for _, want := range []string{
		"ThreatPanel iniciado",
		"listen=" + addr.String(),
		"auth_required=false",
		"autenticación deshabilitada",
		"apagado solicitado",
		"ThreatPanel detenido",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs sin %q:\n%s", want, logs)
		}
	}
	// La base de datos quedó en disco tras el apagado.
	if _, err := os.Stat(dbPath); err != nil {
		t.Errorf("la base de datos no existe tras el apagado: %v", err)
	}
}

func TestServeConfiguredAuth(t *testing.T) {
	clearThreatpanelEnv(t)
	dir := t.TempDir()
	const password = "clave-serve-auth-123"
	cfgPath := writeFile(t, dir, "auth.yaml", allSourcesDisabledYAML+fmt.Sprintf(`
auth:
  password: %q
`, password))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout, stderr syncBuffer
	addrCh := make(chan net.Addr, 1)
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- cmdServe(ctx, []string{"--config", cfgPath, "--listen", "127.0.0.1:0", "--db", filepath.Join(dir, "auth.db")},
			&stdout, &stderr, func(addr net.Addr) { addrCh <- addr })
	}()
	var addr net.Addr
	select {
	case addr = <-addrCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout esperando la dirección; stderr=%s", stderr.String())
	}
	base := "http://" + addr.String()
	client := &http.Client{Timeout: 5 * time.Second}

	resp, err := client.Get(base + "/api/stats")
	if err != nil {
		t.Fatalf("GET /api/stats: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d, se esperaba 401 (cuerpo=%q)", resp.StatusCode, body)
	}

	cancel()
	select {
	case code := <-codeCh:
		if code != 0 {
			t.Fatalf("cmdServe devolvió %d; stderr=%s", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout esperando el apagado; stderr=%s", stderr.String())
	}
	logs := stderr.String()
	if !strings.Contains(logs, "auth_required=true") {
		t.Errorf("los logs deberían indicar auth_required=true:\n%s", logs)
	}
	if strings.Contains(logs, "autenticación deshabilitada") {
		t.Errorf("no debería avisar de autenticación deshabilitada:\n%s", logs)
	}
	if strings.Contains(logs, password) {
		t.Errorf("los logs no deben contener la contraseña:\n%s", logs)
	}
}

// readLine reads one '\n'-terminated line from r.
func readLine(r io.Reader) (string, error) {
	var buf []byte
	one := make([]byte, 1)
	for len(buf) < 4096 {
		n, err := r.Read(one)
		if n > 0 {
			buf = append(buf, one[0])
			if one[0] == '\n' {
				return strings.TrimRight(string(buf), "\r\n"), nil
			}
		}
		if err != nil {
			return string(buf), err
		}
	}
	return string(buf), nil
}
