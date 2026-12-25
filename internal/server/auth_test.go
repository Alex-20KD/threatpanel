package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
)

func TestSessionTokenGenerationAndValidation(t *testing.T) {
	key := []byte("clave-de-prueba-para-hmac-0123456789")
	srv := &Server{secretKey: key}

	token, expires := srv.newSessionToken(testNow)
	if want := testNow.Add(sessionTTL); !expires.Equal(want) {
		t.Fatalf("expires=%v, se esperaba %v", expires, want)
	}
	if !expires.Equal(expires.UTC()) {
		t.Fatalf("expires debería estar en UTC: %v", expires)
	}
	parts := len(splitDot(token))
	if parts != 2 {
		t.Fatalf("token con %d partes, se esperaban 2: %q", parts, token)
	}
	if token != srv.mustToken(testNow) {
		t.Fatalf("newSessionToken no es determinista para la misma clave y hora: %q vs %q", token, srv.mustToken(testNow))
	}

	if !srv.validSessionToken(token, testNow) {
		t.Fatal("token válido rechazado en el instante de emisión")
	}
	if !srv.validSessionToken(token, expires.Add(-time.Second)) {
		t.Fatal("token válido rechazado un segundo antes de caducar")
	}
	if srv.validSessionToken(token, expires) {
		t.Fatal("token aceptado en el instante exacto de caducidad")
	}
	if srv.validSessionToken(token, expires.Add(time.Second)) {
		t.Fatal("token aceptado tras caducar")
	}

	// Manipular firma o payload invalida el token.
	payloadPart, sigPart, _ := cutDot(token)
	badSig := sigPart[:len(sigPart)-1] + flipB64(sigPart[len(sigPart)-1])
	if srv.validSessionToken(payloadPart+"."+badSig, testNow) {
		t.Fatal("token con firma manipulada aceptado")
	}
	badPayload := flipB64(payloadPart[len(payloadPart)-1]) + payloadPart[1:]
	if srv.validSessionToken(badPayload+"."+sigPart, testNow) {
		t.Fatal("token con payload manipulado aceptado")
	}

	// Otra clave no valida el token.
	other := &Server{secretKey: []byte("otra-clave-distinta-0123456789")}
	if other.validSessionToken(token, testNow) {
		t.Fatal("token aceptado con otra clave")
	}
	otherToken, _ := other.newSessionToken(testNow)
	if otherToken == token {
		t.Fatal("dos claves distintas no deberían producir el mismo token")
	}

	// Tokens malformados.
	malformed := []string{
		"",
		".",
		"abc",
		"abc.",
		".def",
		"abc.def",
		"!!!.!!!",
		"unaSolaParte",
		payloadPart + "." + sigPart + ".extra",
		"a b.c d",
	}
	for _, tok := range malformed {
		if srv.validSessionToken(tok, testNow) {
			t.Errorf("token malformado %q aceptado", tok)
		}
	}

	// Payload con formato inválido pero firmado correctamente.
	badPayloads := []string{"", "v2:9999999999", "v1", "v1:abc", "v1:123:extra", "v1:", "v1:-5", "V1:9999999999"}
	for _, p := range badPayloads {
		tok := srv.signPayload(p)
		if srv.validSessionToken(tok, time.Unix(0, 0)) {
			t.Errorf("payload inválido %q aceptado", p)
		}
	}
}

func splitDot(s string) []string {
	out := []string{}
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func cutDot(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func flipB64(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}

func (s *Server) mustToken(now time.Time) string {
	payload := fmt.Sprintf("v1:%d", now.Add(sessionTTL).Unix())
	return s.signPayload(payload)
}

func (s *Server) signPayload(payload string) string {
	mac := hmac.New(sha256.New, s.secretKey)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestSessionSecretDerivation(t *testing.T) {
	env := newTestEnv(t, nil)
	mk := func(cfg config.Config) *Server {
		t.Helper()
		srv, err := New(Options{
			Store: env.st, Engine: env.eng, Config: cfg, WebFS: env.webFS,
			Logger: quietLogger(), Now: env.clock.Now,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return srv
	}

	cfg := config.Default()
	cfg.Auth.Password = "x"
	cfg.Auth.SessionSecret = "secreto-sesion-compartido-123456"
	s1, s2 := mk(cfg), mk(cfg)
	t1, _ := s1.newSessionToken(testNow)
	t2, _ := s2.newSessionToken(testNow)
	if t1 != t2 {
		t.Fatalf("con el mismo auth.session_secret los tokens deberían coincidir: %q vs %q", t1, t2)
	}
	if !s1.validSessionToken(t2, testNow) || !s2.validSessionToken(t1, testNow) {
		t.Fatal("los tokens deberían ser válidos entre servidores con el mismo secreto")
	}

	other := cfg
	other.Auth.SessionSecret = "otro-secreto-sesion-distinto-987654"
	s3 := mk(other)
	if s3.validSessionToken(t1, testNow) {
		t.Fatal("un secreto distinto no debe validar el token")
	}

	// Sin session_secret se genera una clave aleatoria por servidor.
	noSecret := config.Default()
	noSecret.Auth.Password = "x"
	s4, s5 := mk(noSecret), mk(noSecret)
	t4, _ := s4.newSessionToken(testNow)
	t5, _ := s5.newSessionToken(testNow)
	if t4 == t5 {
		t.Fatal("sin session_secret cada servidor debe generar una clave distinta")
	}
	if s4.validSessionToken(t5, testNow) {
		t.Fatal("la clave aleatoria de un servidor no debe validar tokens de otro")
	}

	// La clave derivada no es el secreto en claro.
	if string(s1.secretKey) == cfg.Auth.SessionSecret {
		t.Fatal("secretKey no debe ser el secreto en claro")
	}
}

func TestClientIPAndHTTPSDetection(t *testing.T) {
	ipCases := []struct {
		remote string
		want   string
	}{
		{"203.0.113.5:54321", "203.0.113.5"},
		{"203.0.113.5", "203.0.113.5"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{"", "desconocido"},
		{"[::1]:80", "::1"},
	}
	for _, tc := range ipCases {
		r := &http.Request{RemoteAddr: tc.remote}
		if got := clientIP(r); got != tc.want {
			t.Errorf("clientIP(%q)=%q, se esperaba %q", tc.remote, got, tc.want)
		}
	}

	r := &http.Request{Header: http.Header{}}
	if requestIsHTTPS(r) {
		t.Fatal("HTTP plano no es HTTPS")
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	if !requestIsHTTPS(r) {
		t.Fatal("X-Forwarded-Proto: https debería detectarse")
	}
	r.Header.Set("X-Forwarded-Proto", " HTTPS ")
	if !requestIsHTTPS(r) {
		t.Fatal("X-Forwarded-Proto con mayúsculas/espacios debería detectarse")
	}
	r.Header.Set("X-Forwarded-Proto", "http")
	if requestIsHTTPS(r) {
		t.Fatal("X-Forwarded-Proto: http no es HTTPS")
	}
	r.TLS = &tls.ConnectionState{}
	if !requestIsHTTPS(r) {
		t.Fatal("TLS directo debería detectarse")
	}
}

func TestLoginLimiterUnit(t *testing.T) {
	clock := &testClock{now: testNow}
	l := newLoginLimiter(clock.Now)
	const ip = "198.51.100.10"

	if !l.allow(ip) {
		t.Fatal("IP nueva debería estar permitida")
	}
	for i := 1; i <= loginMaxAttempts-1; i++ {
		l.fail(ip)
		if !l.allow(ip) {
			t.Fatalf("IP bloqueada tras %d fallos", i)
		}
	}
	l.fail(ip)
	if l.allow(ip) {
		t.Fatal("IP debería estar bloqueada tras el quinto fallo")
	}
	// Tras el bloqueo se permite de nuevo.
	clock.Advance(loginBlock - time.Nanosecond)
	if l.allow(ip) {
		t.Fatal("IP no debería desbloquearse antes del bloqueo")
	}
	clock.Advance(time.Nanosecond)
	if !l.allow(ip) {
		t.Fatal("IP debería desbloquearse al cumplirse el bloqueo")
	}

	// success limpia los fallos.
	for i := 0; i < loginMaxAttempts-1; i++ {
		l.fail(ip)
	}
	l.success(ip)
	for i := 0; i < loginMaxAttempts-1; i++ {
		l.fail(ip)
	}
	if !l.allow(ip) {
		t.Fatal("success debería haber reiniciado el contador de fallos")
	}

	// La ventana expira sin bloquear.
	clock.Advance(loginWindow + time.Second)
	l.fail(ip)
	if !l.allow(ip) {
		t.Fatal("la ventana expirada debería reiniciar el contador")
	}

	// Poda de entradas antiguas cuando el mapa crece.
	clock.Advance(loginWindow + time.Second)
	oldIPs := make([]string, 0, 16)
	for i := 0; i < 16; i++ {
		name := fmt.Sprintf("192.0.2.%d", i+1)
		oldIPs = append(oldIPs, name)
		l.fail(name)
	}
	clock.Advance(loginWindow + time.Second)
	for i := 0; i < 4100; i++ {
		l.fail(fmt.Sprintf("ip-nueva-%d", i))
	}
	l.mu.Lock()
	for _, name := range oldIPs {
		if _, ok := l.entries[name]; ok {
			l.mu.Unlock()
			t.Fatalf("entrada expirada %s no fue podada", name)
		}
	}
	if len(l.entries) != 4100 {
		l.mu.Unlock()
		t.Fatalf("el limpiador no eliminó las entradas expiradas: %d entradas, se esperaban 4100", len(l.entries))
	}
	l.mu.Unlock()
}
