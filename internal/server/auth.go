package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "tp_session"
	sessionTTL        = 24 * time.Hour
	loginMaxAttempts  = 5
	loginWindow       = 5 * time.Minute
	loginBlock        = 5 * time.Minute
)

type loginRequest struct {
	Password string `json:"password"`
}

type loginResponse struct {
	OK            bool      `json:"ok"`
	Authenticated bool      `json:"authenticated"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type authStatusResponse struct {
	AuthRequired  bool   `json:"auth_required"`
	Authenticated bool   `json:"authenticated"`
	Version       string `json:"version"`
}

// ---------------------------------------------------------------------------
// login throttling

type loginAttempt struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
}

// loginLimiter throttles password attempts per client IP in memory.
type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginAttempt
	now     func() time.Time
	max     int
	window  time.Duration
	block   time.Duration
}

func newLoginLimiter(now func() time.Time) *loginLimiter {
	return &loginLimiter{
		entries: map[string]*loginAttempt{},
		now:     now,
		max:     loginMaxAttempts,
		window:  loginWindow,
		block:   loginBlock,
	}
}

func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.entries[ip]
	if !ok {
		return true
	}
	if !e.blockedUntil.IsZero() {
		if now.Before(e.blockedUntil) {
			return false
		}
		delete(l.entries, ip)
		return true
	}
	if now.Sub(e.windowStart) >= l.window {
		delete(l.entries, ip)
	}
	return true
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.entries[ip]
	if !ok || now.Sub(e.windowStart) >= l.window {
		e = &loginAttempt{windowStart: now}
		l.entries[ip] = e
	}
	e.failures++
	if e.failures >= l.max {
		e.blockedUntil = now.Add(l.block)
	}
	if len(l.entries) > 4096 {
		l.pruneLocked(now)
	}
}

func (l *loginLimiter) success(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func (l *loginLimiter) pruneLocked(now time.Time) {
	for ip, e := range l.entries {
		expired := (e.blockedUntil.IsZero() && now.Sub(e.windowStart) >= l.window) ||
			(!e.blockedUntil.IsZero() && !now.Before(e.blockedUntil))
		if expired {
			delete(l.entries, ip)
		}
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "desconocido"
}

func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// ---------------------------------------------------------------------------
// HMAC-signed stateless session cookie

// newSessionToken returns a signed token of the form base64(payload).base64(mac)
// where payload is "v1:<unix expiry>".
func (s *Server) newSessionToken(now time.Time) (token string, expires time.Time) {
	expires = now.Add(sessionTTL).UTC()
	payload := fmt.Sprintf("v1:%d", expires.Unix())
	mac := hmac.New(sha256.New, s.secretKey)
	mac.Write([]byte(payload))
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString(sig), expires
}

func (s *Server) validSessionToken(token string, now time.Time) bool {
	payloadB64, sigB64, ok := strings.Cut(token, ".")
	if !ok || payloadB64 == "" || sigB64 == "" {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.secretKey)
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return false
	}
	parts := strings.Split(string(payload), ":")
	if len(parts) != 2 || parts[0] != "v1" {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return false
	}
	return now.Unix() < exp
}

// isAuthenticated reports whether the request may access protected endpoints.
// When no password is configured (loopback-only deployments) every request is
// allowed.
func (s *Server) isAuthenticated(r *http.Request) bool {
	if !s.authRequired {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return s.validSessionToken(c.Value, s.now())
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeError(w, http.StatusUnauthorized, "no autenticado")
			return
		}
		next(w, r)
	}
}

// ---------------------------------------------------------------------------
// auth handlers

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, authStatusResponse{
		AuthRequired:  s.authRequired,
		Authenticated: s.isAuthenticated(r),
		Version:       s.version,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authRequired {
		writeError(w, http.StatusBadRequest, "la autenticación no está configurada")
		return
	}
	ip := clientIP(r)
	if !s.limiter.allow(ip) {
		w.Header().Set("Retry-After", strconv.Itoa(int(loginBlock/time.Second)))
		writeError(w, http.StatusTooManyRequests, "demasiados intentos de acceso; inténtalo más tarde")
		return
	}
	var req loginRequest
	if err := decodeJSON(w, r, &req, 4<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	sum := sha256.Sum256([]byte(req.Password))
	if subtle.ConstantTimeCompare(sum[:], s.passwordHash[:]) != 1 {
		s.limiter.fail(ip)
		writeError(w, http.StatusUnauthorized, "contraseña incorrecta")
		return
	}
	s.limiter.success(ip)
	now := s.now()
	token, expires := s.newSessionToken(now)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expires,
		MaxAge:   int(sessionTTL / time.Second),
	})
	writeJSON(w, http.StatusOK, loginResponse{OK: true, Authenticated: true, ExpiresAt: expires})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
	writeJSON(w, http.StatusOK, okResponse{OK: true})
}
