// Package server exposes ThreatPanel's REST API, SSE event stream, local
// password authentication and the embedded single-page application.
package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/engine"
	"github.com/Alex-20KD/threatpanel/internal/store"
	"github.com/Alex-20KD/threatpanel/internal/web"
)

// Options configures a Server. Zero values select local defaults where
// possible; Store, Engine and Config are required.
type Options struct {
	Store   *store.Store
	Engine  *engine.Engine
	Config  config.Config
	Version string
	WebFS   fs.FS
	Logger  *slog.Logger
	Now     func() time.Time
}

// Server wires the HTTP routes, authentication and middleware around the
// engine and SQLite store.
type Server struct {
	store   *store.Store
	engine  *engine.Engine
	cfg     config.Config
	version string
	logger  *slog.Logger
	now     func() time.Time
	webFS   fs.FS

	authRequired bool
	passwordHash [32]byte
	secretKey    []byte
	limiter      *loginLimiter
	sseHeartbeat time.Duration

	mux     *http.ServeMux
	handler http.Handler

	done     chan struct{}
	doneOnce sync.Once
}

// New builds a Server. It validates the configuration, derives the session
// signing key (random per process if no session_secret is configured) and
// mounts every route.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("server: se requiere un store")
	}
	if opts.Engine == nil {
		return nil, errors.New("server: se requiere un motor")
	}
	cfg := opts.Config
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuración inválida: %w", err)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.WebFS == nil {
		opts.WebFS = web.Dist()
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}

	s := &Server{
		store:        opts.Store,
		engine:       opts.Engine,
		cfg:          cfg,
		version:      opts.Version,
		logger:       opts.Logger,
		now:          opts.Now,
		webFS:        opts.WebFS,
		limiter:      newLoginLimiter(opts.Now),
		sseHeartbeat: sseHeartbeatInterval,
		done:         make(chan struct{}),
	}

	secret := []byte(cfg.Auth.SessionSecret)
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("generar secreto de sesión: %w", err)
		}
	}
	key := sha256.Sum256(append([]byte("threatpanel-session-key\x00"), secret...))
	s.secretKey = key[:]

	if pwd := cfg.Auth.Password; strings.TrimSpace(pwd) != "" {
		s.authRequired = true
		s.passwordHash = sha256.Sum256([]byte(pwd))
	}

	s.routes()
	s.handler = s.recoverMiddleware(s.securityHeaders(s.sameOrigin(s.mux)))
	return s, nil
}

// Handler returns the complete HTTP handler including middleware.
func (s *Server) Handler() http.Handler { return s.handler }

// Close ends open SSE streams and makes the server stop serving events. It is
// idempotent and should be called before shutting down the http.Server.
func (s *Server) Close() {
	s.doneOnce.Do(func() { close(s.done) })
}

func (s *Server) routes() {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	mux.HandleFunc("GET /api/stats", s.requireAuth(s.handleStats))
	mux.HandleFunc("GET /api/geo", s.requireAuth(s.handleGeo))
	mux.HandleFunc("GET /api/sources", s.requireAuth(s.handleSources))
	mux.HandleFunc("POST /api/sources/{id}/poll", s.requireAuth(s.handleSourcePoll))
	mux.HandleFunc("GET /api/items", s.requireAuth(s.handleItems))
	mux.HandleFunc("GET /api/items/{id}", s.requireAuth(s.handleItem))
	mux.HandleFunc("PATCH /api/items/{id}/triage", s.requireAuth(s.handleTriage))
	mux.HandleFunc("GET /api/lookup", s.requireAuth(s.handleLookup))
	mux.HandleFunc("GET /api/kev", s.requireAuth(s.handleKEV))
	mux.HandleFunc("GET /api/attack/tactics", s.requireAuth(s.handleTactics))
	mux.HandleFunc("GET /api/attack/techniques", s.requireAuth(s.handleTechniques))
	mux.HandleFunc("GET /api/alerts", s.requireAuth(s.handleAlerts))
	mux.HandleFunc("POST /api/alerts/read-all", s.requireAuth(s.handleAlertsReadAll))
	mux.HandleFunc("POST /api/alerts/{id}/read", s.requireAuth(s.handleAlertRead))
	mux.HandleFunc("GET /api/rules", s.requireAuth(s.handleRules))
	mux.HandleFunc("POST /api/rules", s.requireAuth(s.handleRuleCreate))
	mux.HandleFunc("PUT /api/rules/{id}", s.requireAuth(s.handleRuleUpdate))
	mux.HandleFunc("DELETE /api/rules/{id}", s.requireAuth(s.handleRuleDelete))
	mux.HandleFunc("POST /api/prune", s.requireAuth(s.handlePrune))
	mux.HandleFunc("GET /api/stream", s.requireAuth(s.handleStream))

	mux.HandleFunc("/api/", s.handleAPINotFound)
	mux.HandleFunc("/", s.handleStatic)
	s.mux = mux
}

// ---------------------------------------------------------------------------
// middleware and helpers

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; " +
	"base-uri 'self'; form-action 'self'; frame-ancestors 'none'"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin rejects cross-site state-changing API requests when the browser
// sends Origin / Sec-Fetch-Site headers. Cookie SameSite=Lax adds another
// layer for cookie-authenticated mutating endpoints.
func (s *Server) sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); strings.EqualFold(site, "cross-site") {
			writeError(w, http.StatusForbidden, "origen no permitido")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
				writeError(w, http.StatusForbidden, "origen no permitido")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				s.logger.Error("panic en handler HTTP",
					"method", r.Method, "path", r.URL.Path, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
				writeError(w, http.StatusInternalServerError, "error interno")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type errorResponse struct {
	Error string `json:"error"`
}

type okResponse struct {
	OK bool `json:"ok"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

func (s *Server) internalError(w http.ResponseWriter, action string, err error) {
	s.logger.Error("error interno en la API", "action", action, "error", err)
	writeError(w, http.StatusInternalServerError, "error interno")
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 64 << 10
	}
	body := http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("el cuerpo debe contener un único objeto JSON")
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeError(w, http.StatusRequestEntityTooLarge, "cuerpo de la petición demasiado grande")
		return
	}
	if errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "cuerpo JSON vacío")
		return
	}
	writeError(w, http.StatusBadRequest, "JSON inválido: "+err.Error())
}

func queryInt(r *http.Request, name string, def int) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("parámetro %s inválido", name)
	}
	if n < 0 {
		return 0, fmt.Errorf("parámetro %s no puede ser negativo", name)
	}
	return n, nil
}
