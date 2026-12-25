// Command threatpanel runs the ThreatPanel server or checks a deployment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/engine"
	"github.com/Alex-20KD/threatpanel/internal/server"
	"github.com/Alex-20KD/threatpanel/internal/store"
	"github.com/Alex-20KD/threatpanel/internal/web"
)

// Build metadata, overridable with -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "0.1.0-dev"
	commit  = "none"
	date    = "unknown"
)

const (
	shutdownTimeout = 10 * time.Second

	envConfig = "THREATPANEL_CONFIG"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runContext(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Uso:
  threatpanel serve   [--config archivo.yaml] [--listen host:puerto] [--db ruta.db]
  threatpanel doctor  [--config archivo.yaml] [--db ruta.db]
  threatpanel version
  threatpanel help

Comandos:
  serve    Inicia el planificador, la API HTTP/SSE y la interfaz web embebida.
  doctor   Valida la configuración y la base de datos, y resume fuentes y credenciales
           (sin mostrar secretos).
  version  Muestra la versión, el commit y el entorno de ejecución.

Flags:
  --config  Archivo YAML de configuración. Si se omite se usa THREATPANEL_CONFIG
            o los valores por defecto con las variables de entorno.
  --listen  Sobrescribe server.listen (solo serve).
  --db      Sobrescribe storage.path (serve y doctor).

Variables de entorno:
  THREATPANEL_CONFIG, THREATPANEL_LISTEN, THREATPANEL_DB_PATH,
  THREATPANEL_ADMIN_PASSWORD, THREATPANEL_SESSION_SECRET,
  THREATPANEL_NVD_API_KEY, THREATPANEL_ABUSECH_AUTH_KEY,
  THREATPANEL_OTX_API_KEY, THREATPANEL_PHISHSTATS_API_KEY,
  THREATPANEL_RANSOMWARE_LIVE_API_KEY.
`)
}

// runContext dispatches a subcommand. It is separate from main so tests can
// inject a cancellable context for serve and capture output.
func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "serve":
		return cmdServe(ctx, args[1:], stdout, stderr, nil)
	case "doctor":
		return cmdDoctor(args[1:], stdout, stderr)
	case "version", "-version", "--version":
		return cmdVersion(stdout)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "comando desconocido: %q\n\n", args[0])
		usage(stderr)
		return 2
	}
}

func cmdVersion(stdout io.Writer) int {
	fmt.Fprintf(stdout, "threatpanel %s (commit %s, built %s)\n", version, commit, date)
	fmt.Fprintf(stdout, "%s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return 0
}

// loadEffectiveConfig resolves the config path (flag, THREATPANEL_CONFIG or
// defaults + environment), applies CLI overrides and validates the result.
func loadEffectiveConfig(flagConfig, listen, db string) (config.Config, error) {
	path := strings.TrimSpace(flagConfig)
	if path == "" {
		path = strings.TrimSpace(os.Getenv(envConfig))
	}
	cfg, err := config.Load(path)
	if err != nil {
		return config.Config{}, err
	}
	if v := strings.TrimSpace(listen); v != "" {
		cfg.Server.Listen = v
	}
	if v := strings.TrimSpace(db); v != "" {
		cfg.Storage.Path = v
	}
	if err := cfg.Validate(); err != nil {
		return config.Config{}, err
	}
	return cfg, nil
}

func openStore(cfg config.Config) (*store.Store, error) {
	return store.Open(cfg.Storage.Path, store.Options{
		RetentionDays:    cfg.Storage.RetentionDays,
		RawRetentionDays: cfg.Storage.RawRetentionDays,
	})
}

func buildConnectors(cfg config.Config) *connectors.Set {
	return connectors.BuildSet(connectors.Config{
		Client:               connectors.NewClient(),
		NVDAPIKey:            cfg.Sources.NVD.APIKey,
		NVDInitialWindowDays: cfg.Sources.NVD.InitialWindowDays,
		AbuseCHAuthKey:       cfg.Sources.AbuseCH.AuthKey,
		OTXAPIKey:            cfg.Sources.OTX.APIKey,
		PhishStatsAPIKey:     cfg.Sources.PhishStats.APIKey,
		RansomwareLiveAPIKey: cfg.Sources.RansomwareLive.APIKey,
	})
}

// ---------------------------------------------------------------------------
// serve

func serveUsage(w io.Writer) {
	fmt.Fprintln(w, `Uso: threatpanel serve [--config archivo.yaml] [--listen host:puerto] [--db ruta.db]

Inicia el planificador de fuentes, la API HTTP/SSE y la SPA embebida.
Se detiene de forma ordenada con SIGINT o SIGTERM.`)
}

// cmdServe parses flags and runs the server until ctx is cancelled or the
// HTTP server fails. ready, when non-nil, receives the bound listener address
// once the server is accepting requests (used by tests).
func cmdServe(ctx context.Context, args []string, stdout, stderr io.Writer, ready func(net.Addr)) int {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { serveUsage(stderr) }
	configPath := flags.String("config", "", "archivo YAML de configuración")
	listen := flags.String("listen", "", "dirección de escucha (sobrescribe la configuración)")
	dbPath := flags.String("db", "", "ruta de la base SQLite (sobrescribe la configuración)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "serve: argumentos inesperados: %s\n", strings.Join(flags.Args(), " "))
		serveUsage(stderr)
		return 2
	}

	cfg, err := loadEffectiveConfig(*configPath, *listen, *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error de configuración: %v\n", err)
		return 1
	}

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	st, err := openStore(cfg)
	if err != nil {
		logger.Error("no se pudo abrir la base de datos", "error", err)
		return 1
	}
	defer func() {
		if err := st.Close(); err != nil {
			logger.Warn("error al cerrar la base de datos", "error", err)
		}
	}()

	eng, err := engine.New(engine.Options{
		Store:      st,
		Config:     cfg,
		Connectors: buildConnectors(cfg),
		Now:        time.Now,
	})
	if err != nil {
		logger.Error("no se pudo crear el motor", "error", err)
		return 1
	}

	srv, err := server.New(server.Options{
		Store:   st,
		Engine:  eng,
		Config:  cfg,
		Version: version,
		Logger:  logger,
		Now:     time.Now,
	})
	if err != nil {
		logger.Error("no se pudo crear el servidor", "error", err)
		return 1
	}

	ln, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		logger.Error("no se pudo abrir el puerto de escucha", "listen", cfg.Server.Listen, "error", err)
		return 1
	}

	if err := eng.Start(); err != nil {
		_ = ln.Close()
		logger.Error("no se pudo iniciar el motor", "error", err)
		return 1
	}
	defer eng.Stop()

	authRequired := strings.TrimSpace(cfg.Auth.Password) != ""
	logger.Info("ThreatPanel iniciado",
		"version", version,
		"listen", ln.Addr().String(),
		"db", cfg.Storage.Path,
		"auth_required", authRequired,
	)
	if !authRequired {
		logger.Warn("autenticación deshabilitada: el panel solo debe escucharse en loopback")
	}
	if states, err := eng.Sources(); err == nil {
		need := make([]string, 0, len(states))
		for _, src := range states {
			if src.Status == "needs_credentials" {
				need = append(need, src.SourceID)
			}
		}
		if len(need) > 0 {
			logger.Warn("fuentes a la espera de credenciales; permanecen inactivas hasta configurarlas",
				"fuentes", strings.Join(need, ","))
		}
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// Sin WriteTimeout: el stream SSE es de larga duración.
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- httpSrv.Serve(ln)
	}()
	if ready != nil {
		ready(ln.Addr())
	}

	select {
	case <-ctx.Done():
		logger.Info("apagado solicitado")
	case err := <-serveErr:
		if err == nil {
			err = errors.New("el servidor HTTP terminó sin error")
		}
		logger.Error("el servidor HTTP se detuvo inesperadamente", "error", err)
		srv.Close()
		eng.Stop()
		_ = httpSrv.Close()
		return 1
	}

	// Apagado ordenado: primero se cierran los streams SSE, después se
	// cancela el planificador y por último se drena el HTTP restante.
	srv.Close()
	eng.Stop()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("apagado HTTP forzado tras agotar el tiempo de espera", "error", err)
		_ = httpSrv.Close()
	}
	logger.Info("ThreatPanel detenido")
	return 0
}

// ---------------------------------------------------------------------------
// doctor

func doctorUsage(w io.Writer) {
	fmt.Fprintln(w, `Uso: threatpanel doctor [--config archivo.yaml] [--db ruta.db]

Valida la configuración, abre la base de datos y muestra el estado de las
fuentes y sus credenciales sin revelar contraseñas ni claves de API.
Sale con código 1 si la configuración o la base de datos no son válidas.`)
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("doctor", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { doctorUsage(stderr) }
	configPath := flags.String("config", "", "archivo YAML de configuración")
	dbPath := flags.String("db", "", "ruta de la base SQLite (sobrescribe la configuración)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "doctor: argumentos inesperados: %s\n", strings.Join(flags.Args(), " "))
		doctorUsage(stderr)
		return 2
	}

	cfg, err := loadEffectiveConfig(*configPath, "", *dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "doctor: configuración inválida: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, "ThreatPanel doctor")
	fmt.Fprintln(stdout, "Configuración: OK")
	fmt.Fprintf(stdout, "  escucha:        %s\n", cfg.Server.Listen)
	fmt.Fprintf(stdout, "  base de datos:  %s\n", cfg.Storage.Path)
	if strings.TrimSpace(cfg.Auth.Password) != "" {
		fmt.Fprintln(stdout, "  autenticación:  requerida (auth.password configurada)")
	} else {
		fmt.Fprintln(stdout, "  autenticación:  deshabilitada (solo loopback)")
	}
	if cfg.Auth.SessionSecret != "" {
		fmt.Fprintln(stdout, "  sesión:         firmada con auth.session_secret")
	} else {
		fmt.Fprintln(stdout, "  sesión:         clave aleatoria por proceso (se pierde al reiniciar)")
	}
	fmt.Fprintf(stdout, "  retención:      %d días de elementos, %d días de payloads crudos\n",
		cfg.Storage.RetentionDays, cfg.Storage.RawRetentionDays)

	st, err := openStore(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "doctor: no se pudo abrir la base de datos %s: %v\n", cfg.Storage.Path, err)
		return 1
	}
	defer st.Close()

	eng, err := engine.New(engine.Options{
		Store:      st,
		Config:     cfg,
		Connectors: buildConnectors(cfg),
		Now:        time.Now,
	})
	if err != nil {
		fmt.Fprintf(stderr, "doctor: motor inválido: %v\n", err)
		return 1
	}
	states, err := eng.Sources()
	if err != nil {
		fmt.Fprintf(stderr, "doctor: no se pudieron leer las fuentes: %v\n", err)
		return 1
	}
	stats, err := eng.Stats()
	if err != nil {
		fmt.Fprintf(stderr, "doctor: no se pudieron calcular las estadísticas: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Base de datos: OK (%s)\n", cfg.Storage.Path)
	if info, err := fs.Stat(web.Dist(), "index.html"); err == nil && !info.IsDir() {
		fmt.Fprintln(stdout, "Frontend embebido: OK (index.html)")
	} else {
		fmt.Fprintln(stdout, "Frontend embebido: AVISO (falta index.html)")
	}

	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "Fuentes (%d):\n", len(states))
	w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "  ID\tNOMBRE\tESTADO\tREQUIERE CLAVE\tCREDENCIAL\tENTORNO\tINTERVALO")
	for _, src := range states {
		requires := "no"
		credential := "-"
		if src.RequiresKey {
			requires = "sí"
			credential = "FALTA"
			if src.CredentialsConfigured {
				credential = "configurada"
			}
		}
		envName := src.CredentialEnv
		if envName == "" {
			envName = "-"
		}
		interval := formatInterval(time.Duration(src.IntervalSeconds) * time.Second)
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			src.SourceID, src.Name, src.Status, requires, credential, envName, interval)
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintf(stderr, "doctor: error al escribir la salida: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "Resumen: %d elementos (%d en 24h) · %d alertas (%d sin leer) · %d reglas\n",
		stats.ItemsTotal, stats.Items24h, stats.AlertsTotal, stats.AlertsUnread, stats.RulesTotal)
	fmt.Fprintf(stdout, "Catálogos: KEV %d · EPSS %d · ATT&CK %d técnicas / %d tácticas\n",
		stats.KEVCount, stats.EPSSCount, stats.TechniquesCount, stats.TacticsCount)
	return 0
}

func formatInterval(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}
