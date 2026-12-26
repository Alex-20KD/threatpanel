// Package store persists normalized threat-intelligence items, source state,
// catalogs, watch rules and internal alerts in a single SQLite database.
package store

import (
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

//go:embed schema.sql
var schemaFS embed.FS

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = errors.New("no encontrado")

const (
	defaultMaxRawBytes = 16 * 1024
	schemaVersion      = "1"
)

// Options controls retention inside the store.
type Options struct {
	RetentionDays    int
	RawRetentionDays int
	MaxRawBytes      int
}

// Store wraps the SQLite database.
type Store struct {
	db        *sql.DB
	opts      Options
	now       func() time.Time
	retention time.Duration
	rawKeep   time.Duration
}

const dsnPragmas = "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"

// Open opens (creating if needed) the SQLite database and applies the schema.
func Open(path string, opts Options) (*Store, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("ruta de base de datos vacía")
	}
	if opts.RetentionDays <= 0 {
		opts.RetentionDays = 90
	}
	if opts.RawRetentionDays < 0 {
		opts.RawRetentionDays = 14
	}
	if opts.MaxRawBytes <= 0 {
		opts.MaxRawBytes = defaultMaxRawBytes
	}
	dsn := path
	if strings.HasPrefix(path, "file:") {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		dsn = path + sep + dsnPragmas
	} else {
		if path != ":memory:" {
			if dir := filepath.Dir(path); dir != "" && dir != "." {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					return nil, fmt.Errorf("crear directorio de datos: %w", err)
				}
			}
			dsn = "file:" + path + "?" + dsnPragmas
		}
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("abrir sqlite: %w", err)
	}
	if path == ":memory:" || strings.Contains(path, "mode=memory") {
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(4)
		db.SetMaxIdleConns(4)
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("conectar sqlite: %w", err)
	}
	s := &Store{
		db:        db,
		opts:      opts,
		now:       time.Now,
		retention: time.Duration(opts.RetentionDays) * 24 * time.Hour,
		rawKeep:   time.Duration(opts.RawRetentionDays) * 24 * time.Hour,
	}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying handle for tests and maintenance commands.
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) migrate() error {
	schema, err := schemaFS.ReadFile("schema.sql")
	if err != nil {
		return fmt.Errorf("leer esquema: %w", err)
	}
	if _, err := s.db.Exec(string(schema)); err != nil {
		return fmt.Errorf("aplicar esquema: %w", err)
	}
	if _, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES('schema_version', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, schemaVersion); err != nil {
		return fmt.Errorf("registrar versión de esquema: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// small helpers

func fmtTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func fmtTimePtr(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return fmtTime(*t)
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t.UTC()
}

func parseTimePtr(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, ns.String)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

func newID(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return prefix + "_" + intel.HashString(fmt.Sprintf("%d", time.Now().UnixNano()))
	}
	return prefix + "_" + hex.EncodeToString(b)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// source metadata and state

// UpsertSources registers the static metadata of every source and preserves the
// existing runtime state.
func (s *Store) UpsertSources(metas []intel.SourceMeta, now time.Time) error {
	nowText := fmtTime(now)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, m := range metas {
		id := strings.TrimSpace(m.ID)
		if id == "" || strings.TrimSpace(m.Name) == "" {
			return errors.New("fuente sin id o nombre")
		}
		if _, err := tx.Exec(`INSERT INTO sources(
			source_id, name, category, description, requires_key, credential_env, docs_url,
			feed_kind, sort_order, initial_window_days, enabled, interval_seconds, updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(source_id) DO UPDATE SET
				name=excluded.name, category=excluded.category, description=excluded.description,
				requires_key=excluded.requires_key, credential_env=excluded.credential_env,
				docs_url=excluded.docs_url, feed_kind=excluded.feed_kind, sort_order=excluded.sort_order,
				initial_window_days=excluded.initial_window_days, enabled=excluded.enabled,
				interval_seconds=excluded.interval_seconds, updated_at=excluded.updated_at`,
			id, m.Name, m.Category, sanitizeText(m.Description), boolInt(m.RequiresKey), m.CredentialEnv,
			m.DocsURL, m.FeedKind, m.SortOrder, m.InitialWindowDays, boolInt(m.Enabled),
			int(m.Interval.Seconds()), nowText); err != nil {
			return fmt.Errorf("registrar fuente %s: %w", id, err)
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO source_state(source_id, status, updated_at) VALUES(?, 'pending', ?)`, id, nowText); err != nil {
			return fmt.Errorf("estado inicial %s: %w", id, err)
		}
	}
	return tx.Commit()
}

// SaveSourceState persists the runtime synchronization state of a source.
func (s *Store) SaveSourceState(st intel.SourceState, now time.Time) error {
	if strings.TrimSpace(st.SourceID) == "" {
		return errors.New("source_id vacío")
	}
	var lastAttempt, lastSuccess, lastItem, nextPoll any
	if st.LastAttemptAt != nil {
		lastAttempt = fmtTime(*st.LastAttemptAt)
	}
	if st.LastSuccessAt != nil {
		lastSuccess = fmtTime(*st.LastSuccessAt)
	}
	if st.LastItemAt != nil {
		lastItem = fmtTime(*st.LastItemAt)
	}
	if st.NextPollAt != nil {
		nextPoll = fmtTime(*st.NextPollAt)
	}
	_, err := s.db.Exec(`INSERT INTO source_state(
		source_id, status, last_attempt_at, last_success_at, last_item_at, next_poll_at,
		last_error, error_code, consecutive_failures, cursor, etag, last_modified,
		items_last_run, note, duration_ms, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(source_id) DO UPDATE SET
			status=excluded.status, last_attempt_at=excluded.last_attempt_at,
			last_success_at=excluded.last_success_at, last_item_at=excluded.last_item_at,
			next_poll_at=excluded.next_poll_at, last_error=excluded.last_error,
			error_code=excluded.error_code, consecutive_failures=excluded.consecutive_failures,
			cursor=excluded.cursor, etag=excluded.etag, last_modified=excluded.last_modified,
			items_last_run=excluded.items_last_run, note=excluded.note,
			duration_ms=excluded.duration_ms, updated_at=excluded.updated_at`,
		st.SourceID, st.Status, lastAttempt, lastSuccess, lastItem, nextPoll,
		sanitizeText(st.LastError), st.ErrorCode, st.ConsecutiveFailures, st.Cursor, st.ETag,
		st.LastModified, st.ItemsLastRun, sanitizeText(st.Note), st.DurationMS, fmtTime(now))
	if err != nil {
		return fmt.Errorf("guardar estado de %s: %w", st.SourceID, err)
	}
	return nil
}

const sourceStateSelect = `
SELECT s.source_id, s.name, s.category, s.description, s.requires_key, s.credential_env,
       s.docs_url, s.feed_kind, s.sort_order, s.enabled, s.interval_seconds,
       COALESCE(st.status, 'pending'), st.last_attempt_at, st.last_success_at, st.last_item_at,
       st.next_poll_at, COALESCE(st.last_error, ''), COALESCE(st.error_code, ''),
       COALESCE(st.consecutive_failures, 0), COALESCE(st.cursor, ''), COALESCE(st.etag, ''),
       COALESCE(st.last_modified, ''), COALESCE(st.items_last_run, 0), COALESCE(st.note, ''),
       COALESCE(st.duration_ms, 0), st.updated_at,
       (SELECT COUNT(*) FROM items i WHERE i.source_id = s.source_id),
       (SELECT COUNT(*) FROM items i WHERE i.source_id = s.source_id AND i.published_at >= ?)
FROM sources s
LEFT JOIN source_state st ON st.source_id = s.source_id`

func scanSourceState(sc interface{ Scan(...any) error }) (intel.SourceState, error) {
	var st intel.SourceState
	var requiresKey, enabled int
	var lastAttempt, lastSuccess, lastItem, nextPoll, updated sql.NullString
	err := sc.Scan(
		&st.SourceID, &st.Name, &st.Category, &st.Description, &requiresKey, &st.CredentialEnv,
		&st.DocsURL, &st.FeedKind, &st.SortOrder, &enabled, &st.IntervalSeconds,
		&st.Status, &lastAttempt, &lastSuccess, &lastItem,
		&nextPoll, &st.LastError, &st.ErrorCode,
		&st.ConsecutiveFailures, &st.Cursor, &st.ETag,
		&st.LastModified, &st.ItemsLastRun, &st.Note,
		&st.DurationMS, &updated,
		&st.TotalItems, &st.Items24h,
	)
	if err != nil {
		return st, err
	}
	st.RequiresKey = requiresKey == 1
	st.Enabled = enabled == 1
	st.LastAttemptAt = parseTimePtr(lastAttempt)
	st.LastSuccessAt = parseTimePtr(lastSuccess)
	st.LastItemAt = parseTimePtr(lastItem)
	st.NextPollAt = parseTimePtr(nextPoll)
	st.UpdatedAt = parseTimePtr(updated)
	return st, nil
}

// ListSourceStates returns every source joined with its state and counters.
func (s *Store) ListSourceStates(now time.Time) ([]intel.SourceState, error) {
	cutoff := fmtTime(now.Add(-24 * time.Hour))
	rows, err := s.db.Query(sourceStateSelect+" ORDER BY s.sort_order, s.source_id", cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]intel.SourceState, 0, 12)
	for rows.Next() {
		st, err := scanSourceState(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// GetSourceState returns the state of one source.
func (s *Store) GetSourceState(id string, now time.Time) (intel.SourceState, bool, error) {
	cutoff := fmtTime(now.Add(-24 * time.Hour))
	row := s.db.QueryRow(sourceStateSelect+" WHERE s.source_id = ?", cutoff, id)
	st, err := scanSourceState(row)
	if errors.Is(err, sql.ErrNoRows) {
		return intel.SourceState{}, false, nil
	}
	if err != nil {
		return intel.SourceState{}, false, err
	}
	return st, true, nil
}

// ---------------------------------------------------------------------------
// aggregate stats

// Stats is the dashboard summary computed from persisted data.
type Stats struct {
	GeneratedAt             time.Time        `json:"generated_at"`
	ItemsTotal              int64            `json:"items_total"`
	Items24h                int64            `json:"items_24h"`
	Items7d                 int64            `json:"items_7d"`
	BySeverity              map[string]int64 `json:"by_severity"`
	ByType                  map[string]int64 `json:"by_type"`
	BySource                map[string]int64 `json:"by_source"`
	Triage                  map[string]int64 `json:"triage"`
	AlertsTotal             int64            `json:"alerts_total"`
	AlertsUnread            int64            `json:"alerts_unread"`
	RulesTotal              int64            `json:"rules_total"`
	KEVCount                int64            `json:"kev_count"`
	EPSSCount               int64            `json:"epss_count"`
	TechniquesCount         int64            `json:"techniques_count"`
	TacticsCount            int64            `json:"tactics_count"`
	SourcesTotal            int              `json:"sources_total"`
	SourcesOK               int              `json:"sources_ok"`
	SourcesError            int              `json:"sources_error"`
	SourcesNeedsCredentials int              `json:"sources_needs_credentials"`
	SourcesDisabled         int              `json:"sources_disabled"`
	SourcesPending          int              `json:"sources_pending"`
	LastItemAt              *time.Time       `json:"last_item_at,omitempty"`
}

// Stats computes the dashboard summary. BySeverity, ByType and BySource cover
// the last 24 hours of published items; Triage covers all retained items.
func (s *Store) Stats(now time.Time) (Stats, error) {
	st := Stats{
		GeneratedAt: now.UTC(),
		BySeverity:  map[string]int64{},
		ByType:      map[string]int64{},
		BySource:    map[string]int64{},
		Triage:      map[string]int64{},
	}
	cutoff24 := fmtTime(now.Add(-24 * time.Hour))
	cutoff7 := fmtTime(now.Add(-7 * 24 * time.Hour))
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN published_at >= ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN published_at >= ? THEN 1 ELSE 0 END),0) FROM items`, cutoff24, cutoff7).
		Scan(&st.ItemsTotal, &st.Items24h, &st.Items7d); err != nil {
		return st, err
	}
	var lastItem sql.NullString
	if err := s.db.QueryRow(`SELECT MAX(ingested_at) FROM items`).Scan(&lastItem); err != nil {
		return st, err
	}
	st.LastItemAt = parseTimePtr(lastItem)
	if err := s.groupCounts(`SELECT severity, COUNT(*) FROM items WHERE published_at >= ? GROUP BY severity`, cutoff24, st.BySeverity); err != nil {
		return st, err
	}
	if err := s.groupCounts(`SELECT type, COUNT(*) FROM items WHERE published_at >= ? GROUP BY type`, cutoff24, st.ByType); err != nil {
		return st, err
	}
	if err := s.groupCounts(`SELECT source_id, COUNT(*) FROM items WHERE published_at >= ? GROUP BY source_id`, cutoff24, st.BySource); err != nil {
		return st, err
	}
	if err := s.groupCounts(`SELECT triage_status, COUNT(*) FROM items GROUP BY triage_status`, "", st.Triage); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN read_at IS NULL THEN 1 ELSE 0 END),0) FROM alerts`).
		Scan(&st.AlertsTotal, &st.AlertsUnread); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM watch_rules`).Scan(&st.RulesTotal); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM kev`).Scan(&st.KEVCount); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM epss`).Scan(&st.EPSSCount); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM techniques`).Scan(&st.TechniquesCount); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM tactics`).Scan(&st.TacticsCount); err != nil {
		return st, err
	}
	sources, err := s.ListSourceStates(now)
	if err != nil {
		return st, err
	}
	st.SourcesTotal = len(sources)
	for _, src := range sources {
		if !src.Enabled {
			st.SourcesDisabled++
			continue
		}
		switch src.Status {
		case "ok":
			st.SourcesOK++
		case "error", "backoff", "rate_limited", "auth_error":
			st.SourcesError++
		case "needs_credentials":
			st.SourcesNeedsCredentials++
		default:
			st.SourcesPending++
		}
	}
	return st, nil
}

func (s *Store) groupCounts(query string, arg any, dst map[string]int64) error {
	var rows *sql.Rows
	var err error
	if arg == "" {
		rows, err = s.db.Query(query)
	} else {
		rows, err = s.db.Query(query, arg)
	}
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var n int64
		if err := rows.Scan(&key, &n); err != nil {
			return err
		}
		dst[key] = n
	}
	return rows.Err()
}

// sanitizeText removes NUL bytes (SQLite text cannot contain them reliably)
// and trims an overlong string.
func sanitizeText(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) > 4000 {
		runes := []rune(s)
		if len(runes) > 2000 {
			s = string(runes[:1999]) + "…"
		}
	}
	return s
}
