package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

// ---------------------------------------------------------------------------
// watch rules

func validateRule(r *intel.WatchRule) error {
	r.Name = cleanCatalogText(r.Name, 120)
	if r.Name == "" {
		return fmt.Errorf("%w: la regla necesita nombre", ErrInvalid)
	}
	r.Keyword = cleanCatalogText(r.Keyword, 200)
	r.Type = strings.TrimSpace(r.Type)
	if r.Type != "" {
		valid := false
		for _, t := range intel.ValidTypes {
			if r.Type == t {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("%w: tipo de elemento %q", ErrInvalid, r.Type)
		}
	}
	r.SourceID = strings.TrimSpace(r.SourceID)
	if len([]rune(r.SourceID)) > 64 {
		return fmt.Errorf("%w: source_id demasiado largo", ErrInvalid)
	}
	if r.MinPriority < 0 || r.MinPriority > 100 {
		return fmt.Errorf("%w: min_priority debe estar entre 0 y 100", ErrInvalid)
	}
	return nil
}

// CreateRule stores a new watch rule.
func (s *Store) CreateRule(r intel.WatchRule, now time.Time) (intel.WatchRule, error) {
	if err := validateRule(&r); err != nil {
		return intel.WatchRule{}, err
	}
	if r.ID == "" {
		r.ID = newID("rule")
	}
	r.CreatedAt = now.UTC()
	_, err := s.db.Exec(`INSERT INTO watch_rules(id, name, keyword, type, source_id, min_priority, enabled, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, r.ID, r.Name, r.Keyword, r.Type, r.SourceID, r.MinPriority,
		boolInt(r.Enabled), fmtTime(r.CreatedAt), fmtTime(now))
	if err != nil {
		return intel.WatchRule{}, err
	}
	return r, nil
}

// UpdateRule modifies an existing rule.
func (s *Store) UpdateRule(r intel.WatchRule, now time.Time) (intel.WatchRule, error) {
	if strings.TrimSpace(r.ID) == "" {
		return intel.WatchRule{}, fmt.Errorf("%w: falta id de regla", ErrInvalid)
	}
	if err := validateRule(&r); err != nil {
		return intel.WatchRule{}, err
	}
	res, err := s.db.Exec(`UPDATE watch_rules SET name=?, keyword=?, type=?, source_id=?, min_priority=?, enabled=?, updated_at=? WHERE id=?`,
		r.Name, r.Keyword, r.Type, r.SourceID, r.MinPriority, boolInt(r.Enabled), fmtTime(now), r.ID)
	if err != nil {
		return intel.WatchRule{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return intel.WatchRule{}, ErrNotFound
	}
	got, found, err := s.GetRule(r.ID)
	if err != nil {
		return intel.WatchRule{}, err
	}
	if !found {
		return intel.WatchRule{}, ErrNotFound
	}
	return got, nil
}

// DeleteRule removes a watch rule and its alerts.
func (s *Store) DeleteRule(id string) error {
	res, err := s.db.Exec(`DELETE FROM watch_rules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const ruleCols = `id, name, keyword, type, source_id, min_priority, enabled, created_at`

func scanRule(sc interface{ Scan(...any) error }) (intel.WatchRule, error) {
	var r intel.WatchRule
	var enabled int
	var createdAt string
	err := sc.Scan(&r.ID, &r.Name, &r.Keyword, &r.Type, &r.SourceID, &r.MinPriority, &enabled, &createdAt)
	if err != nil {
		return r, err
	}
	r.Enabled = enabled == 1
	r.CreatedAt = parseTime(createdAt)
	return r, nil
}

// GetRule returns one watch rule.
func (s *Store) GetRule(id string) (intel.WatchRule, bool, error) {
	r, err := scanRule(s.db.QueryRow(`SELECT `+ruleCols+` FROM watch_rules WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return intel.WatchRule{}, false, nil
	}
	if err != nil {
		return intel.WatchRule{}, false, err
	}
	return r, true, nil
}

// ListRules returns all watch rules, newest last.
func (s *Store) ListRules() ([]intel.WatchRule, error) {
	rows, err := s.db.Query(`SELECT ` + ruleCols + ` FROM watch_rules ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []intel.WatchRule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// internal alerts

// EvaluateRules tests newly ingested items against enabled watch rules and
// persists one alert per (rule, item) pair. It returns only the new alerts.
func (s *Store) EvaluateRules(items []intel.Item, now time.Time) ([]intel.Alert, error) {
	alerts := []intel.Alert{}
	if len(items) == 0 {
		return alerts, nil
	}
	rules, err := s.ListRules()
	if err != nil {
		return nil, err
	}
	enabled := make([]intel.WatchRule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled {
			enabled = append(enabled, r)
		}
	}
	if len(enabled) == 0 {
		return alerts, nil
	}
	sourceNames := map[string]string{}
	rows, err := s.db.Query(`SELECT source_id, name FROM sources`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return nil, err
		}
		sourceNames[id] = name
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO alerts(
		id, rule_id, rule_name, item_id, item_title, item_type, source_id, source_name,
		severity, priority, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	nowText := fmtTime(now)
	for _, it := range items {
		for _, rule := range enabled {
			if !intel.RuleMatches(rule, it) {
				continue
			}
			alert := intel.Alert{
				ID:         newID("alert"),
				RuleID:     rule.ID,
				RuleName:   rule.Name,
				ItemID:     it.ID,
				ItemTitle:  it.Title,
				ItemType:   it.Type,
				SourceID:   it.SourceID,
				SourceName: sourceNames[it.SourceID],
				Severity:   it.Severity,
				Priority:   it.Priority,
				CreatedAt:  now.UTC(),
			}
			res, err := stmt.Exec(alert.ID, alert.RuleID, alert.RuleName, alert.ItemID, alert.ItemTitle,
				alert.ItemType, alert.SourceID, alert.SourceName, alert.Severity, alert.Priority, nowText)
			if err != nil {
				return nil, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				alerts = append(alerts, alert)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return alerts, nil
}

const alertCols = `id, rule_id, rule_name, item_id, item_title, item_type, source_id, source_name,
	severity, priority, created_at, read_at`

func scanAlert(sc interface{ Scan(...any) error }) (intel.Alert, error) {
	var a intel.Alert
	var createdAt string
	var readAt sql.NullString
	err := sc.Scan(&a.ID, &a.RuleID, &a.RuleName, &a.ItemID, &a.ItemTitle, &a.ItemType,
		&a.SourceID, &a.SourceName, &a.Severity, &a.Priority, &createdAt, &readAt)
	if err != nil {
		return a, err
	}
	a.CreatedAt = parseTime(createdAt)
	a.ReadAt = parseTimePtr(readAt)
	return a, nil
}

// ListAlerts returns alerts newest first.
func (s *Store) ListAlerts(onlyUnread bool, limit, offset int) ([]intel.Alert, int, error) {
	limit, offset = clampPagination(limit, offset)
	where := "1=1"
	if onlyUnread {
		where = "read_at IS NULL"
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE ` + where).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(`SELECT `+alertCols+` FROM alerts WHERE `+where+`
		ORDER BY created_at DESC, priority DESC, id LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]intel.Alert, 0, limit)
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// MarkAlertRead marks a single alert as read.
func (s *Store) MarkAlertRead(id string, now time.Time) error {
	res, err := s.db.Exec(`UPDATE alerts SET read_at = COALESCE(read_at, ?) WHERE id = ?`, fmtTime(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkAllAlertsRead marks all unread alerts as read and returns how many changed.
func (s *Store) MarkAllAlertsRead(now time.Time) (int64, error) {
	res, err := s.db.Exec(`UPDATE alerts SET read_at = ? WHERE read_at IS NULL`, fmtTime(now))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CountUnreadAlerts returns the number of unread alerts.
func (s *Store) CountUnreadAlerts() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE read_at IS NULL`).Scan(&n)
	return n, err
}
