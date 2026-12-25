package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

// ---------------------------------------------------------------------------
// CISA KEV catalog

func cleanCatalogText(s string, max int) string {
	return intel.Truncate(intel.CleanText(s, true), max)
}

// ReplaceKEV atomically replaces the Known Exploited Vulnerabilities catalog.
func (s *Store) ReplaceKEV(records []intel.KEVRecord, now time.Time) error {
	nowText := fmtTime(now)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM kev`); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO kev(
		cve_id, vendor, product, name, date_added, due_date, known_ransomware, ransomware,
		short_description, required_action, notes, cwes_json, catalog_version, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET
			vendor=excluded.vendor, product=excluded.product, name=excluded.name,
			date_added=excluded.date_added, due_date=excluded.due_date,
			known_ransomware=excluded.known_ransomware, ransomware=excluded.ransomware,
			short_description=excluded.short_description, required_action=excluded.required_action,
			notes=excluded.notes, cwes_json=excluded.cwes_json,
			catalog_version=excluded.catalog_version, updated_at=excluded.updated_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range records {
		cve := intel.NormalizeCVE(r.CVEID)
		if cve == "" {
			continue
		}
		cwes := make([]string, 0, len(r.CWEs))
		for _, cwe := range r.CWEs {
			cwe = strings.ToUpper(strings.TrimSpace(cwe))
			if cwe != "" {
				cwes = append(cwes, cwe)
			}
		}
		cwesJSON, err := marshalJSON(nonNil(cwes))
		if err != nil {
			return err
		}
		if _, err := stmt.Exec(cve, cleanCatalogText(r.Vendor, 200), cleanCatalogText(r.Product, 200),
			cleanCatalogText(r.Name, 400), cleanCatalogText(r.DateAdded, 32), cleanCatalogText(r.DueDate, 32),
			cleanCatalogText(r.KnownRansomware, 64), boolInt(r.Ransomware),
			cleanCatalogText(r.ShortDescription, 2000), cleanCatalogText(r.RequiredAction, 2000),
			cleanCatalogText(r.Notes, 2000), cwesJSON, cleanCatalogText(r.CatalogVersion, 64), nowText); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanKEV(sc interface{ Scan(...any) error }) (intel.KEVRecord, error) {
	var r intel.KEVRecord
	var ransomware int
	var cwesJSON string
	err := sc.Scan(&r.CVEID, &r.Vendor, &r.Product, &r.Name, &r.DateAdded, &r.DueDate,
		&r.KnownRansomware, &ransomware, &r.ShortDescription, &r.RequiredAction, &r.Notes,
		&cwesJSON, &r.CatalogVersion)
	if err != nil {
		return r, err
	}
	r.Ransomware = ransomware == 1
	if err := json.Unmarshal([]byte(cwesJSON), &r.CWEs); err != nil || r.CWEs == nil {
		r.CWEs = []string{}
	}
	return r, nil
}

const kevCols = `cve_id, vendor, product, name, date_added, due_date, known_ransomware, ransomware,
	short_description, required_action, notes, cwes_json, catalog_version`

// GetKEV returns one KEV record by CVE.
func (s *Store) GetKEV(cve string) (*intel.KEVRecord, bool, error) {
	cve = intel.NormalizeCVE(cve)
	if cve == "" {
		return nil, false, nil
	}
	r, err := scanKEV(s.db.QueryRow(`SELECT `+kevCols+` FROM kev WHERE cve_id = ?`, cve))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &r, true, nil
}

// ListKEV lists catalog entries matching an optional free-text query.
func (s *Store) ListKEV(query string, limit int) ([]intel.KEVRecord, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	where := "1=1"
	args := []any{}
	var total int
	q := strings.TrimSpace(query)
	if q != "" {
		like := "%" + escapeLike(strings.ToLower(q)) + "%"
		where = `(lower(cve_id) LIKE ? ESCAPE '\' OR lower(vendor) LIKE ? ESCAPE '\'
			OR lower(product) LIKE ? ESCAPE '\' OR lower(name) LIKE ? ESCAPE '\'
			OR lower(short_description) LIKE ? ESCAPE '\' OR lower(required_action) LIKE ? ESCAPE '\'
			OR lower(known_ransomware) LIKE ? ESCAPE '\' OR lower(cwes_json) LIKE ? ESCAPE '\')`
		args = append(args, like, like, like, like, like, like, like, like)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM kev WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(`SELECT `+kevCols+` FROM kev WHERE `+where+` ORDER BY date_added DESC, cve_id LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]intel.KEVRecord, 0, limit)
	for rows.Next() {
		r, err := scanKEV(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// CountKEV returns the number of entries in the KEV catalog.
func (s *Store) CountKEV() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM kev`).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------------------
// FIRST EPSS

// ReplaceEPSS atomically replaces the EPSS scores snapshot.
func (s *Store) ReplaceEPSS(records []intel.EPSSRecord, now time.Time) error {
	nowText := fmtTime(now)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM epss`); err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO epss(cve_id, score, percentile, scored_at, updated_at)
		VALUES(?,?,?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET score=excluded.score, percentile=excluded.percentile,
			scored_at=excluded.scored_at, updated_at=excluded.updated_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range records {
		cve := intel.NormalizeCVE(r.CVEID)
		if cve == "" {
			continue
		}
		score, pct := r.Score, r.Percentile
		if score < 0 {
			score = 0
		} else if score > 1 {
			score = 1
		}
		if pct < 0 {
			pct = 0
		} else if pct > 1 {
			pct = 1
		}
		if _, err := stmt.Exec(cve, score, pct, cleanCatalogText(r.ScoredAt, 40), nowText); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetEPSS returns the EPSS score of a CVE.
func (s *Store) GetEPSS(cve string) (*intel.EPSSRecord, bool, error) {
	cve = intel.NormalizeCVE(cve)
	if cve == "" {
		return nil, false, nil
	}
	var r intel.EPSSRecord
	err := s.db.QueryRow(`SELECT cve_id, score, percentile, scored_at FROM epss WHERE cve_id = ?`, cve).
		Scan(&r.CVEID, &r.Score, &r.Percentile, &r.ScoredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &r, true, nil
}

// CountEPSS returns the number of stored EPSS scores.
func (s *Store) CountEPSS() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM epss`).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------------------
// MITRE ATT&CK catalog

// ReplaceAttack atomically replaces tactics and techniques.
func (s *Store) ReplaceAttack(tactics []intel.Tactic, techniques []intel.Technique, now time.Time) error {
	nowText := fmtTime(now)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM tactics`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM techniques`); err != nil {
		return err
	}
	tStmt, err := tx.Prepare(`INSERT OR REPLACE INTO tactics(shortname, external_id, name, description, sort_order, updated_at)
		VALUES(?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer tStmt.Close()
	for _, t := range tactics {
		short := cleanCatalogText(t.ShortName, 100)
		if short == "" {
			continue
		}
		if _, err := tStmt.Exec(short, cleanCatalogText(t.ExternalID, 64), cleanCatalogText(t.Name, 200),
			cleanCatalogText(t.Description, 2000), t.SortOrder, nowText); err != nil {
			return err
		}
	}
	techStmt, err := tx.Prepare(`INSERT OR REPLACE INTO techniques(
		external_id, stix_id, name, description, tactics_json, platforms_json,
		is_subtechnique, deprecated, url, modified, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer techStmt.Close()
	for _, t := range techniques {
		ext := strings.ToUpper(strings.TrimSpace(t.ExternalID))
		if ext == "" {
			continue
		}
		tacticsJSON, err := marshalJSON(nonNil(t.Tactics))
		if err != nil {
			return err
		}
		platformsJSON, err := marshalJSON(nonNil(t.Platforms))
		if err != nil {
			return err
		}
		if _, err := techStmt.Exec(ext, cleanCatalogText(t.STIXID, 120), cleanCatalogText(t.Name, 300),
			cleanCatalogText(t.Description, 8000), tacticsJSON, platformsJSON,
			boolInt(t.IsSubtechnique), boolInt(t.Deprecated), intel.SafeHTTPURL(t.URL),
			cleanCatalogText(t.Modified, 40), nowText); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListTactics lists ATT&CK tactics in kill-chain order.
func (s *Store) ListTactics() ([]intel.Tactic, error) {
	rows, err := s.db.Query(`SELECT shortname, external_id, name, description, sort_order FROM tactics ORDER BY sort_order, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []intel.Tactic{}
	for rows.Next() {
		var t intel.Tactic
		if err := rows.Scan(&t.ShortName, &t.ExternalID, &t.Name, &t.Description, &t.SortOrder); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

const techniqueCols = `external_id, stix_id, name, description, tactics_json, platforms_json,
	is_subtechnique, deprecated, url, modified`

func scanTechnique(sc interface{ Scan(...any) error }) (intel.Technique, error) {
	var t intel.Technique
	var tacticsJSON, platformsJSON string
	var isSub, deprecated int
	err := sc.Scan(&t.ExternalID, &t.STIXID, &t.Name, &t.Description, &tacticsJSON, &platformsJSON,
		&isSub, &deprecated, &t.URL, &t.Modified)
	if err != nil {
		return t, err
	}
	t.IsSubtechnique = isSub == 1
	t.Deprecated = deprecated == 1
	if err := json.Unmarshal([]byte(tacticsJSON), &t.Tactics); err != nil || t.Tactics == nil {
		t.Tactics = []string{}
	}
	if err := json.Unmarshal([]byte(platformsJSON), &t.Platforms); err != nil || t.Platforms == nil {
		t.Platforms = []string{}
	}
	return t, nil
}

// ListTechniques lists techniques filtered by free text and tactic short name.
func (s *Store) ListTechniques(query, tactic string, limit int) ([]intel.Technique, int, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	where := []string{"1=1"}
	args := []any{}
	for _, token := range strings.Fields(strings.ToLower(strings.TrimSpace(query))) {
		like := "%" + escapeLike(token) + "%"
		where = append(where, `(lower(name) LIKE ? ESCAPE '\' OR lower(external_id) LIKE ? ESCAPE '\'
			OR lower(stix_id) LIKE ? ESCAPE '\' OR lower(description) LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like)
	}
	if v := strings.ToLower(strings.TrimSpace(tactic)); v != "" {
		where = append(where, `EXISTS (SELECT 1 FROM json_each(techniques.tactics_json) je WHERE lower(je.value) = ?)`)
		args = append(args, v)
	}
	whereSQL := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM techniques WHERE `+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(`SELECT `+techniqueCols+` FROM techniques WHERE `+whereSQL+`
		ORDER BY is_subtechnique, external_id LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]intel.Technique, 0, limit)
	for rows.Next() {
		t, err := scanTechnique(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, t)
	}
	return out, total, rows.Err()
}

// CountTechniques returns the number of stored techniques.
func (s *Store) CountTechniques() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM techniques`).Scan(&n)
	return n, err
}

// CountTactics returns the number of stored tactics.
func (s *Store) CountTactics() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM tactics`).Scan(&n)
	return n, err
}

// GetTechnique returns a single technique by ATT&CK ID (e.g. T1059.001).
func (s *Store) GetTechnique(externalID string) (*intel.Technique, bool, error) {
	ext := strings.ToUpper(strings.TrimSpace(externalID))
	if ext == "" {
		return nil, false, nil
	}
	t, err := scanTechnique(s.db.QueryRow(`SELECT `+techniqueCols+` FROM techniques WHERE external_id = ?`, ext))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &t, true, nil
}
