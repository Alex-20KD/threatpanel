package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

// ErrInvalid wraps validation errors for caller-supplied values.
var ErrInvalid = errors.New("valor inválido")

// UpsertResult reports the outcome of a batch of items from one source.
type UpsertResult struct {
	New            []intel.Item `json:"-"`
	Updated        []intel.Item `json:"-"`
	NewCount       int          `json:"new_count"`
	UpdatedCount   int          `json:"updated_count"`
	UnchangedCount int          `json:"unchanged_count"`
}

type cveEnrichment struct {
	kev        bool
	ransomware bool
	hasEPSS    bool
	score      float64
	percentile float64
}

func enrichmentFor(tx *sql.Tx, cves []string) (cveEnrichment, error) {
	var e cveEnrichment
	if len(cves) == 0 {
		return e, nil
	}
	for _, cve := range cves {
		var ransomware int
		err := tx.QueryRow(`SELECT ransomware FROM kev WHERE cve_id = ?`, cve).Scan(&ransomware)
		switch {
		case err == nil:
			e.kev = true
			if ransomware == 1 {
				e.ransomware = true
			}
		case errors.Is(err, sql.ErrNoRows):
		default:
			return e, err
		}
	}
	for _, cve := range cves {
		var score, percentile float64
		err := tx.QueryRow(`SELECT score, percentile FROM epss WHERE cve_id = ?`, cve).Scan(&score, &percentile)
		switch {
		case err == nil:
			if !e.hasEPSS || percentile > e.percentile {
				e.hasEPSS = true
				e.score = score
				e.percentile = percentile
			}
		case errors.Is(err, sql.ErrNoRows):
		default:
			return e, err
		}
	}
	return e, nil
}

// applyEnrichment computes effective priority/severity from the base values and
// the current KEV/EPSS catalogs. baseSeverity is used instead of the current
// severity so recomputation is idempotent and can also lower a stale severity.
func applyEnrichment(it *intel.Item, baseSeverity string, e cveEnrichment) {
	if len(it.CVEs) == 0 {
		return
	}
	it.IsKEV = e.kev
	it.KEVRansomware = e.ransomware
	if e.hasEPSS {
		score, percentile := e.score, e.percentile
		it.EPSSScore = &score
		it.EPSSPercentile = &percentile
	} else {
		it.EPSSScore = nil
		it.EPSSPercentile = nil
	}
	it.Priority, it.Severity = intel.RecomputeCVEPriority(it.BaseScore, it.Type, baseSeverity, e.kev, e.ransomware, e.hasEPSS, e.percentile)
}

// encodeRaw serializes an untrusted raw payload for storage, truncating large
// payloads to a JSON preview and applying the raw retention deadline.
func (s *Store) encodeRaw(raw any, now time.Time) (sql.NullString, sql.NullString) {
	if raw == nil || s.opts.RawRetentionDays <= 0 || s.rawKeep <= 0 {
		return sql.NullString{}, sql.NullString{}
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return sql.NullString{}, sql.NullString{}
	}
	if len(data) > s.opts.MaxRawBytes {
		previewLen := s.opts.MaxRawBytes
		for previewLen > 0 && previewLen < len(data) && (data[previewLen]&0xC0) == 0x80 {
			previewLen--
		}
		wrapped, err := json.Marshal(map[string]any{
			"truncated":      true,
			"original_bytes": len(data),
			"preview":        string(data[:previewLen]),
		})
		if err != nil {
			return sql.NullString{}, sql.NullString{}
		}
		data = wrapped
	}
	expires := fmtTime(now.Add(s.rawKeep))
	return sql.NullString{String: string(data), Valid: true}, sql.NullString{String: expires, Valid: true}
}

func marshalJSON(v any) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func nullFloat(v *float64) any {
	if v == nil {
		return nil
	}
	return *v
}

type existingItem struct {
	id           string
	fingerprint  string
	typ          string
	title        string
	summary      string
	url          string
	publishedAt  string
	severity     string
	baseSeverity string
	baseScore    int
	priority     int
	confidence   int
	isKEV        int
	ransomware   int
	epssScore    sql.NullFloat64
	epssPct      sql.NullFloat64
	tagsJSON     string
	cvesJSON     string
	detailsJSON  string
}

func sameNullableFloat(stored sql.NullFloat64, v *float64) bool {
	if !stored.Valid {
		return v == nil
	}
	return v != nil && stored.Float64 == *v
}

// UpsertItems inserts or updates normalized items for a source. Existing triage
// decisions and first-seen timestamps are preserved. It returns the newly
// inserted items and the existing items whose persisted content changed.
func (s *Store) UpsertItems(sourceID string, items []intel.Item, now time.Time) (UpsertResult, error) {
	var res UpsertResult
	now = now.UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return res, err
	}
	defer tx.Rollback()

	for i := range items {
		it := items[i]
		it.SourceID = sourceID
		intel.FinalizeItem(&it, now)
		baseSeverity := it.Severity
		e, err := enrichmentFor(tx, it.CVEs)
		if err != nil {
			return res, fmt.Errorf("enriquecer %s: %w", it.ID, err)
		}
		applyEnrichment(&it, baseSeverity, e)

		tagsJSON, err := marshalJSON(nonNil(it.Tags))
		if err != nil {
			return res, err
		}
		cvesJSON, err := marshalJSON(nonNil(it.CVEs))
		if err != nil {
			return res, err
		}
		if it.Details == nil {
			it.Details = map[string]any{}
		}
		detailsJSON, err := marshalJSON(it.Details)
		if err != nil {
			return res, err
		}
		rawPayload, rawExpires := s.encodeRaw(it.Raw, now)

		var ex existingItem
		err = tx.QueryRow(`SELECT id, fingerprint, type, title, summary, url, published_at,
			severity, base_severity, base_score, priority, confidence, is_kev, kev_ransomware,
			epss_score, epss_percentile, tags_json, cves_json, details_json
			FROM items WHERE source_id = ? AND external_id = ?`, sourceID, it.ExternalID).
			Scan(&ex.id, &ex.fingerprint, &ex.typ, &ex.title, &ex.summary, &ex.url, &ex.publishedAt,
				&ex.severity, &ex.baseSeverity, &ex.baseScore, &ex.priority, &ex.confidence, &ex.isKEV, &ex.ransomware,
				&ex.epssScore, &ex.epssPct, &ex.tagsJSON, &ex.cvesJSON, &ex.detailsJSON)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			_, err = tx.Exec(`INSERT INTO items(
				id, source_id, external_id, fingerprint, type, title, summary, url,
				published_at, ingested_at, first_seen_at, last_seen_at, severity, base_severity,
				base_score, priority, confidence, is_kev, kev_ransomware, epss_score, epss_percentile,
				triage_status, triage_note, triaged_at, tags_json, cves_json, details_json,
				raw_payload, raw_expires_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				it.ID, sourceID, it.ExternalID, it.Fingerprint, it.Type, it.Title, it.Summary, it.URL,
				fmtTime(it.PublishedAt), fmtTime(it.IngestedAt), fmtTime(now), fmtTime(now),
				it.Severity, baseSeverity, it.BaseScore, it.Priority, it.Confidence,
				boolInt(it.IsKEV), boolInt(it.KEVRansomware), nullFloat(it.EPSSScore), nullFloat(it.EPSSPercentile),
				it.TriageStatus, it.TriageNote, fmtTimePtr(it.TriagedAt), tagsJSON, cvesJSON, detailsJSON,
				rawPayload, rawExpires)
			if err != nil {
				return res, fmt.Errorf("insertar item %s: %w", it.ID, err)
			}
			if err := replaceItemIndexes(tx, it.ID, it); err != nil {
				return res, err
			}
			res.New = append(res.New, it)
			res.NewCount++
			continue
		case err != nil:
			return res, err
		}

		if ex.fingerprint == it.Fingerprint && ex.typ == it.Type && ex.title == it.Title &&
			ex.summary == it.Summary && ex.url == it.URL && ex.publishedAt == fmtTime(it.PublishedAt) &&
			ex.severity == it.Severity && ex.baseSeverity == baseSeverity && ex.baseScore == it.BaseScore &&
			ex.priority == it.Priority && ex.confidence == it.Confidence &&
			ex.isKEV == boolInt(it.IsKEV) && ex.ransomware == boolInt(it.KEVRansomware) &&
			sameNullableFloat(ex.epssScore, it.EPSSScore) && sameNullableFloat(ex.epssPct, it.EPSSPercentile) &&
			ex.tagsJSON == tagsJSON && ex.cvesJSON == cvesJSON && ex.detailsJSON == detailsJSON {
			res.UnchangedCount++
			continue
		}
		_, err = tx.Exec(`UPDATE items SET fingerprint=?, type=?, title=?, summary=?, url=?,
			published_at=?, last_seen_at=?, severity=?, base_severity=?, base_score=?, priority=?,
			confidence=?, is_kev=?, kev_ransomware=?, epss_score=?, epss_percentile=?,
			tags_json=?, cves_json=?, details_json=?, raw_payload=?, raw_expires_at=?
			WHERE id=? AND source_id=?`,
			it.Fingerprint, it.Type, it.Title, it.Summary, it.URL,
			fmtTime(it.PublishedAt), fmtTime(now), it.Severity, baseSeverity, it.BaseScore, it.Priority,
			it.Confidence, boolInt(it.IsKEV), boolInt(it.KEVRansomware), nullFloat(it.EPSSScore), nullFloat(it.EPSSPercentile),
			tagsJSON, cvesJSON, detailsJSON, rawPayload, rawExpires, ex.id, sourceID)
		if err != nil {
			return res, fmt.Errorf("actualizar item %s: %w", it.ID, err)
		}
		if err := replaceItemIndexes(tx, ex.id, it); err != nil {
			return res, err
		}
		// Preserve stored triage fields on the returned copy.
		var triageStatus, triageNote string
		var triagedAt sql.NullString
		if err := tx.QueryRow(`SELECT triage_status, triage_note, triaged_at FROM items WHERE id = ?`, ex.id).
			Scan(&triageStatus, &triageNote, &triagedAt); err == nil {
			it.ID = ex.id
			it.TriageStatus = triageStatus
			it.TriageNote = triageNote
			it.TriagedAt = parseTimePtr(triagedAt)
		}
		res.Updated = append(res.Updated, it)
		res.UpdatedCount++
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	return res, nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func replaceItemIndexes(tx *sql.Tx, itemID string, it intel.Item) error {
	if _, err := tx.Exec(`DELETE FROM item_iocs WHERE item_id = ?`, itemID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM item_cves WHERE item_id = ?`, itemID); err != nil {
		return err
	}
	for pos, ioc := range it.IOCs {
		value := ioc.Value
		if value == "" {
			value = ioc.Normalized
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO item_iocs(item_id, kind, value, normalized, position)
			VALUES(?,?,?,?,?)`, itemID, ioc.Kind, value, ioc.Normalized, pos); err != nil {
			return fmt.Errorf("indexar ioc %s: %w", it.ID, err)
		}
	}
	for _, cve := range it.CVEs {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO item_cves(item_id, cve) VALUES(?,?)`, itemID, cve); err != nil {
			return fmt.Errorf("indexar cve %s: %w", it.ID, err)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// reading items

const itemCols = `i.id, i.source_id, i.external_id, i.fingerprint, i.type, i.title, i.summary, i.url,
	i.published_at, i.ingested_at, i.severity, i.base_score, i.priority, i.confidence,
	i.is_kev, i.kev_ransomware, i.epss_score, i.epss_percentile,
	i.triage_status, i.triage_note, i.triaged_at, i.tags_json, i.cves_json, i.details_json`

func scanItem(sc interface{ Scan(...any) error }) (intel.Item, error) {
	var it intel.Item
	var publishedAt, ingestedAt string
	var isKEV, ransomware int
	var epssScore, epssPct sql.NullFloat64
	var triagedAt sql.NullString
	var tagsJSON, cvesJSON, detailsJSON string
	err := sc.Scan(&it.ID, &it.SourceID, &it.ExternalID, &it.Fingerprint, &it.Type, &it.Title, &it.Summary, &it.URL,
		&publishedAt, &ingestedAt, &it.Severity, &it.BaseScore, &it.Priority, &it.Confidence,
		&isKEV, &ransomware, &epssScore, &epssPct,
		&it.TriageStatus, &it.TriageNote, &triagedAt, &tagsJSON, &cvesJSON, &detailsJSON)
	if err != nil {
		return it, err
	}
	it.PublishedAt = parseTime(publishedAt)
	it.IngestedAt = parseTime(ingestedAt)
	it.IsKEV = isKEV == 1
	it.KEVRansomware = ransomware == 1
	if epssScore.Valid {
		v := epssScore.Float64
		it.EPSSScore = &v
	}
	if epssPct.Valid {
		v := epssPct.Float64
		it.EPSSPercentile = &v
	}
	it.TriagedAt = parseTimePtr(triagedAt)
	if err := json.Unmarshal([]byte(tagsJSON), &it.Tags); err != nil || it.Tags == nil {
		it.Tags = []string{}
	}
	if err := json.Unmarshal([]byte(cvesJSON), &it.CVEs); err != nil || it.CVEs == nil {
		it.CVEs = []string{}
	}
	if err := json.Unmarshal([]byte(detailsJSON), &it.Details); err != nil || it.Details == nil {
		it.Details = map[string]any{}
	}
	if it.IOCs == nil {
		it.IOCs = []intel.IOC{}
	}
	return it, nil
}

// loadIOCs attaches the indexed indicators to a list of items in one pass.
func (s *Store) loadIOCs(items []intel.Item) error {
	if len(items) == 0 {
		return nil
	}
	byItem := make(map[string][]intel.IOC, len(items))
	ids := make([]any, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	const chunk = 400
	for start := 0; start < len(ids); start += chunk {
		end := start + chunk
		if end > len(ids) {
			end = len(ids)
		}
		part := ids[start:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		q := `SELECT item_id, kind, value, normalized FROM item_iocs WHERE item_id IN (` + placeholders + `)
			ORDER BY item_id, position, kind, normalized`
		rows, err := s.db.Query(q, part...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var itemID string
			var ioc intel.IOC
			if err := rows.Scan(&itemID, &ioc.Kind, &ioc.Value, &ioc.Normalized); err != nil {
				rows.Close()
				return err
			}
			byItem[itemID] = append(byItem[itemID], ioc)
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	for idx := range items {
		if iocs, ok := byItem[items[idx].ID]; ok {
			items[idx].IOCs = iocs
		} else {
			items[idx].IOCs = []intel.IOC{}
		}
	}
	return nil
}

// GetItem returns one item with its indicators and raw payload (if retained).
func (s *Store) GetItem(id string) (intel.Item, bool, error) {
	row := s.db.QueryRow(`SELECT `+itemCols+` FROM items i WHERE i.id = ?`, id)
	it, err := scanItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return intel.Item{}, false, nil
	}
	if err != nil {
		return intel.Item{}, false, err
	}
	items := []intel.Item{it}
	if err := s.loadIOCs(items); err != nil {
		return intel.Item{}, false, err
	}
	it = items[0]
	var raw sql.NullString
	if err := s.db.QueryRow(`SELECT raw_payload FROM items WHERE id = ?`, id).Scan(&raw); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return intel.Item{}, false, err
	}
	if raw.Valid && raw.String != "" {
		if json.Valid([]byte(raw.String)) {
			it.Raw = json.RawMessage(raw.String)
		} else {
			it.Raw = raw.String
		}
	}
	return it, true, nil
}

// getItemsByIDs fetches a set of items preserving the supplied order.
func (s *Store) getItemsByIDs(ids []string) ([]intel.Item, error) {
	if len(ids) == 0 {
		return []intel.Item{}, nil
	}
	byID := make(map[string]intel.Item, len(ids))
	const chunk = 400
	for start := 0; start < len(ids); start += chunk {
		end := start + chunk
		if end > len(ids) {
			end = len(ids)
		}
		part := ids[start:end]
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		rows, err := s.db.Query(`SELECT `+itemCols+` FROM items i WHERE i.id IN (`+placeholders+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			it, err := scanItem(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			byID[it.ID] = it
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	out := make([]intel.Item, 0, len(byID))
	for _, id := range ids {
		if it, ok := byID[id]; ok {
			out = append(out, it)
		}
	}
	if err := s.loadIOCs(out); err != nil {
		return nil, err
	}
	return out, nil
}

// ItemFilter controls listing and free-text search of items.
type ItemFilter struct {
	Query       string    `json:"q"`
	Type        string    `json:"type"`
	SourceID    string    `json:"source_id"`
	Severity    string    `json:"severity"`
	Triage      string    `json:"triage"`
	Tag         string    `json:"tag"`
	CVE         string    `json:"cve"`
	IOC         string    `json:"ioc"`
	Since       time.Time `json:"since"`
	MinPriority int       `json:"min_priority"`
	Sort        string    `json:"sort"`
	Limit       int       `json:"limit"`
	Offset      int       `json:"offset"`
}

// ItemPage is a paginated item result.
type ItemPage struct {
	Items  []intel.Item `json:"items"`
	Total  int          `json:"total"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func buildItemWhere(f ItemFilter) ([]string, []any, error) {
	where := []string{"1=1"}
	args := []any{}
	for _, token := range strings.Fields(strings.ToLower(strings.TrimSpace(f.Query))) {
		if len([]rune(token)) > 100 {
			token = string([]rune(token)[:100])
		}
		like := "%" + escapeLike(token) + "%"
		where = append(where, `(lower(i.title) LIKE ? ESCAPE '\' OR lower(i.summary) LIKE ? ESCAPE '\'
			OR lower(i.tags_json) LIKE ? ESCAPE '\'
			OR EXISTS (SELECT 1 FROM item_iocs ii WHERE ii.item_id = i.id AND (lower(ii.normalized) LIKE ? ESCAPE '\' OR lower(ii.value) LIKE ? ESCAPE '\'))
			OR EXISTS (SELECT 1 FROM item_cves ic WHERE ic.item_id = i.id AND lower(ic.cve) LIKE ? ESCAPE '\'))`)
		args = append(args, like, like, like, like, like, like)
	}
	if v := strings.TrimSpace(f.Type); v != "" {
		where = append(where, "i.type = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.SourceID); v != "" {
		where = append(where, "i.source_id = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Severity); v != "" {
		where = append(where, "i.severity = ?")
		args = append(args, strings.ToLower(v))
	}
	if v := strings.TrimSpace(f.Triage); v != "" {
		where = append(where, "i.triage_status = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Tag); v != "" {
		where = append(where, `EXISTS (SELECT 1 FROM json_each(i.tags_json) je WHERE lower(je.value) = lower(?))`)
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.CVE); v != "" {
		cve := intel.NormalizeCVE(v)
		if cve == "" {
			return nil, nil, fmt.Errorf("%w: CVE %q", ErrInvalid, f.CVE)
		}
		where = append(where, `EXISTS (SELECT 1 FROM item_cves ic WHERE ic.item_id = i.id AND ic.cve = ?)`)
		args = append(args, cve)
	}
	if v := strings.TrimSpace(f.IOC); v != "" {
		ioc, ok := intel.NormalizeIOC(v, "")
		if !ok || ioc.Kind == "other" {
			return nil, nil, fmt.Errorf("%w: IOC %q", ErrInvalid, f.IOC)
		}
		where = append(where, `EXISTS (SELECT 1 FROM item_iocs ii WHERE ii.item_id = i.id AND ii.normalized = ?)`)
		args = append(args, ioc.Normalized)
	}
	if !f.Since.IsZero() {
		where = append(where, "i.published_at >= ?")
		args = append(args, fmtTime(f.Since))
	}
	if f.MinPriority > 0 {
		where = append(where, "i.priority >= ?")
		args = append(args, f.MinPriority)
	}
	return where, args, nil
}

func clampPagination(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// ListItems returns a filtered and paginated view of the threat stream.
func (s *Store) ListItems(f ItemFilter) (ItemPage, error) {
	page := ItemPage{Limit: f.Limit, Offset: f.Offset}
	where, args, err := buildItemWhere(f)
	if err != nil {
		return page, err
	}
	limit, offset := clampPagination(f.Limit, f.Offset)
	page.Limit, page.Offset = limit, offset
	whereSQL := strings.Join(where, " AND ")
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM items i WHERE `+whereSQL, args...).Scan(&page.Total); err != nil {
		return page, err
	}
	orderBy := "i.priority DESC, i.published_at DESC, i.id"
	switch strings.ToLower(strings.TrimSpace(f.Sort)) {
	case "published":
		orderBy = "i.published_at DESC, i.priority DESC, i.id"
	case "ingested":
		orderBy = "i.ingested_at DESC, i.priority DESC, i.id"
	}
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.Query(`SELECT `+itemCols+` FROM items i WHERE `+whereSQL+` ORDER BY `+orderBy+` LIMIT ? OFFSET ?`, queryArgs...)
	if err != nil {
		return page, err
	}
	items := make([]intel.Item, 0, limit)
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			rows.Close()
			return page, err
		}
		items = append(items, it)
	}
	if err := rows.Close(); err != nil {
		return page, err
	}
	if err := s.loadIOCs(items); err != nil {
		return page, err
	}
	page.Items = items
	return page, nil
}

// IOCLookup is the result of resolving an indicator against indexed items.
type IOCLookup struct {
	Input      string       `json:"input"`
	Kind       string       `json:"kind"`
	Normalized string       `json:"normalized"`
	Items      []intel.Item `json:"items"`
	Total      int          `json:"total"`
}

// LookupIOC resolves an IOC (or CVE) to its normalized form and matching items.
func (s *Store) LookupIOC(raw string, limit int) (IOCLookup, error) {
	res := IOCLookup{Input: strings.TrimSpace(raw), Items: []intel.Item{}}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return res, fmt.Errorf("%w: indicador vacío", ErrInvalid)
	}
	if cve := intel.NormalizeCVE(raw); cve != "" {
		res.Kind = "cve"
		res.Normalized = cve
		page, err := s.ListItems(ItemFilter{CVE: cve, Limit: limit, Sort: "priority"})
		if err != nil {
			return res, err
		}
		res.Items, res.Total = page.Items, page.Total
		return res, nil
	}
	ioc, ok := intel.NormalizeIOC(raw, "")
	if !ok || ioc.Kind == "other" {
		return res, fmt.Errorf("%w: %q no es un IOC reconocible (URL, dominio, IP, hash o email)", ErrInvalid, raw)
	}
	res.Kind = ioc.Kind
	res.Normalized = ioc.Normalized
	page, err := s.ListItems(ItemFilter{IOC: ioc.Normalized, Limit: limit, Sort: "priority"})
	if err != nil {
		return res, err
	}
	res.Items, res.Total = page.Items, page.Total
	return res, nil
}

// TriageItem updates the triage state and note of an item.
func (s *Store) TriageItem(id, status, note string, now time.Time) (intel.Item, error) {
	valid := false
	for _, st := range []string{intel.TriageNew, intel.TriageReviewing, intel.TriageRelevant, intel.TriageDismissed} {
		if status == st {
			valid = true
			break
		}
	}
	if !valid {
		return intel.Item{}, fmt.Errorf("%w: estado de triage %q", ErrInvalid, status)
	}
	if len([]rune(note)) > 1000 {
		note = string([]rune(note)[:1000])
	}
	note = intel.CleanText(note, false)
	res, err := s.db.Exec(`UPDATE items SET triage_status=?, triage_note=?, triaged_at=? WHERE id=?`,
		status, note, fmtTime(now), id)
	if err != nil {
		return intel.Item{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return intel.Item{}, ErrNotFound
	}
	it, found, err := s.GetItem(id)
	if err != nil {
		return intel.Item{}, err
	}
	if !found {
		return intel.Item{}, ErrNotFound
	}
	return it, nil
}

// RecomputeCVEPriorities recalculates priority, severity and EPSS/KEV flags for
// every CVE-bearing item from the current catalogs. It returns changed items.
func (s *Store) RecomputeCVEPriorities(now time.Time) ([]intel.Item, error) {
	_ = now
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT i.id, i.type, i.base_severity, i.base_score, i.priority, i.severity,
		i.is_kev, i.kev_ransomware, i.epss_score, i.epss_percentile, i.cves_json
		FROM items i WHERE EXISTS (SELECT 1 FROM item_cves ic WHERE ic.item_id = i.id)`)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		id           string
		typ          string
		baseSeverity string
		baseScore    int
		priority     int
		severity     string
		isKEV        int
		ransomware   int
		epssScore    sql.NullFloat64
		epssPct      sql.NullFloat64
		cvesJSON     string
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.typ, &c.baseSeverity, &c.baseScore, &c.priority, &c.severity,
			&c.isKEV, &c.ransomware, &c.epssScore, &c.epssPct, &c.cvesJSON); err != nil {
			rows.Close()
			return nil, err
		}
		candidates = append(candidates, c)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	var changedIDs []string
	for _, c := range candidates {
		var cves []string
		if err := json.Unmarshal([]byte(c.cvesJSON), &cves); err != nil {
			continue
		}
		e, err := enrichmentFor(tx, cves)
		if err != nil {
			return nil, err
		}
		prio, sev := intel.RecomputeCVEPriority(c.baseScore, c.typ, c.baseSeverity, e.kev, e.ransomware, e.hasEPSS, e.percentile)
		var newScore, newPct *float64
		if e.hasEPSS {
			sc, pc := e.score, e.percentile
			newScore, newPct = &sc, &pc
		}
		if prio == c.priority && sev == c.severity && boolInt(e.kev) == c.isKEV &&
			boolInt(e.ransomware) == c.ransomware && sameNullableFloat(c.epssScore, newScore) &&
			sameNullableFloat(c.epssPct, newPct) {
			continue
		}
		if _, err := tx.Exec(`UPDATE items SET priority=?, severity=?, is_kev=?, kev_ransomware=?,
			epss_score=?, epss_percentile=? WHERE id=?`,
			prio, sev, boolInt(e.kev), boolInt(e.ransomware), nullFloat(newScore), nullFloat(newPct), c.id); err != nil {
			return nil, err
		}
		changedIDs = append(changedIDs, c.id)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.getItemsByIDs(changedIDs)
}

// PruneResult reports how many records were removed or anonymized.
type PruneResult struct {
	DeletedItems int64 `json:"deleted_items"`
	ClearedRaw   int64 `json:"cleared_raw"`
}

// Prune deletes items older than the retention window and clears expired raw
// payloads. Items are aged by last_seen_at (or ingested_at when absent).
func (s *Store) Prune(now time.Time) (PruneResult, error) {
	var res PruneResult
	now = now.UTC()
	cutoff := fmtTime(now.Add(-s.retention))
	r1, err := s.db.Exec(`DELETE FROM items WHERE COALESCE(last_seen_at, ingested_at) < ?`, cutoff)
	if err != nil {
		return res, err
	}
	res.DeletedItems, _ = r1.RowsAffected()
	r2, err := s.db.Exec(`UPDATE items SET raw_payload = NULL, raw_expires_at = NULL
		WHERE raw_payload IS NOT NULL AND (raw_expires_at IS NULL OR raw_expires_at < ?)`, fmtTime(now))
	if err != nil {
		return res, err
	}
	res.ClearedRaw, _ = r2.RowsAffected()
	return res, nil
}

// CorroborationByFingerprint returns how many distinct sources carry each
// fingerprint (including the item's own source).
func (s *Store) CorroborationByFingerprint(fps []string) (map[string]int, error) {
	out := make(map[string]int, len(fps))
	if len(fps) == 0 {
		return out, nil
	}
	seen := map[string]struct{}{}
	unique := make([]any, 0, len(fps))
	for _, fp := range fps {
		if _, ok := seen[fp]; ok || fp == "" {
			continue
		}
		seen[fp] = struct{}{}
		unique = append(unique, fp)
	}
	const chunk = 400
	for start := 0; start < len(unique); start += chunk {
		end := start + chunk
		if end > len(unique) {
			end = len(unique)
		}
		part := unique[start:end]
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		rows, err := s.db.Query(`SELECT fingerprint, COUNT(DISTINCT source_id) FROM items
			WHERE fingerprint IN (`+placeholders+`) GROUP BY fingerprint`, part...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var fp string
			var n int
			if err := rows.Scan(&fp, &n); err != nil {
				rows.Close()
				return nil, err
			}
			out[fp] = n
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}
