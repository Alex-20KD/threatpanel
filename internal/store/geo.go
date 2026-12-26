package store

import (
	"database/sql"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// GeoCountry aggregates reports linked to one country. The meaning of the
// country depends on the source: victim country for ransomware_live and the
// country metadata of the phishing record for phishstats. It is not an
// attacker origin.
type GeoCountry struct {
	Code       string     `json:"code"`
	Name       string     `json:"name"`
	Ransomware int64      `json:"ransomware"`
	Phishing   int64      `json:"phishing"`
	Total      int64      `json:"total"`
	Items24h   int64      `json:"items_24h"`
	LastAt     *time.Time `json:"last_at,omitempty"`
}

// GeoSummary aggregates the retained items from the only sources that carry
// country metadata: ransomware_live (details.country) and phishstats
// (details.countrycode/countryname). Records without a usable ISO alpha-2
// country are counted separately instead of being dropped silently.
type GeoSummary struct {
	GeneratedAt           time.Time    `json:"generated_at"`
	Countries             []GeoCountry `json:"countries"`
	RecordsTotal          int64        `json:"records_total"`
	RecordsWithCountry    int64        `json:"records_with_country"`
	RecordsWithoutCountry int64        `json:"records_without_country"`
	Ransomware            int64        `json:"ransomware"`
	Phishing              int64        `json:"phishing"`
}

type geoAccumulator struct {
	ransomware int64
	phishing   int64
	items24h   int64
	lastAt     time.Time
}

// normalizeCountryCode accepts only trimmed ISO 3166-1 alpha-2 letters. It
// deliberately does not require the code to exist in countryNames so data
// from a source using a newer code is still counted.
func normalizeCountryCode(raw string) (string, bool) {
	code := strings.ToUpper(strings.TrimSpace(raw))
	if len(code) != 2 {
		return "", false
	}
	for i := 0; i < 2; i++ {
		if code[i] < 'A' || code[i] > 'Z' {
			return "", false
		}
	}
	return code, true
}

func detailString(details map[string]any, key string) string {
	v, ok := details[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// GeoSummary aggregates country-linked records from retained items. Only
// ransomware_live and phishstats are consulted; every other source has no
// country metadata in the v1 model.
func (s *Store) GeoSummary(now time.Time) (GeoSummary, error) {
	now = now.UTC()
	sum := GeoSummary{
		GeneratedAt: now,
		Countries:   []GeoCountry{},
	}
	cutoff24 := now.Add(-24 * time.Hour)
	rows, err := s.db.Query(`SELECT source_id, published_at, details_json FROM items
		WHERE source_id IN ('ransomware_live', 'phishstats')`)
	if err != nil {
		return sum, err
	}
	defer rows.Close()

	byCountry := make(map[string]*geoAccumulator)
	for rows.Next() {
		var sourceID, publishedRaw string
		var detailsRaw sql.NullString
		if err := rows.Scan(&sourceID, &publishedRaw, &detailsRaw); err != nil {
			return sum, err
		}
		sum.RecordsTotal++

		var details map[string]any
		if detailsRaw.Valid && detailsRaw.String != "" {
			_ = json.Unmarshal([]byte(detailsRaw.String), &details)
		}

		code := ""
		if sourceID == "ransomware_live" {
			if valid, ok := normalizeCountryCode(detailString(details, "country")); ok {
				code = valid
			}
		} else if sourceID == "phishstats" {
			if valid, ok := normalizeCountryCode(detailString(details, "countrycode")); ok {
				code = valid
			}
		}
		if code == "" {
			sum.RecordsWithoutCountry++
			continue
		}

		sum.RecordsWithCountry++
		acc := byCountry[code]
		if acc == nil {
			acc = &geoAccumulator{}
			byCountry[code] = acc
		}
		published := parseTime(publishedRaw)
		if sourceID == "ransomware_live" {
			sum.Ransomware++
			acc.ransomware++
		} else {
			sum.Phishing++
			acc.phishing++
		}
		if !published.IsZero() && !published.Before(cutoff24) {
			acc.items24h++
		}
		if published.After(acc.lastAt) {
			acc.lastAt = published
		}
	}
	if err := rows.Err(); err != nil {
		return sum, err
	}

	for code, acc := range byCountry {
		name := countryNames[code]
		if name == "" {
			name = code
		}
		entry := GeoCountry{
			Code:       code,
			Name:       name,
			Ransomware: acc.ransomware,
			Phishing:   acc.phishing,
			Total:      acc.ransomware + acc.phishing,
			Items24h:   acc.items24h,
		}
		if !acc.lastAt.IsZero() {
			t := acc.lastAt
			entry.LastAt = &t
		}
		sum.Countries = append(sum.Countries, entry)
	}
	sort.Slice(sum.Countries, func(i, j int) bool {
		a, b := sum.Countries[i], sum.Countries[j]
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		if a.Ransomware != b.Ransomware {
			return a.Ransomware > b.Ransomware
		}
		return a.Code < b.Code
	})
	return sum, nil
}
