package connectors

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const (
	epssDefaultURL      = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	epssMinRecords      = 1000
	epssMaxDecompressed = 256 << 20
)

// EPSS fetches the daily FIRST EPSS score snapshot (gzip CSV).
type EPSS struct {
	client *Client
	url    string
}

// NewEPSS builds the FIRST EPSS connector.
func NewEPSS(client *Client) *EPSS {
	return &EPSS{client: client, url: epssDefaultURL}
}

func (e *EPSS) ID() string { return "epss" }

func parseEPSS(r io.Reader, now time.Time) ([]intel.EPSSRecord, string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	scoreDate := ""
	headerSeen := false
	records := make([]intel.EPSSRecord, 0, 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if idx := strings.Index(line, "score_date:"); idx >= 0 {
				val := line[idx+len("score_date:"):]
				if end := strings.IndexAny(val, ", \t"); end >= 0 {
					val = val[:end]
				}
				scoreDate = strings.TrimSpace(val)
			}
			continue
		}
		if !headerSeen {
			headerSeen = true
			lower := strings.ToLower(line)
			if !strings.Contains(lower, "cve") || !strings.Contains(lower, "epss") {
				return nil, "", fmt.Errorf("EPSS: cabecera CSV inesperada %q", intel.Truncate(line, 80))
			}
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			continue
		}
		cve := intel.NormalizeCVE(strings.Trim(strings.TrimSpace(parts[0]), `"'`))
		if cve == "" {
			continue
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		percentile, err2 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		if err1 != nil || err2 != nil {
			continue
		}
		records = append(records, intel.EPSSRecord{
			CVEID:      cve,
			Score:      score,
			Percentile: percentile,
			ScoredAt:   scoreDate,
		})
		if len(records) > 2_000_000 {
			return nil, "", fmt.Errorf("EPSS: snapshot demasiado grande")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, "", fmt.Errorf("EPSS: leer CSV: %w", err)
	}
	if !headerSeen {
		return nil, "", fmt.Errorf("EPSS: CSV vacío o sin cabecera")
	}
	if len(records) < epssMinRecords {
		return nil, "", fmt.Errorf("EPSS: snapshot sospechosamente pequeño (%d puntuaciones); se conserva el anterior", len(records))
	}
	if scoreDate == "" {
		scoreDate = now.UTC().Format(time.RFC3339)
	}
	for i := range records {
		records[i].ScoredAt = scoreDate
	}
	return records, scoreDate, nil
}

// Fetch downloads and parses the current EPSS snapshot, accepting both gzip
// and plain CSV encodings.
func (e *EPSS) Fetch(ctx context.Context, req Request) (Result, error) {
	now := nowOr(req)
	headers := map[string]string{"Accept": "application/gzip, text/csv;q=0.9, */*;q=0.5"}
	_, _, data, err := e.client.do(ctx, "GET", e.url, headers, nil, 128<<20)
	if err != nil {
		return Result{}, err
	}
	var rd io.Reader = bytes.NewReader(data)
	if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return Result{}, fmt.Errorf("EPSS: gzip inválido: %w", err)
		}
		defer gz.Close()
		rd = gz
	}
	records, scoreDate, err := parseEPSS(io.LimitReader(rd, epssMaxDecompressed), now)
	if err != nil {
		return Result{}, err
	}
	return Result{
		EPSS:         records,
		EPSSScoredAt: scoreDate,
		Cursor:       scoreDate,
		Note:         fmt.Sprintf("%d puntuaciones EPSS (score_date %s)", len(records), scoreDate),
	}, nil
}
