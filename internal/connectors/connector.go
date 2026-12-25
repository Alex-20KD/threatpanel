// Package connectors implements the HTTP clients that fetch and normalize the
// eleven direct threat-intelligence sources of ThreatPanel.
package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

// UserAgent identifies ThreatPanel in requests to public APIs.
const UserAgent = "ThreatPanel/0.1 (+https://github.com/Alex-20KD/threatpanel)"

// ErrMissingCredentials is returned by sources that require an API key when
// no credential is configured.
var ErrMissingCredentials = errors.New("credencial no configurada para la fuente")

// Request carries the persisted cursor and HTTP validators of a source.
type Request struct {
	Cursor            string
	ETag              string
	LastModified      string
	Now               time.Time
	InitialWindowDays int
	Force             bool
}

// Result is the source-independent output of one successful fetch.
type Result struct {
	Items        []intel.Item
	Cursor       string
	NotModified  bool
	ETag         string
	LastModified string
	Techniques   []intel.Technique
	Tactics      []intel.Tactic
	EPSS         []intel.EPSSRecord
	KEV          []intel.KEVRecord
	KEVVersion   string
	EPSSScoredAt string
	Note         string
	NextInterval time.Duration
}

// Connector fetches one source.
type Connector interface {
	ID() string
	Fetch(ctx context.Context, req Request) (Result, error)
}

// Credentialed is implemented by connectors that depend on an API key.
type Credentialed interface {
	HasCredentials() bool
}

// Client wraps the outbound HTTP client with ThreatPanel defaults and limits.
type Client struct {
	HTTP      *http.Client
	UserAgent string
}

// NewClient returns a client with sane timeouts for public APIs.
func NewClient() *Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConnsPerHost:   2,
		ForceAttemptHTTP2:     true,
	}
	return &Client{
		HTTP:      &http.Client{Timeout: 90 * time.Second, Transport: transport},
		UserAgent: UserAgent,
	}
}

// HTTPError represents a non-2xx response or an API-level auth/quota error.
type HTTPError struct {
	StatusCode int
	URL        string
	Body       string
	RetryAfter time.Duration
	Code       string
}

func (e *HTTPError) Error() string {
	code := ""
	if e.Code != "" {
		code = " [" + e.Code + "]"
	}
	msg := e.Body
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("HTTP %d%s desde %s: %s", e.StatusCode, code, e.URL, msg)
}

// IsAuthError reports whether the error means missing/invalid credentials.
func (e *HTTPError) IsAuthError() bool {
	return e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden
}

func (e *HTTPError) IsRateLimit() bool {
	return e.StatusCode == http.StatusTooManyRequests
}

// Unwrap lets errors.Is(err, ErrMissingCredentials) match the synthetic auth
// error used by sources that require an API key.
func (e *HTTPError) Unwrap() error {
	if e.Code == "missing_credentials" {
		return ErrMissingCredentials
	}
	return nil
}

func parseRetryAfter(h http.Header) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func extractErrorMessage(body []byte) string {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err == nil {
		for _, key := range []string{"message", "detail", "error", "query_status", "title"} {
			if v, ok := m[key]; ok {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return intel.Truncate(intel.CleanText(s, true), 300)
				}
			}
		}
	}
	text := intel.CleanText(string(body), true)
	return intel.Truncate(text, 300)
}

func (c *Client) do(ctx context.Context, method, rawURL string, headers map[string]string, body []byte, maxBytes int64) (int, http.Header, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("construir petición %s: %w", rawURL, err)
	}
	ua := c.UserAgent
	if ua == "" {
		ua = UserAgent
	}
	req.Header.Set("User-Agent", ua)
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%s %s: %w", method, rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return resp.StatusCode, resp.Header.Clone(), nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = 32 << 20
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("leer respuesta de %s: %w", rawURL, err)
	}
	if int64(len(data)) > maxBytes {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("respuesta de %s excede el máximo de %d bytes", rawURL, maxBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, resp.Header, data, &HTTPError{
			StatusCode: resp.StatusCode,
			URL:        rawURL,
			Body:       extractErrorMessage(data),
			RetryAfter: parseRetryAfter(resp.Header),
		}
	}
	return resp.StatusCode, resp.Header, data, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// timeLayouts covers the timestamp shapes used by the supported sources.
var timeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.000000",
	"2006-01-02T15:04:05.000",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05 UTC",
	"2006-01-02 15:04:05 MST",
	"2006-01-02 15:04:05",
	"2006-01-02",
	time.RFC1123Z,
	time.RFC1123,
	time.RFC822Z,
	time.RFC822,
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 06 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 MST",
	"Mon, 2 Jan 06 15:04:05 MST",
}

func parseTimeAny(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func anyToString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return x.String()
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func anyToFloat(v any) float64 {
	switch x := v.(type) {
	case nil:
		return 0
	case float64:
		return x
	case float32:
		return float64(x)
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	default:
		return 0
	}
}

func anyToBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true") || strings.TrimSpace(x) == "1"
	case float64:
		return x != 0
	case json.Number:
		f, _ := x.Float64()
		return f != 0
	default:
		return false
	}
}

func decodeJSONUseNumber(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(v)
}

func clampInt(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

func nowOr(req Request) time.Time {
	if !req.Now.IsZero() {
		return req.Now.UTC()
	}
	return time.Now().UTC()
}

func safeExternalID(preferred, fallbackKey string) string {
	preferred = strings.TrimSpace(preferred)
	if preferred != "" {
		return preferred
	}
	return intel.HashString(fallbackKey)
}

func setIf(m map[string]any, key string, v any) {
	switch x := v.(type) {
	case nil:
		return
	case string:
		if strings.TrimSpace(x) == "" {
			return
		}
		m[key] = x
	case []string:
		if len(x) == 0 {
			return
		}
		m[key] = x
	case int:
		if x == 0 {
			return
		}
		m[key] = x
	case float64:
		if x == 0 {
			return
		}
		m[key] = x
	default:
		m[key] = v
	}
}

func authRequiredError(source string) error {
	return &HTTPError{StatusCode: http.StatusUnauthorized, Body: source + ": " + ErrMissingCredentials.Error(), Code: "missing_credentials"}
}

func handleQueryStatus(source, status string) error {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "ok", "no_results", "noresults":
		return nil
	case "":
		return fmt.Errorf("%s: respuesta sin query_status", source)
	default:
		lower := strings.ToLower(status)
		if strings.Contains(lower, "auth") || strings.Contains(lower, "unauthor") || strings.Contains(lower, "access_denied") {
			return &HTTPError{StatusCode: http.StatusUnauthorized, Body: status, Code: "unauthorized"}
		}
		return fmt.Errorf("%s: query_status=%q", source, status)
	}
}

func isNoResults(status string) bool {
	lower := strings.ToLower(strings.TrimSpace(status))
	return lower == "no_results" || lower == "noresults" || lower == "no_result"
}

func urlValues(params map[string]string) string {
	v := url.Values{}
	for k, val := range params {
		v.Set(k, val)
	}
	return v.Encode()
}
