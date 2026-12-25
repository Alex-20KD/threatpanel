package connectors

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const (
	phishStatsDefaultURL  = "https://api.phishstats.info/api/phishing"
	phishStatsDefaultSize = 100
)

// PhishStats fetches recent phishing URLs. The API key is optional and raises
// the daily quota.
type PhishStats struct {
	client *Client
	url    string
	apiKey string
	size   int
}

// NewPhishStats builds the PhishStats connector.
func NewPhishStats(client *Client, apiKey string) *PhishStats {
	return &PhishStats{client: client, url: phishStatsDefaultURL, apiKey: strings.TrimSpace(apiKey), size: phishStatsDefaultSize}
}

func (p *PhishStats) ID() string { return "phishstats" }

func pickString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s := strings.TrimSpace(anyToString(v)); s != "" {
				return s
			}
		}
	}
	return ""
}

func derivePhishTags(text string) []string {
	lower := strings.ToLower(text)
	tags := []string{}
	add := func(tag string) {
		for _, t := range tags {
			if t == tag {
				return
			}
		}
		tags = append(tags, tag)
	}
	if strings.Contains(lower, "bank") || strings.Contains(lower, "banco") {
		add("banking")
	}
	if strings.Contains(lower, "paypal") {
		add("paypal")
	}
	if strings.Contains(lower, "crypto") || strings.Contains(lower, "wallet") || strings.Contains(lower, "binance") ||
		strings.Contains(lower, "metamask") || strings.Contains(lower, "usdt") || strings.Contains(lower, "bitcoin") {
		add("crypto")
	}
	if strings.Contains(lower, "outlook") || strings.Contains(lower, "office") || strings.Contains(lower, "onedrive") || strings.Contains(lower, "microsoft") {
		add("microsoft")
	}
	if strings.Contains(lower, "login") || strings.Contains(lower, "signin") || strings.Contains(lower, "verify") || strings.Contains(lower, "account") {
		add("credentials")
	}
	if len(tags) > 5 {
		tags = tags[:5]
	}
	return tags
}

func (p *PhishStats) buildItem(rec map[string]any, now time.Time) (intel.Item, bool) {
	rawURL := pickString(rec, "url")
	if rawURL == "" {
		return intel.Item{}, false
	}
	id := pickString(rec, "id")
	host := pickString(rec, "host")
	if host == "" {
		if ioc, ok := intel.NormalizeIOC(rawURL, "url"); ok {
			u, err := url.Parse(ioc.Normalized)
			if err == nil {
				host = u.Hostname()
			}
		}
	}
	externalID := safeExternalID(id, rawURL)
	pageTitle := intel.Truncate(intel.StripHTML(pickString(rec, "title")), 160)
	score := anyToFloat(rec["score"])
	base, severity := intel.InitialScorePhishStats(score)
	confidence := clampInt(50+int(score*5), 50, 95)

	label := host
	if pageTitle != "" {
		label = fmt.Sprintf("%s — %s", host, pageTitle)
	}
	if label == "" {
		label = rawURL
	}
	published := parseTimeAny(pickString(rec, "date"))
	if published.IsZero() {
		published = now
	}
	ip := pickString(rec, "ip")
	country := pickString(rec, "countrycode", "countryname")
	isp := pickString(rec, "isp")
	asn := pickString(rec, "asn")
	summary := fmt.Sprintf("Posible página de phishing en %s", host)
	if ip != "" {
		summary += " (" + ip
		if country != "" {
			summary += ", " + country
		}
		summary += ")"
	}
	summary += fmt.Sprintf(" con puntuación %.0f/10 en PhishStats.", score)
	if pageTitle != "" {
		summary += " Título: " + pageTitle + "."
	}
	if isp != "" {
		summary += " ISP: " + isp + "."
	}

	tags := []string{"phishstats", "phishing"}
	if len(derivePhishTags(pageTitle+" "+rawURL)) > 0 {
		tags = append(tags, derivePhishTags(pageTitle+" "+rawURL)...)
	}
	if tld := pickString(rec, "tld"); tld != "" {
		tags = append(tags, tld)
	}
	if country != "" {
		tags = append(tags, country)
	}
	if rawTags := pickString(rec, "tags"); rawTags != "" {
		for i, part := range strings.Split(rawTags, ",") {
			if i >= 5 {
				break
			}
			if part = strings.TrimSpace(part); part != "" {
				tags = append(tags, part)
			}
		}
	}

	iocs := []intel.IOC{{Value: rawURL, Kind: "url"}}
	if host != "" {
		iocs = append(iocs, intel.IOC{Value: host})
	}
	if ip != "" {
		iocs = append(iocs, intel.IOC{Value: ip, Kind: "ip"})
	}

	details := map[string]any{"score": score}
	setIf(details, "host", host)
	setIf(details, "domain", pickString(rec, "domain"))
	setIf(details, "ip", ip)
	setIf(details, "asn", asn)
	setIf(details, "isp", isp)
	setIf(details, "countrycode", pickString(rec, "countrycode"))
	setIf(details, "countryname", pickString(rec, "countryname"))
	setIf(details, "date_update", pickString(rec, "date_update"))
	setIf(details, "http_code", rec["http_code"])
	setIf(details, "http_server", rec["http_server"])
	setIf(details, "ssl_issuer", pickString(rec, "ssl_issuer"))
	setIf(details, "ssl_subject", pickString(rec, "ssl_subject"))
	setIf(details, "domain_registered_n_days_ago", rec["domain_registered_n_days_ago"])
	setIf(details, "rank_host", rec["rank_host"])
	setIf(details, "rank_domain", rec["rank_domain"])
	setIf(details, "n_times_seen_ip", rec["n_times_seen_ip"])
	setIf(details, "n_times_seen_host", rec["n_times_seen_host"])
	setIf(details, "redirect_url", pickString(rec, "redirect_url"))
	setIf(details, "page_lang", pickString(rec, "page_lang"))
	setIf(details, "google_safebrowsing", rec["google_safebrowsing"])
	setIf(details, "virus_total", rec["virus_total"])
	setIf(details, "abuse_ch_malware", rec["abuse_ch_malware"])
	setIf(details, "vulns", rec["vulns"])

	// Drop bulky/unnecessary fields from the stored raw payload.
	raw := make(map[string]any, len(rec))
	for k, v := range rec {
		switch k {
		case "page_text", "screenshot":
			continue
		}
		raw[k] = v
	}
	return intel.Item{
		SourceID:    "phishstats",
		ExternalID:  externalID,
		Type:        intel.TypePhishing,
		Title:       label,
		Summary:     summary,
		URL:         intel.SafeHTTPURL(rawURL),
		PublishedAt: published,
		IngestedAt:  now,
		Severity:    severity,
		BaseScore:   base,
		Priority:    base,
		Confidence:  confidence,
		Tags:        tags,
		IOCs:        iocs,
		Details:     details,
		Raw:         raw,
	}, true
}

// Fetch retrieves the newest phishing records.
func (p *PhishStats) Fetch(ctx context.Context, req Request) (Result, error) {
	now := nowOr(req)
	size := p.size
	if size <= 0 {
		size = phishStatsDefaultSize
	}
	params := url.Values{}
	params.Set("_sort", "-date")
	params.Set("_size", strconv.Itoa(size))
	headers := map[string]string{"Accept": "application/json"}
	if p.apiKey != "" {
		headers["X-API-Key"] = p.apiKey
	}
	_, _, data, err := p.client.do(ctx, "GET", p.url+"?"+params.Encode(), headers, nil, 32<<20)
	if err != nil {
		return Result{}, err
	}
	var records []map[string]any
	if err := decodeJSONUseNumber(data, &records); err != nil {
		return Result{}, fmt.Errorf("PhishStats: JSON inválido: %w", err)
	}
	res := Result{Items: []intel.Item{}, Cursor: now.Format("2006-01-02T15:04:05Z07:00")}
	seen := map[string]struct{}{}
	for _, rec := range records {
		if it, ok := p.buildItem(rec, now); ok {
			if _, dup := seen[it.ExternalID]; dup {
				continue
			}
			seen[it.ExternalID] = struct{}{}
			res.Items = append(res.Items, it)
		}
	}
	res.Note = fmt.Sprintf("%d registros de phishing", len(res.Items))
	return res, nil
}
