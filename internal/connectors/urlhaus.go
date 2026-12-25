package connectors

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const urlhausDefaultURL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"

// URLhaus fetches recently submitted malware distribution URLs from abuse.ch.
type URLhaus struct {
	client  *Client
	url     string
	authKey string
}

// NewURLhaus builds the abuse.ch URLhaus connector.
func NewURLhaus(client *Client, authKey string) *URLhaus {
	return &URLhaus{client: client, url: urlhausDefaultURL, authKey: strings.TrimSpace(authKey)}
}

func (u *URLhaus) ID() string { return "urlhaus" }

// HasCredentials reports whether the abuse.ch Auth-Key is configured.
func (u *URLhaus) HasCredentials() bool { return u.authKey != "" }

type urlhausEntry struct {
	ID               any               `json:"id"`
	URLhausReference string            `json:"urlhaus_reference"`
	URL              string            `json:"url"`
	URLStatus        string            `json:"url_status"`
	Host             string            `json:"host"`
	DateAdded        string            `json:"date_added"`
	Threat           string            `json:"threat"`
	Blacklists       map[string]string `json:"blacklists"`
	Reporter         string            `json:"reporter"`
	Larted           any               `json:"larted"`
	Tags             []string          `json:"tags"`
}

type urlhausResponse struct {
	QueryStatus string         `json:"query_status"`
	URLs        []urlhausEntry `json:"urls"`
}

func (u *URLhaus) buildItem(entry urlhausEntry, now time.Time) (intel.Item, bool) {
	rawURL := strings.TrimSpace(entry.URL)
	if rawURL == "" {
		return intel.Item{}, false
	}
	id := anyToString(entry.ID)
	externalID := safeExternalID(id, rawURL+"|"+entry.DateAdded)
	added := parseTimeAny(entry.DateAdded)
	if added.IsZero() {
		added = now
	}
	status := strings.ToLower(strings.TrimSpace(entry.URLStatus))
	online := status == "online"
	base, severity := intel.InitialScoreURLHaus(online)
	host := strings.TrimSpace(entry.Host)
	if host == "" {
		if ioc, ok := intel.NormalizeIOC(rawURL, "url"); ok {
			if parts := strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(ioc.Normalized, "https://"), "http://"), "/", 2); len(parts) > 0 {
				host = parts[0]
			}
		}
	}
	threat := strings.TrimSpace(entry.Threat)
	if threat == "" {
		threat = "malware_download"
	}
	humanThreat := strings.ReplaceAll(strings.ToLower(threat), "_", " ")
	if host == "" {
		host = rawURL
	}
	title := fmt.Sprintf("%s — %s", host, humanThreat)
	statusText := "caída"
	if online {
		statusText = "activa"
	}
	summary := fmt.Sprintf("URL %s (%s) clasificada como %s; host %s; añadida %s; reportero %s.",
		intel.Truncate(rawURL, 300), statusText, humanThreat, host, entry.DateAdded, strings.TrimSpace(entry.Reporter))
	if len(entry.Tags) > 0 {
		summary += " Etiquetas: " + strings.Join(entry.Tags, ", ") + "."
	}
	ref := intel.SafeHTTPURL(entry.URLhausReference)
	if ref == "" {
		if id != "" {
			ref = "https://urlhaus.abuse.ch/url/" + id + "/"
		} else {
			ref = "https://urlhaus.abuse.ch/"
		}
	}
	confidence := 65
	if online {
		confidence = 85
	}
	tags := []string{"urlhaus", "urlhaus-" + status}
	if online {
		tags = append(tags, "online")
	} else {
		tags = append(tags, "offline")
	}
	if threat != "" {
		tags = append(tags, threat)
	}
	tags = append(tags, entry.Tags...)
	details := map[string]any{
		"url":        rawURL,
		"url_status": status,
		"host":       host,
		"threat":     threat,
		"date_added": entry.DateAdded,
	}
	setIf(details, "reporter", entry.Reporter)
	setIf(details, "larted", entry.Larted)
	if len(entry.Blacklists) > 0 {
		details["blacklists"] = entry.Blacklists
	}
	if len(entry.Tags) > 0 {
		details["tags"] = entry.Tags
	}
	setIf(details, "reference", entry.URLhausReference)
	iocs := []intel.IOC{{Value: rawURL, Kind: "url"}}
	if host != "" && !strings.EqualFold(host, rawURL) && !strings.Contains(host, "/") {
		iocs = append(iocs, intel.IOC{Value: host})
	}
	return intel.Item{
		SourceID:    "urlhaus",
		ExternalID:  externalID,
		Type:        intel.TypeMaliciousURL,
		Title:       title,
		Summary:     summary,
		URL:         ref,
		PublishedAt: added,
		IngestedAt:  now,
		Severity:    severity,
		BaseScore:   base,
		Priority:    base,
		Confidence:  confidence,
		Tags:        tags,
		IOCs:        iocs,
		Details:     details,
		Raw:         entry,
	}, true
}

// Fetch retrieves the most recently added URLs (URLhaus covers the last 3 days).
func (u *URLhaus) Fetch(ctx context.Context, req Request) (Result, error) {
	if u.authKey == "" {
		return Result{}, authRequiredError("URLhaus")
	}
	now := nowOr(req)
	headers := map[string]string{
		"Accept":   "application/json",
		"Auth-Key": u.authKey,
	}
	_, _, data, err := u.client.do(ctx, "GET", u.url, headers, nil, 64<<20)
	if err != nil {
		return Result{}, err
	}
	var resp urlhausResponse
	if err := decodeJSONUseNumber(data, &resp); err != nil {
		return Result{}, fmt.Errorf("URLhaus: JSON inválido: %w", err)
	}
	if err := handleQueryStatus("URLhaus", resp.QueryStatus); err != nil {
		return Result{}, err
	}
	res := Result{Items: []intel.Item{}, Cursor: now.Format("2006-01-02T15:04:05Z07:00")}
	if isNoResults(resp.QueryStatus) {
		res.Note = "sin URLs nuevas"
		return res, nil
	}
	seen := map[string]struct{}{}
	for _, entry := range resp.URLs {
		if it, ok := u.buildItem(entry, now); ok {
			if _, dup := seen[it.ExternalID]; dup {
				continue
			}
			seen[it.ExternalID] = struct{}{}
			res.Items = append(res.Items, it)
		}
	}
	res.Note = fmt.Sprintf("%d URLs recientes", len(res.Items))
	return res, nil
}
