package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const threatfoxDefaultURL = "https://threatfox-api.abuse.ch/api/v1/"

// ThreatFox fetches recent malware/C2 IOCs from abuse.ch ThreatFox.
type ThreatFox struct {
	client  *Client
	url     string
	authKey string
	days    int
}

// NewThreatFox builds the abuse.ch ThreatFox connector.
func NewThreatFox(client *Client, authKey string) *ThreatFox {
	return &ThreatFox{client: client, url: threatfoxDefaultURL, authKey: strings.TrimSpace(authKey), days: 1}
}

func (t *ThreatFox) ID() string { return "threatfox" }

// HasCredentials reports whether the abuse.ch Auth-Key is configured.
func (t *ThreatFox) HasCredentials() bool { return t.authKey != "" }

type threatfoxIOC struct {
	ID               any      `json:"id"`
	IOC              string   `json:"ioc"`
	ThreatType       string   `json:"threat_type"`
	ThreatTypeDesc   string   `json:"threat_type_desc"`
	IOCType          string   `json:"ioc_type"`
	IOCTypeDesc      string   `json:"ioc_type_desc"`
	Malware          string   `json:"malware"`
	MalwarePrintable string   `json:"malware_printable"`
	MalwareAlias     any      `json:"malware_alias"`
	MalwareMalpedia  string   `json:"malware_malpedia"`
	ConfidenceLevel  int      `json:"confidence_level"`
	FirstSeen        string   `json:"first_seen"`
	LastSeen         any      `json:"last_seen"`
	Reporter         string   `json:"reporter"`
	Reference        string   `json:"reference"`
	Tags             []string `json:"tags"`
}

type threatfoxResponse struct {
	QueryStatus string         `json:"query_status"`
	Data        []threatfoxIOC `json:"data"`
}

func threatfoxKind(iocType string) string {
	switch strings.ToLower(strings.TrimSpace(iocType)) {
	case "url":
		return "url"
	case "domain":
		return "domain"
	case "ip:port":
		return "ip:port"
	case "ip":
		return "ip"
	case "md5_hash", "md5":
		return "md5"
	case "sha1_hash", "sha1":
		return "sha1"
	case "sha256_hash", "sha256":
		return "sha256"
	case "sha512_hash", "sha512":
		return "sha512"
	}
	return ""
}

func (t *ThreatFox) buildItem(entry threatfoxIOC, now time.Time) (intel.Item, bool) {
	value := strings.TrimSpace(entry.IOC)
	if value == "" {
		return intel.Item{}, false
	}
	id := anyToString(entry.ID)
	firstSeen := parseTimeAny(entry.FirstSeen)
	if firstSeen.IsZero() {
		firstSeen = now
	}
	externalID := safeExternalID(id, value+"|"+entry.FirstSeen)
	threatType := strings.TrimSpace(entry.ThreatType)
	isC2 := strings.EqualFold(threatType, "botnet_cc")
	itemType := intel.TypeMalware
	if isC2 {
		itemType = intel.TypeC2
	}
	malwareName := strings.TrimSpace(entry.MalwarePrintable)
	if malwareName == "" {
		malwareName = strings.TrimSpace(entry.Malware)
	}
	if malwareName == "" {
		malwareName = "malware desconocido"
	}
	base, severity := intel.InitialScoreThreatFox(entry.ConfidenceLevel, isC2)
	confidence := clampInt(entry.ConfidenceLevel, 0, 100)
	if confidence == 0 {
		confidence = 50
	}
	title := fmt.Sprintf("%s — %s", value, malwareName)
	if threatType != "" {
		title = fmt.Sprintf("%s — %s (%s)", value, malwareName, threatType)
	}
	summary := fmt.Sprintf("IOC de tipo %s (%s) asociado a %s; confianza %d%%; primera observación %s; reportero %s.",
		threatType, entry.IOCType, malwareName, entry.ConfidenceLevel, entry.FirstSeen, strings.TrimSpace(entry.Reporter))
	tags := []string{"threatfox"}
	if threatType != "" {
		tags = append(tags, threatType)
	}
	if entry.IOCType != "" {
		tags = append(tags, entry.IOCType)
	}
	if p := strings.TrimSpace(entry.MalwarePrintable); p != "" {
		tags = append(tags, p)
	}
	tags = append(tags, entry.Tags...)

	refURL := intel.SafeHTTPURL(entry.Reference)
	if refURL == "" {
		if id != "" {
			refURL = "https://threatfox.abuse.ch/ioc/" + id + "/"
		} else {
			refURL = "https://threatfox.abuse.ch/"
		}
	}
	details := map[string]any{
		"threat_type":       threatType,
		"ioc_type":          entry.IOCType,
		"malware":           entry.Malware,
		"malware_printable": entry.MalwarePrintable,
		"confidence_level":  entry.ConfidenceLevel,
		"first_seen":        entry.FirstSeen,
	}
	setIf(details, "threat_type_desc", entry.ThreatTypeDesc)
	setIf(details, "ioc_type_desc", entry.IOCTypeDesc)
	setIf(details, "malware_alias", entry.MalwareAlias)
	setIf(details, "malware_malpedia", entry.MalwareMalpedia)
	setIf(details, "last_seen", entry.LastSeen)
	setIf(details, "reporter", entry.Reporter)
	setIf(details, "reference", entry.Reference)
	if len(entry.Tags) > 0 {
		details["tags"] = entry.Tags
	}
	ioc := intel.IOC{Value: value, Kind: threatfoxKind(entry.IOCType)}
	return intel.Item{
		SourceID:    "threatfox",
		ExternalID:  externalID,
		Type:        itemType,
		Title:       title,
		Summary:     summary,
		URL:         refURL,
		PublishedAt: firstSeen,
		IngestedAt:  now,
		Severity:    severity,
		BaseScore:   base,
		Priority:    base,
		Confidence:  confidence,
		Tags:        tags,
		IOCs:        []intel.IOC{ioc},
		Details:     details,
		Raw:         entry,
	}, true
}

// Fetch queries the IOCs seen in the last day.
func (t *ThreatFox) Fetch(ctx context.Context, req Request) (Result, error) {
	if t.authKey == "" {
		return Result{}, authRequiredError("ThreatFox")
	}
	now := nowOr(req)
	days := t.days
	if days <= 0 {
		days = 1
	}
	body, _ := json.Marshal(map[string]any{"query": "get_iocs", "days": days})
	headers := map[string]string{
		"Accept":       "application/json",
		"Content-Type": "application/json",
		"Auth-Key":     t.authKey,
	}
	_, _, data, err := t.client.do(ctx, "POST", t.url, headers, body, 64<<20)
	if err != nil {
		return Result{}, err
	}
	var resp threatfoxResponse
	if err := decodeJSONUseNumber(data, &resp); err != nil {
		return Result{}, fmt.Errorf("ThreatFox: JSON inválido: %w", err)
	}
	if err := handleQueryStatus("ThreatFox", resp.QueryStatus); err != nil {
		return Result{}, err
	}
	res := Result{Items: []intel.Item{}, Cursor: now.Format("2006-01-02T15:04:05Z07:00")}
	if isNoResults(resp.QueryStatus) {
		res.Note = "sin IOCs nuevos en la ventana consultada"
		return res, nil
	}
	seen := map[string]struct{}{}
	for _, entry := range resp.Data {
		if it, ok := t.buildItem(entry, now); ok {
			if _, dup := seen[it.ExternalID]; dup {
				continue
			}
			seen[it.ExternalID] = struct{}{}
			res.Items = append(res.Items, it)
		}
	}
	res.Note = fmt.Sprintf("%d IOCs (últimos %d días)", len(res.Items), days)
	return res, nil
}
