package connectors

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const ransomwareLiveDefaultURL = "https://api-pro.ransomware.live/victims/recent"

// RansomwareLive fetches recent victim claims from the Ransomware.live API-PRO.
type RansomwareLive struct {
	client *Client
	url    string
	apiKey string
}

// NewRansomwareLive builds the Ransomware.live connector.
func NewRansomwareLive(client *Client, apiKey string) *RansomwareLive {
	return &RansomwareLive{client: client, url: ransomwareLiveDefaultURL, apiKey: strings.TrimSpace(apiKey)}
}

func (r *RansomwareLive) ID() string { return "ransomware_live" }

// HasCredentials reports whether the Ransomware.live API key is configured.
func (r *RansomwareLive) HasCredentials() bool { return r.apiKey != "" }

type ransomwareVictim struct {
	Victim      string `json:"victim"`
	Group       string `json:"group"`
	AttackDate  string `json:"attackdate"`
	Discovered  string `json:"discovered"`
	Country     string `json:"country"`
	Activity    string `json:"activity"`
	Website     string `json:"website"`
	Screenshot  string `json:"screenshot"`
	InfoStealer any    `json:"infostealer"`
	Press       any    `json:"press"`
	ID          any    `json:"id"`
	Permalink   string `json:"permalink"`
}

func isNonEmptyValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(x) != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

func (r *RansomwareLive) buildItem(v ransomwareVictim, now time.Time) (intel.Item, bool) {
	victim := strings.TrimSpace(v.Victim)
	group := strings.TrimSpace(v.Group)
	if victim == "" && group == "" {
		return intel.Item{}, false
	}
	if victim == "" {
		victim = "(víctima sin nombre)"
	}
	if group == "" {
		group = "grupo desconocido"
	}
	discovered := parseTimeAny(v.Discovered)
	if discovered.IsZero() {
		discovered = parseTimeAny(v.AttackDate)
	}
	if discovered.IsZero() {
		discovered = now
	}
	externalID := safeExternalID(anyToString(v.ID), victim+"|"+group+"|"+v.Discovered)
	base, severity := intel.InitialScoreRansomware()
	title := fmt.Sprintf("%s — %s", victim, group)
	summary := fmt.Sprintf("%s reclama haber atacado a %s", group, victim)
	sector := strings.TrimSpace(v.Activity)
	country := strings.TrimSpace(v.Country)
	extras := []string{}
	if sector != "" {
		extras = append(extras, "sector "+sector)
	}
	if country != "" {
		extras = append(extras, "país "+country)
	}
	if len(extras) > 0 {
		summary += " (" + strings.Join(extras, ", ") + ")"
	}
	summary += "."
	if d := strings.TrimSpace(v.AttackDate); d != "" {
		summary += " Ataque estimado: " + d + "."
	}
	if d := strings.TrimSpace(v.Discovered); d != "" {
		summary += " Descubierto por Ransomware.live: " + d + "."
	}
	website := strings.TrimSpace(v.Website)
	ref := intel.SafeHTTPURL(v.Permalink)
	if ref == "" {
		ref = "https://www.ransomware.live/"
	}
	tags := []string{"ransomware", "ransomware.live", group}
	if country != "" {
		tags = append(tags, country)
	}
	iocs := []intel.IOC{}
	if website != "" {
		if _, ok := intel.NormalizeIOC(website, ""); ok {
			iocs = append(iocs, intel.IOC{Value: website})
		}
	}
	details := map[string]any{
		"victim":      victim,
		"group":       group,
		"permalink":   ref,
		"source":      "Ransomware.live",
		"attribution": "Datos de Ransomware.live (https://www.ransomware.live)",
	}
	setIf(details, "attackdate", v.AttackDate)
	setIf(details, "discovered", v.Discovered)
	setIf(details, "country", country)
	setIf(details, "activity", sector)
	setIf(details, "website", website)
	setIf(details, "id", anyToString(v.ID))
	if isNonEmptyValue(v.InfoStealer) {
		details["infostealer"] = v.InfoStealer
	}
	if isNonEmptyValue(v.Press) {
		details["press"] = v.Press
	}
	raw := map[string]any{
		"victim": v.Victim, "group": v.Group, "attackdate": v.AttackDate, "discovered": v.Discovered,
		"country": v.Country, "activity": v.Activity, "website": v.Website, "id": anyToString(v.ID),
		"permalink": v.Permalink,
	}
	if isNonEmptyValue(v.InfoStealer) {
		raw["infostealer"] = v.InfoStealer
	}
	if isNonEmptyValue(v.Press) {
		raw["press"] = v.Press
	}
	return intel.Item{
		SourceID:    "ransomware_live",
		ExternalID:  externalID,
		Type:        intel.TypeRansomware,
		Title:       title,
		Summary:     summary,
		URL:         ref,
		PublishedAt: discovered,
		IngestedAt:  now,
		Severity:    severity,
		BaseScore:   base,
		Priority:    base,
		Confidence:  70,
		Tags:        tags,
		IOCs:        iocs,
		Details:     details,
		Raw:         raw,
	}, true
}

func decodeVictims(data []byte) ([]ransomwareVictim, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("respuesta vacía")
	}
	if trimmed[0] == '[' {
		var victims []ransomwareVictim
		if err := decodeJSONUseNumber(trimmed, &victims); err != nil {
			return nil, err
		}
		return victims, nil
	}
	if trimmed[0] == '{' {
		var wrapper struct {
			Victims []ransomwareVictim `json:"victims"`
			Data    []ransomwareVictim `json:"data"`
		}
		if err := decodeJSONUseNumber(trimmed, &wrapper); err != nil {
			return nil, err
		}
		if len(wrapper.Victims) > 0 {
			return wrapper.Victims, nil
		}
		return wrapper.Data, nil
	}
	return nil, fmt.Errorf("forma de respuesta no reconocida")
}

// Fetch retrieves the most recent active victims (the API caps them at 100 and
// caches results for 30 minutes).
func (r *RansomwareLive) Fetch(ctx context.Context, req Request) (Result, error) {
	if r.apiKey == "" {
		return Result{}, authRequiredError("Ransomware.live")
	}
	now := nowOr(req)
	params := url.Values{}
	params.Set("order", "discovered")
	headers := map[string]string{
		"Accept":    "application/json",
		"X-API-KEY": r.apiKey,
	}
	_, _, data, err := r.client.do(ctx, "GET", r.url+"?"+params.Encode(), headers, nil, 32<<20)
	if err != nil {
		return Result{}, err
	}
	victims, err := decodeVictims(data)
	if err != nil {
		return Result{}, fmt.Errorf("Ransomware.live: JSON inválido: %w", err)
	}
	res := Result{Items: []intel.Item{}, Cursor: now.Format("2006-01-02T15:04:05Z07:00")}
	seen := map[string]struct{}{}
	for _, v := range victims {
		if it, ok := r.buildItem(v, now); ok {
			if _, dup := seen[it.ExternalID]; dup {
				continue
			}
			seen[it.ExternalID] = struct{}{}
			res.Items = append(res.Items, it)
		}
	}
	res.Note = fmt.Sprintf("%d víctimas recientes (atribución: Ransomware.live)", len(res.Items))
	return res, nil
}
