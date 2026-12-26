package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const (
	otxDefaultURL = "https://otx.alienvault.com/api/v1/pulses/subscribed"
	otxMaxPages   = 3
	otxPageSize   = 20
	otxMaxIOCs    = 100
)

// OTX fetches subscribed community pulses from AlienVault OTX.
type OTX struct {
	client   *Client
	url      string
	apiKey   string
	maxPages int
	pageSize int
}

// NewOTX builds the AlienVault OTX connector.
func NewOTX(client *Client, apiKey string) *OTX {
	return &OTX{client: client, url: otxDefaultURL, apiKey: strings.TrimSpace(apiKey), maxPages: otxMaxPages, pageSize: otxPageSize}
}

func (o *OTX) ID() string { return "otx" }

// HasCredentials reports whether an OTX API key is configured.
func (o *OTX) HasCredentials() bool { return o.apiKey != "" }

type otxPulse struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Description     string         `json:"description"`
	AuthorName      string         `json:"author_name"`
	Created         string         `json:"created"`
	Modified        string         `json:"modified"`
	TLP             string         `json:"tlp"`
	Tags            []string       `json:"tags"`
	References      []string       `json:"references"`
	Adversary       string         `json:"adversary"`
	MalwareFamilies []string       `json:"malware_families"`
	AttackIDs       []otxAttackID  `json:"attack_ids"`
	Indicators      []otxIndicator `json:"indicators"`
}

type otxAttackID struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// UnmarshalJSON acepta tanto el objeto {"id":"T1566","name":"Phishing"} como
// el string "T1566" que la API de OTX devuelve en attack_ids según el pulso.
func (a *otxAttackID) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*a = otxAttackID{}
		return nil
	}
	if trimmed[0] == '"' {
		var id string
		if err := json.Unmarshal(trimmed, &id); err != nil {
			return err
		}
		*a = otxAttackID{ID: strings.TrimSpace(id)}
		return nil
	}
	type plain otxAttackID
	var obj plain
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	*a = otxAttackID(obj)
	return nil
}

type otxIndicator struct {
	Type      string `json:"type"`
	Indicator string `json:"indicator"`
	Title     string `json:"title"`
	Created   string `json:"created"`
}

type otxResponse struct {
	Results []otxPulse `json:"results"`
	Next    string     `json:"next"`
	Count   int        `json:"count"`
}

func otxIndicatorKind(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "url":
		return "url"
	case "domain", "hostname":
		return "domain"
	case "ipv4", "ipv6":
		return "ip"
	case "filehash-md5", "md5":
		return "md5"
	case "filehash-sha1", "sha1":
		return "sha1"
	case "filehash-sha256", "sha256":
		return "sha256"
	case "filehash-sha512", "sha512":
		return "sha512"
	case "email":
		return "email"
	}
	return ""
}

func hasRansomwareWord(parts ...[]string) bool {
	for _, list := range parts {
		for _, s := range list {
			if strings.Contains(strings.ToLower(s), "ransom") {
				return true
			}
		}
	}
	return false
}

func (o *OTX) buildItem(p otxPulse, now time.Time) (intel.Item, bool) {
	Name := strings.TrimSpace(p.Name)
	ID := strings.TrimSpace(p.ID)
	if ID == "" {
		return intel.Item{}, false
	}
	if Name == "" {
		Name = "Pulso OTX " + ID
	}
	modified := parseTimeAny(p.Modified)
	if modified.IsZero() {
		modified = parseTimeAny(p.Created)
	}
	if modified.IsZero() {
		modified = now
	}
	iocs := make([]intel.IOC, 0, 16)
	cves := make([]string, 0, 2)
	seenCVE := map[string]struct{}{}
	attached := 0
	for _, ind := range p.Indicators {
		if attached >= otxMaxIOCs {
			break
		}
		value := strings.TrimSpace(ind.Indicator)
		if value == "" {
			continue
		}
		if strings.EqualFold(ind.Type, "cve") {
			if cve := intel.NormalizeCVE(value); cve != "" {
				if _, ok := seenCVE[cve]; !ok {
					seenCVE[cve] = struct{}{}
					cves = append(cves, cve)
				}
			}
			continue
		}
		kind := otxIndicatorKind(ind.Type)
		if kind == "" {
			continue
		}
		iocs = append(iocs, intel.IOC{Value: value, Kind: kind})
		attached++
	}
	ransomwareTag := hasRansomwareWord(p.Tags, p.MalwareFamilies, []string{p.Name, p.Description})
	base, severity := intel.InitialScoreOTX(strings.TrimSpace(p.Adversary) != "", ransomwareTag, len(p.Indicators))

	tags := make([]string, 0, len(p.Tags)+len(p.MalwareFamilies)+4)
	tags = append(tags, "otx")
	tags = append(tags, p.Tags...)
	tags = append(tags, p.MalwareFamilies...)
	if strings.TrimSpace(p.Adversary) != "" {
		tags = append(tags, p.Adversary)
	}
	summary := strings.TrimSpace(p.Description)
	if summary == "" {
		summary = fmt.Sprintf("Pulso comunitario OTX con %d indicadores (%d normalizados como IOC).", len(p.Indicators), len(iocs))
	}
	details := map[string]any{
		"pulse_id":        ID,
		"indicator_count": len(p.Indicators),
	}
	setIf(details, "author", p.AuthorName)
	setIf(details, "tlp", p.TLP)
	setIf(details, "pulse_created", p.Created)
	setIf(details, "pulse_modified", p.Modified)
	setIf(details, "adversary", p.Adversary)
	if len(p.MalwareFamilies) > 0 {
		details["malware_families"] = p.MalwareFamilies
	}
	if len(p.AttackIDs) > 0 {
		attacks := make([]string, 0, len(p.AttackIDs))
		seenAttack := map[string]struct{}{}
		for _, a := range p.AttackIDs {
			id := strings.TrimSpace(a.ID)
			if id == "" {
				continue
			}
			if _, dup := seenAttack[id]; dup {
				continue
			}
			seenAttack[id] = struct{}{}
			attacks = append(attacks, id)
		}
		if len(attacks) > 0 {
			details["attack_ids"] = attacks
		}
	}
	if refs := filterHTTPURLs(p.References, 5); len(refs) > 0 {
		details["references"] = refs
	}
	return intel.Item{
		SourceID:    "otx",
		ExternalID:  ID,
		Type:        intel.TypeCampaign,
		Title:       Name,
		Summary:     summary,
		URL:         "https://otx.alienvault.com/pulse/" + url.PathEscape(ID),
		PublishedAt: modified,
		IngestedAt:  now,
		Severity:    severity,
		BaseScore:   base,
		Priority:    base,
		Confidence:  60,
		Tags:        tags,
		CVEs:        cves,
		IOCs:        iocs,
		Details:     details,
		Raw:         p,
	}, true
}

func filterHTTPURLs(in []string, max int) []string {
	out := make([]string, 0, max)
	seen := map[string]struct{}{}
	for _, raw := range in {
		u := intel.SafeHTTPURL(raw)
		if u == "" {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
		if len(out) >= max {
			break
		}
	}
	return out
}

// Fetch pages through subscribed pulses (limited to a few pages per poll).
func (o *OTX) Fetch(ctx context.Context, req Request) (Result, error) {
	if o.apiKey == "" {
		return Result{}, authRequiredError("OTX")
	}
	now := nowOr(req)
	res := Result{Items: []intel.Item{}}
	seen := map[string]struct{}{}
	pagesFetched := 0
	for page := 1; page <= o.maxPages; page++ {
		params := url.Values{}
		params.Set("limit", strconv.Itoa(o.pageSize))
		params.Set("page", strconv.Itoa(page))
		headers := map[string]string{
			"Accept":        "application/json",
			"X-OTX-API-KEY": o.apiKey,
		}
		_, _, data, err := o.client.do(ctx, "GET", o.url+"?"+params.Encode(), headers, nil, 64<<20)
		if err != nil {
			return Result{}, err
		}
		var resp otxResponse
		if err := decodeJSONUseNumber(data, &resp); err != nil {
			return Result{}, fmt.Errorf("OTX: JSON inválido: %w", err)
		}
		pagesFetched++
		for _, p := range resp.Results {
			if it, ok := o.buildItem(p, now); ok {
				if _, dup := seen[it.ExternalID]; !dup {
					seen[it.ExternalID] = struct{}{}
					res.Items = append(res.Items, it)
				}
			}
		}
		if len(resp.Results) < o.pageSize || strings.TrimSpace(resp.Next) == "" {
			break
		}
	}
	res.Cursor = now.Format("2006-01-02T15:04:05Z07:00")
	res.Note = fmt.Sprintf("%d pulsos suscritos procesados (%d páginas)", len(res.Items), pagesFetched)
	return res, nil
}
