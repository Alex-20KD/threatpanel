package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const kevDefaultURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEV fetches the CISA Known Exploited Vulnerabilities catalog.
type KEV struct {
	client *Client
	url    string
}

// NewKEV builds the CISA KEV connector.
func NewKEV(client *Client) *KEV {
	return &KEV{client: client, url: kevDefaultURL}
}

func (k *KEV) ID() string { return "cisa_kev" }

type kevFeed struct {
	Title           string    `json:"title"`
	CatalogVersion  string    `json:"catalogVersion"`
	DateReleased    string    `json:"dateReleased"`
	Count           int       `json:"count"`
	Vulnerabilities []kevVuln `json:"vulnerabilities"`
}

type kevVuln struct {
	CVEID                      string   `json:"cveID"`
	VendorProject              string   `json:"vendorProject"`
	Product                    string   `json:"product"`
	VulnerabilityName          string   `json:"vulnerabilityName"`
	DateAdded                  string   `json:"dateAdded"`
	ShortDescription           string   `json:"shortDescription"`
	RequiredAction             string   `json:"requiredAction"`
	DueDate                    string   `json:"dueDate"`
	KnownRansomwareCampaignUse string   `json:"knownRansomwareCampaignUse"`
	Notes                      string   `json:"notes"`
	CWEs                       []string `json:"cwes"`
}

// Fetch downloads the catalog and emits both KEV records and stream items.
func (k *KEV) Fetch(ctx context.Context, req Request) (Result, error) {
	now := nowOr(req)
	headers := map[string]string{
		"Accept": "application/json",
	}
	if req.ETag != "" {
		headers["If-None-Match"] = req.ETag
	}
	if req.LastModified != "" {
		headers["If-Modified-Since"] = req.LastModified
	}
	status, hdr, data, err := k.client.do(ctx, "GET", k.url, headers, nil, 32<<20)
	if err != nil {
		return Result{}, err
	}
	if status == 304 {
		return Result{NotModified: true, Cursor: req.Cursor, ETag: req.ETag, LastModified: req.LastModified, Note: "catálogo sin cambios (HTTP 304)"}, nil
	}
	var feed kevFeed
	if err := json.Unmarshal(data, &feed); err != nil {
		return Result{}, fmt.Errorf("KEV: JSON inválido: %w", err)
	}
	if len(feed.Vulnerabilities) == 0 {
		return Result{}, fmt.Errorf("KEV: catálogo vacío (se conserva el anterior)")
	}
	version := strings.TrimSpace(feed.CatalogVersion)
	res := Result{
		Cursor:       version,
		ETag:         hdr.Get("ETag"),
		LastModified: hdr.Get("Last-Modified"),
		KEVVersion:   version,
		KEV:          make([]intel.KEVRecord, 0, len(feed.Vulnerabilities)),
		Items:        make([]intel.Item, 0, len(feed.Vulnerabilities)),
	}
	seen := make(map[string]struct{}, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		cve := intel.NormalizeCVE(v.CVEID)
		if cve == "" {
			continue
		}
		if _, ok := seen[cve]; ok {
			continue
		}
		seen[cve] = struct{}{}
		ransomware := strings.EqualFold(strings.TrimSpace(v.KnownRansomwareCampaignUse), "known")
		record := intel.KEVRecord{
			CVEID:            cve,
			Vendor:           strings.TrimSpace(v.VendorProject),
			Product:          strings.TrimSpace(v.Product),
			Name:             strings.TrimSpace(v.VulnerabilityName),
			DateAdded:        strings.TrimSpace(v.DateAdded),
			DueDate:          strings.TrimSpace(v.DueDate),
			KnownRansomware:  strings.TrimSpace(v.KnownRansomwareCampaignUse),
			Ransomware:       ransomware,
			ShortDescription: strings.TrimSpace(v.ShortDescription),
			RequiredAction:   strings.TrimSpace(v.RequiredAction),
			Notes:            strings.TrimSpace(v.Notes),
			CWEs:             v.CWEs,
			CatalogVersion:   version,
		}
		res.KEV = append(res.KEV, record)

		base, sev := intel.InitialScoreKEV(ransomware)
		published := parseTimeAny(v.DateAdded)
		if published.IsZero() {
			published = now
		}
		titleParts := strings.TrimSpace(strings.TrimSpace(v.VendorProject + " " + v.Product))
		if titleParts == "" {
			titleParts = v.VulnerabilityName
		}
		tags := []string{"kev", "known-exploited", "cisa"}
		if ransomware {
			tags = append(tags, "ransomware")
		}
		for _, cwe := range v.CWEs {
			cwe = strings.ToUpper(strings.TrimSpace(cwe))
			if cwe != "" {
				tags = append(tags, cwe)
			}
		}
		details := map[string]any{"catalog_version": version}
		setIf(details, "vendor", v.VendorProject)
		setIf(details, "product", v.Product)
		setIf(details, "vulnerability_name", v.VulnerabilityName)
		setIf(details, "date_added", v.DateAdded)
		setIf(details, "due_date", v.DueDate)
		setIf(details, "required_action", v.RequiredAction)
		setIf(details, "notes", v.Notes)
		setIf(details, "known_ransomware", v.KnownRansomwareCampaignUse)
		if len(v.CWEs) > 0 {
			details["cwes"] = v.CWEs
		}
		it := intel.Item{
			SourceID:      "cisa_kev",
			ExternalID:    cve,
			Type:          intel.TypeExploitedVulnerability,
			Title:         fmt.Sprintf("%s — %s", cve, titleParts),
			Summary:       v.ShortDescription,
			URL:           "https://nvd.nist.gov/vuln/detail/" + cve,
			PublishedAt:   published,
			IngestedAt:    now,
			Severity:      sev,
			BaseScore:     base,
			Priority:      base,
			Confidence:    95,
			IsKEV:         true,
			KEVRansomware: ransomware,
			Tags:          tags,
			CVEs:          []string{cve},
			Details:       details,
			Raw:           v,
		}
		res.Items = append(res.Items, it)
	}
	res.Note = fmt.Sprintf("catálogo %s: %d vulnerabilidades explotadas", version, len(res.Items))
	return res, nil
}
