package connectors

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const cisaAdvisoriesDefaultURL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"

// CISAAdvisories fetches the official CISA cybersecurity advisories RSS feed.
type CISAAdvisories struct {
	client *Client
	url    string
}

// NewCISAAdvisories builds the CISA Advisories connector.
func NewCISAAdvisories(client *Client) *CISAAdvisories {
	return &CISAAdvisories{client: client, url: cisaAdvisoriesDefaultURL}
}

func (c *CISAAdvisories) ID() string { return "cisa_advisories" }

type rssDocument struct {
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title string    `xml:"title"`
	Items []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string   `xml:"title"`
	Link        string   `xml:"link"`
	Description string   `xml:"description"`
	PubDate     string   `xml:"pubDate"`
	GUID        string   `xml:"guid"`
	Creator     string   `xml:"creator"`
	Categories  []string `xml:"category"`
}

func advisoryTags(title, summary string) []string {
	text := strings.ToLower(title + " " + summary)
	tags := []string{"cisa", "advisory"}
	if strings.Contains(text, "known exploited") || strings.Contains(text, "known exploited vulnerabilities") {
		tags = append(tags, "kev")
	}
	if strings.Contains(text, "ransomware") {
		tags = append(tags, "ransomware")
	}
	if strings.Contains(text, "industrial control") || strings.Contains(text, "scada") || strings.Contains(text, "ics advisory") || strings.Contains(text, "icsa-") {
		tags = append(tags, "ics")
	}
	if strings.Contains(text, "actively exploited") || strings.Contains(text, "exploited in the wild") {
		tags = append(tags, "exploited")
	}
	if strings.Contains(text, "vulnerabilit") {
		tags = append(tags, "vulnerability")
	}
	if strings.Contains(text, "medical") || strings.Contains(text, "healthcare") {
		tags = append(tags, "healthcare")
	}
	if strings.Contains(text, "water") || strings.Contains(text, "energy") || strings.Contains(text, "utility") {
		tags = append(tags, "critical-infrastructure")
	}
	return tags
}

func (c *CISAAdvisories) buildItem(item rssItem, now time.Time) (intel.Item, bool) {
	title := strings.TrimSpace(item.Title)
	link := intel.SafeHTTPURL(item.Link)
	guid := strings.TrimSpace(item.GUID)
	if title == "" && link == "" {
		return intel.Item{}, false
	}
	externalID := guid
	if len([]rune(externalID)) > 240 {
		externalID = intel.HashString(guid)
	}
	externalID = safeExternalID(externalID, title+"|"+link)
	summary := intel.StripHTML(item.Description)
	published := parseTimeAny(item.PubDate)
	if published.IsZero() {
		published = now
	}
	base, severity := intel.InitialScoreAdvisory(title, summary)
	details := map[string]any{
		"feed_url": cisaAdvisoriesDefaultURL,
	}
	setIf(details, "guid", guid)
	setIf(details, "pub_date", item.PubDate)
	setIf(details, "creator", item.Creator)
	if len(item.Categories) > 0 {
		details["categories"] = item.Categories
	}
	return intel.Item{
		SourceID:    "cisa_advisories",
		ExternalID:  externalID,
		Type:        intel.TypeAdvisory,
		Title:       title,
		Summary:     summary,
		URL:         link,
		PublishedAt: published,
		IngestedAt:  now,
		Severity:    severity,
		BaseScore:   base,
		Priority:    base,
		Confidence:  85,
		Tags:        advisoryTags(title, summary),
		Details:     details,
		Raw:         item,
	}, true
}

// Fetch downloads and parses the RSS feed. All text is treated as untrusted.
func (c *CISAAdvisories) Fetch(ctx context.Context, req Request) (Result, error) {
	now := nowOr(req)
	headers := map[string]string{
		"Accept": "application/rss+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5",
	}
	_, _, data, err := c.client.do(ctx, "GET", c.url, headers, nil, 32<<20)
	if err != nil {
		return Result{}, err
	}
	var doc rssDocument
	if err := xml.Unmarshal(data, &doc); err != nil {
		return Result{}, fmt.Errorf("CISA Advisories: RSS inválido: %w", err)
	}
	if len(doc.Channel.Items) == 0 {
		return Result{}, fmt.Errorf("CISA Advisories: feed sin elementos")
	}
	res := Result{Items: []intel.Item{}, Cursor: now.Format("2006-01-02T15:04:05Z07:00")}
	seen := map[string]struct{}{}
	for _, item := range doc.Channel.Items {
		if it, ok := c.buildItem(item, now); ok {
			if _, dup := seen[it.ExternalID]; dup {
				continue
			}
			seen[it.ExternalID] = struct{}{}
			res.Items = append(res.Items, it)
		}
	}
	res.Note = fmt.Sprintf("%d avisos del feed RSS", len(res.Items))
	return res, nil
}
