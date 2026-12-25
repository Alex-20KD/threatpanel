// Package intel contains the normalized threat-intelligence model and the
// source-independent logic used to clean, score and correlate items.
package intel

import (
	"time"
)

// Item types shown in the threat stream.
const (
	TypeExploitedVulnerability = "exploited_vulnerability"
	TypeVulnerability          = "vulnerability"
	TypeCampaign               = "campaign"
	TypeMalware                = "malware"
	TypeC2                     = "c2"
	TypeMaliciousURL           = "malicious_url"
	TypePhishing               = "phishing"
	TypeRansomware             = "ransomware"
	TypeAdvisory               = "advisory"
)

// ValidTypes lists every accepted event type in display order.
var ValidTypes = []string{
	TypeExploitedVulnerability,
	TypeVulnerability,
	TypeCampaign,
	TypeC2,
	TypeMalware,
	TypeMaliciousURL,
	TypePhishing,
	TypeRansomware,
	TypeAdvisory,
}

// Severity levels.
const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Triage states.
const (
	TriageNew       = "new"
	TriageReviewing = "reviewing"
	TriageRelevant  = "relevant"
	TriageDismissed = "dismissed"
)

// IOC is a normalized indicator of compromise. Value preserves a readable
// form, while Normalized is the canonical lookup key.
type IOC struct {
	Value      string `json:"value"`
	Normalized string `json:"normalized"`
	Kind       string `json:"kind"`
}

// Item is the source-independent representation of a threat-intel event.
type Item struct {
	ID             string         `json:"id"`
	SourceID       string         `json:"source_id"`
	ExternalID     string         `json:"external_id"`
	Fingerprint    string         `json:"fingerprint"`
	Type           string         `json:"type"`
	Title          string         `json:"title"`
	Summary        string         `json:"summary"`
	URL            string         `json:"url"`
	PublishedAt    time.Time      `json:"published_at"`
	IngestedAt     time.Time      `json:"ingested_at"`
	Severity       string         `json:"severity"`
	BaseScore      int            `json:"base_score"`
	Priority       int            `json:"priority"`
	Confidence     int            `json:"confidence"`
	IsKEV          bool           `json:"is_kev"`
	KEVRansomware  bool           `json:"kev_ransomware"`
	EPSSScore      *float64       `json:"epss_score,omitempty"`
	EPSSPercentile *float64       `json:"epss_percentile,omitempty"`
	Tags           []string       `json:"tags"`
	CVEs           []string       `json:"cves"`
	IOCs           []IOC          `json:"iocs"`
	Details        map[string]any `json:"details"`
	Raw            any            `json:"-"`
	TriageStatus   string         `json:"triage_status"`
	TriageNote     string         `json:"triage_note"`
	TriagedAt      *time.Time     `json:"triaged_at,omitempty"`
}

// KEVRecord is a CISA Known Exploited Vulnerabilities entry.
type KEVRecord struct {
	CVEID            string   `json:"cve_id"`
	Vendor           string   `json:"vendor"`
	Product          string   `json:"product"`
	Name             string   `json:"name"`
	DateAdded        string   `json:"date_added"`
	DueDate          string   `json:"due_date"`
	KnownRansomware  string   `json:"known_ransomware"`
	Ransomware       bool     `json:"ransomware"`
	ShortDescription string   `json:"short_description"`
	RequiredAction   string   `json:"required_action"`
	Notes            string   `json:"notes"`
	CWEs             []string `json:"cwes"`
	CatalogVersion   string   `json:"catalog_version"`
}

// EPSSRecord is a FIRST EPSS score for one CVE.
type EPSSRecord struct {
	CVEID      string  `json:"cve_id"`
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	ScoredAt   string  `json:"scored_at"`
}

// Tactic is a MITRE ATT&CK tactic.
type Tactic struct {
	ShortName   string `json:"shortname"`
	ExternalID  string `json:"external_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	SortOrder   int    `json:"sort_order"`
}

// Technique is a MITRE ATT&CK technique (or sub-technique).
type Technique struct {
	ExternalID     string   `json:"external_id"`
	STIXID         string   `json:"stix_id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Tactics        []string `json:"tactics"`
	Platforms      []string `json:"platforms"`
	IsSubtechnique bool     `json:"is_subtechnique"`
	Deprecated     bool     `json:"deprecated"`
	URL            string   `json:"url"`
	Modified       string   `json:"modified"`
}

// WatchRule is an internal alert rule. An empty filter matches everything.
type WatchRule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Keyword     string    `json:"keyword"`
	Type        string    `json:"type"`
	SourceID    string    `json:"source_id"`
	MinPriority int       `json:"min_priority"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

// Alert is an internal notification generated by a watch rule.
type Alert struct {
	ID         string     `json:"id"`
	RuleID     string     `json:"rule_id"`
	RuleName   string     `json:"rule_name"`
	ItemID     string     `json:"item_id"`
	ItemTitle  string     `json:"item_title"`
	ItemType   string     `json:"item_type"`
	SourceID   string     `json:"source_id"`
	SourceName string     `json:"source_name"`
	Severity   string     `json:"severity"`
	Priority   int        `json:"priority"`
	CreatedAt  time.Time  `json:"created_at"`
	ReadAt     *time.Time `json:"read_at,omitempty"`
}

// SourceMeta describes a feed without exposing credentials.
type SourceMeta struct {
	ID                string
	Name              string
	Category          string
	Description       string
	RequiresKey       bool
	CredentialEnv     string
	DocsURL           string
	Interval          time.Duration
	Enabled           bool
	InitialWindowDays int
	SortOrder         int
	FeedKind          string
}

// SourceState is the persisted synchronization state of a source.
type SourceState struct {
	SourceID              string     `json:"source_id"`
	Name                  string     `json:"name"`
	Category              string     `json:"category"`
	Description           string     `json:"description"`
	RequiresKey           bool       `json:"requires_key"`
	CredentialEnv         string     `json:"credential_env"`
	DocsURL               string     `json:"docs_url"`
	Enabled               bool       `json:"enabled"`
	IntervalSeconds       int        `json:"interval_seconds"`
	FeedKind              string     `json:"feed_kind"`
	SortOrder             int        `json:"sort_order"`
	Status                string     `json:"status"`
	LastAttemptAt         *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt         *time.Time `json:"last_success_at,omitempty"`
	LastItemAt            *time.Time `json:"last_item_at,omitempty"`
	NextPollAt            *time.Time `json:"next_poll_at,omitempty"`
	LastError             string     `json:"last_error"`
	ErrorCode             string     `json:"error_code"`
	ConsecutiveFailures   int        `json:"consecutive_failures"`
	Cursor                string     `json:"-"`
	ETag                  string     `json:"-"`
	LastModified          string     `json:"-"`
	ItemsLastRun          int        `json:"items_last_run"`
	TotalItems            int64      `json:"total_items"`
	Items24h              int64      `json:"items_24h"`
	Note                  string     `json:"note"`
	DurationMS            int64      `json:"duration_ms"`
	CredentialsConfigured bool       `json:"credentials_configured"`
	UpdatedAt             *time.Time `json:"updated_at,omitempty"`
}
