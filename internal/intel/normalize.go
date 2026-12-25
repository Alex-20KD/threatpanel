package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	reScript = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	reStyle  = regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`)
	reTags   = regexp.MustCompile(`(?s)<[^>]*>`)
	reCVE    = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	reDomain = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
	reHex    = regexp.MustCompile(`^[0-9a-f]+$`)
)

// StripHTML converts untrusted HTML fragments into plain text.
func StripHTML(s string) string {
	if !strings.ContainsAny(s, "<&") {
		return CleanText(s, true)
	}
	s = reScript.ReplaceAllString(s, " ")
	s = reStyle.ReplaceAllString(s, " ")
	s = reTags.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	return CleanText(s, true)
}

// CleanText removes control characters and collapses whitespace. It never
// interprets markup; fontend rendering must still treat the result as text.
func CleanText(s string, collapseSpaces bool) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			if collapseSpaces {
				return ' '
			}
			return r
		}
		if unicode.IsControl(r) || r == '\u200b' || r == '\ufeff' {
			return -1
		}
		return r
	}, s)
	s = strings.ReplaceAll(s, "\u00a0", " ")
	if collapseSpaces {
		return strings.Join(strings.Fields(s), " ")
	}
	return strings.TrimSpace(s)
}

// Truncate shortens a string to at most max runes, appending an ellipsis when
// content is removed.
func Truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:max-1])) + "…"
}

// SafeHTTPURL returns a trimmed http(s) URL or an empty string.
func SafeHTTPURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	return u.String()
}

// NormalizeCVE canonicalizes a CVE identifier, returning "" if invalid.
func NormalizeCVE(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if !reCVE.MatchString(s) {
		return ""
	}
	return s
}

func canonicalHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// NormalizeURL canonicalizes scheme, host, default ports and fragments while
// preserving path and query semantics.
func NormalizeURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "<>\"'")
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	host := canonicalHost(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	u.Host = host
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), true
}

func NormalizeDomain(raw string) (string, bool) {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	if i := strings.Index(s, "://"); i >= 0 {
		u, err := url.Parse(s)
		if err != nil {
			return "", false
		}
		s = canonicalHost(u.Hostname())
	}
	if strings.ContainsAny(s, " \t\r\n/\\?#@") || s == "" {
		return "", false
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", false
	}
	if !reDomain.MatchString(s) {
		return "", false
	}
	return s, true
}

// NormalizeIP canonicalizes an IP address. With withPort=true it requires a
// host:port pair and returns its canonical form; otherwise it requires a bare
// address.
func NormalizeIP(raw string, withPort bool) (string, bool) {
	s := strings.TrimSpace(strings.Trim(raw, "[]"))
	if withPort {
		host, port, err := net.SplitHostPort(s)
		if err != nil || port == "" {
			return "", false
		}
		addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil {
			return "", false
		}
		return net.JoinHostPort(addr.Unmap().String(), port), true
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	return addr.Unmap().String(), true
}

func normalizeHash(raw, kind string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !reHex.MatchString(s) {
		return "", false
	}
	expected := map[string]int{"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}
	if n, ok := expected[kind]; ok && len(s) != n {
		return "", false
	}
	return s, true
}

func normalizedKindHint(hint string) string {
	switch strings.ToLower(strings.TrimSpace(hint)) {
	case "url", "uri", "link":
		return "url"
	case "domain", "hostname", "host", "fqdn":
		return "domain"
	case "ip", "ipv4", "ipv6", "address":
		return "ip"
	case "ip:port", "ipv4:port", "ipv6:port":
		return "ip:port"
	case "md5", "md5_hash":
		return "md5"
	case "sha1", "sha1_hash":
		return "sha1"
	case "sha256", "sha256_hash":
		return "sha256"
	case "sha512", "sha512_hash":
		return "sha512"
	case "email":
		return "email"
	default:
		return ""
	}
}

// NormalizeIOC validates and canonicalizes an indicator. It returns false when
// the value cannot be safely interpreted as an indicator.
func NormalizeIOC(value, kindHint string) (IOC, bool) {
	value = CleanText(strings.TrimSpace(value), true)
	if value == "" || len(value) > 4096 {
		return IOC{}, false
	}
	kind := normalizedKindHint(kindHint)
	if kind == "" {
		kind = inferKind(value)
	}
	var normalized string
	ok := false
	switch kind {
	case "url":
		normalized, ok = NormalizeURL(value)
	case "domain":
		normalized, ok = NormalizeDomain(value)
	case "ip":
		normalized, ok = NormalizeIP(value, false)
	case "ip:port":
		normalized, ok = NormalizeIP(value, true)
		if !ok {
			normalized, ok = NormalizeIP(value, false)
			if ok {
				kind = "ip"
			}
		}
	case "md5", "sha1", "sha256", "sha512":
		normalized, ok = normalizeHash(value, kind)
	case "email":
		if at := strings.LastIndex(value, "@"); at > 0 && at < len(value)-1 && !strings.ContainsAny(value, " \t\r\n") {
			normalized, ok = strings.ToLower(value), true
		}
	default:
		kind = "other"
		normalized, ok = strings.ToLower(value), true
	}
	if !ok {
		return IOC{}, false
	}
	return IOC{Value: value, Normalized: normalized, Kind: kind}, true
}

func inferKind(value string) string {
	if strings.HasPrefix(strings.ToLower(value), "http://") || strings.HasPrefix(strings.ToLower(value), "https://") {
		return "url"
	}
	if _, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
		return "ip"
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return "ip:port"
		}
	}
	lower := strings.ToLower(value)
	if reHex.MatchString(lower) {
		switch len(lower) {
		case 32:
			return "md5"
		case 40:
			return "sha1"
		case 64:
			return "sha256"
		case 128:
			return "sha512"
		}
	}
	if strings.Contains(value, "@") && !strings.ContainsAny(value, " \t\r\n/") {
		return "email"
	}
	if lower == value || strings.Contains(lower, ".") {
		if _, ok := NormalizeDomain(lower); ok {
			return "domain"
		}
	}
	return "other"
}

// ExpandURLIOCs derives host IOCs from URL indicators so a domain lookup also
// finds events that only carry full URLs. The original indicators keep their
// order at the front of the slice.
func ExpandURLIOCs(iocs []IOC) []IOC {
	out := make([]IOC, 0, len(iocs)+4)
	seen := make(map[string]struct{}, len(iocs)+4)
	add := func(ioc IOC) {
		key := ioc.Kind + "\x00" + ioc.Normalized
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, ioc)
	}
	for _, ioc := range iocs {
		add(ioc)
	}
	for _, ioc := range iocs {
		if ioc.Kind != "url" {
			continue
		}
		u, err := url.Parse(ioc.Normalized)
		if err != nil {
			continue
		}
		host := canonicalHost(u.Hostname())
		if host == "" {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			if n, ok := NormalizeIP(host, false); ok {
				add(IOC{Value: n, Normalized: n, Kind: "ip"})
			}
			continue
		}
		if n, ok := NormalizeDomain(host); ok {
			add(IOC{Value: n, Normalized: n, Kind: "domain"})
		}
	}
	return out
}

// ItemID builds a stable identifier from source and external ID.
func ItemID(sourceID, externalID string) string {
	sum := sha256.Sum256([]byte(sourceID + "\x00" + externalID))
	return sourceID + "-" + hex.EncodeToString(sum[:8])
}

// HashString returns a short stable hex digest for opaque identities.
func HashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:12])
}

// ComputeFingerprint derives a cross-source identity for corroboration.
func ComputeFingerprint(it *Item) string {
	switch it.Type {
	case TypeVulnerability, TypeExploitedVulnerability:
		if len(it.CVEs) > 0 {
			return "cve:" + it.CVEs[0]
		}
	case TypeMaliciousURL, TypePhishing:
		for _, ioc := range it.IOCs {
			if ioc.Kind == "url" {
				return "url:" + ioc.Normalized
			}
		}
		for _, ioc := range it.IOCs {
			if ioc.Kind == "domain" {
				return "domain:" + ioc.Normalized
			}
		}
	case TypeC2, TypeMalware:
		if len(it.IOCs) > 0 {
			return it.IOCs[0].Kind + ":" + it.IOCs[0].Normalized
		}
	case TypeRansomware:
		for _, ioc := range it.IOCs {
			if ioc.Kind == "domain" {
				return "ransomware:" + ioc.Normalized
			}
		}
		return "ransomware:" + it.SourceID + ":" + strings.ToLower(it.ExternalID)
	case TypeCampaign:
		return "campaign:" + it.SourceID + ":" + it.ExternalID
	case TypeAdvisory:
		return "advisory:" + it.SourceID + ":" + strings.ToLower(it.ExternalID)
	}
	return it.SourceID + ":" + it.ExternalID
}

// FinalizeItem enforces invariants before persistence. It is idempotent.
func FinalizeItem(it *Item, now time.Time) {
	it.SourceID = strings.TrimSpace(it.SourceID)
	it.ExternalID = strings.TrimSpace(it.ExternalID)
	if it.ExternalID == "" {
		it.ExternalID = HashString(it.Title + "|" + it.URL + "|" + it.PublishedAt.String())
	}
	if it.ID == "" {
		it.ID = ItemID(it.SourceID, it.ExternalID)
	}
	it.Title = Truncate(CleanText(it.Title, true), 280)
	if it.Title == "" {
		it.Title = "(sin título)"
	}
	it.Summary = Truncate(CleanText(it.Summary, true), 1400)
	it.URL = SafeHTTPURL(it.URL)
	now = now.UTC()
	if it.PublishedAt.IsZero() {
		it.PublishedAt = now
	} else {
		it.PublishedAt = it.PublishedAt.UTC()
	}
	if it.IngestedAt.IsZero() {
		it.IngestedAt = now
	} else {
		it.IngestedAt = it.IngestedAt.UTC()
	}
	if !validType(it.Type) {
		it.Type = TypeAdvisory
	}
	it.Severity = normalizeSeverity(it.Severity)
	it.BaseScore = ClampScore(it.BaseScore)
	if it.Priority <= 0 {
		it.Priority = it.BaseScore
	}
	it.Priority = ClampScore(it.Priority)
	if it.BaseScore == 0 && it.Priority > 0 {
		it.BaseScore = it.Priority
	}
	// Enrichment only adds to the base score; a priority below base is invalid.
	if it.Priority < it.BaseScore {
		it.Priority = it.BaseScore
	}
	if it.Confidence <= 0 {
		it.Confidence = 50
	} else if it.Confidence > 100 {
		it.Confidence = 100
	}
	if it.TriageStatus == "" {
		it.TriageStatus = TriageNew
	}
	// CVEs
	seenCVE := map[string]struct{}{}
	cves := make([]string, 0, len(it.CVEs))
	for _, cve := range it.CVEs {
		n := NormalizeCVE(cve)
		if n == "" {
			continue
		}
		if _, ok := seenCVE[n]; ok {
			continue
		}
		seenCVE[n] = struct{}{}
		cves = append(cves, n)
		if len(cves) >= 50 {
			break
		}
	}
	it.CVEs = cves
	// IOCs
	seenIOC := map[string]struct{}{}
	iocs := make([]IOC, 0, len(it.IOCs))
	for _, raw := range it.IOCs {
		ioc, ok := NormalizeIOC(raw.Value, raw.Kind)
		if !ok {
			// Connector may have passed a readable value in Normalized with an empty Value.
			ioc, ok = NormalizeIOC(raw.Normalized, raw.Kind)
		}
		if !ok {
			continue
		}
		key := ioc.Kind + "\x00" + ioc.Normalized
		if _, exists := seenIOC[key]; exists {
			continue
		}
		seenIOC[key] = struct{}{}
		iocs = append(iocs, ioc)
		if len(iocs) >= 400 {
			break
		}
	}
	it.IOCs = ExpandURLIOCs(iocs)
	// Tags
	seenTag := map[string]struct{}{}
	tags := make([]string, 0, len(it.Tags))
	for _, tag := range it.Tags {
		tag = Truncate(CleanText(tag, true), 48)
		if tag == "" {
			continue
		}
		key := strings.ToLower(tag)
		if _, ok := seenTag[key]; ok {
			continue
		}
		seenTag[key] = struct{}{}
		tags = append(tags, tag)
		if len(tags) >= 24 {
			break
		}
	}
	it.Tags = tags
	if it.Details == nil {
		it.Details = map[string]any{}
	}
	if it.Fingerprint == "" {
		it.Fingerprint = ComputeFingerprint(it)
	}
}

func validType(t string) bool {
	for _, v := range ValidTypes {
		if v == t {
			return true
		}
	}
	return false
}

func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case SeverityInfo, "informational", "none":
		return SeverityInfo
	case SeverityLow:
		return SeverityLow
	case SeverityHigh:
		return SeverityHigh
	case SeverityCritical:
		return SeverityCritical
	default:
		return SeverityMedium
	}
}

func fmtIOC(ioc IOC) string { return fmt.Sprintf("%s:%s", ioc.Kind, ioc.Normalized) }
