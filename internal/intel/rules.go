package intel

import "strings"

// RuleMatches reports whether an item satisfies a watch rule.
func RuleMatches(rule WatchRule, it Item) bool {
	if !rule.Enabled {
		return false
	}
	if rule.SourceID != "" && it.SourceID != rule.SourceID {
		return false
	}
	if rule.Type != "" && it.Type != rule.Type {
		return false
	}
	if it.Priority < rule.MinPriority {
		return false
	}
	keyword := strings.ToLower(strings.TrimSpace(rule.Keyword))
	if keyword == "" {
		return true
	}
	var b strings.Builder
	b.WriteString(it.Title)
	b.WriteByte(' ')
	b.WriteString(it.Summary)
	for _, tag := range it.Tags {
		b.WriteByte(' ')
		b.WriteString(tag)
	}
	for _, cve := range it.CVEs {
		b.WriteByte(' ')
		b.WriteString(cve)
	}
	for _, ioc := range it.IOCs {
		b.WriteByte(' ')
		b.WriteString(ioc.Value)
		b.WriteByte(' ')
		b.WriteString(ioc.Normalized)
	}
	if d, ok := it.Details["malware"].(string); ok {
		b.WriteByte(' ')
		b.WriteString(d)
	}
	if d, ok := it.Details["signature"].(string); ok {
		b.WriteByte(' ')
		b.WriteString(d)
	}
	if d, ok := it.Details["group"].(string); ok {
		b.WriteByte(' ')
		b.WriteString(d)
	}
	if d, ok := it.Details["victim"].(string); ok {
		b.WriteByte(' ')
		b.WriteString(d)
	}
	return strings.Contains(strings.ToLower(b.String()), keyword)
}
