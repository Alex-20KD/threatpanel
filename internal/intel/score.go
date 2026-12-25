package intel

import (
	"fmt"
	"math"
	"strings"
)

// ClampScore bounds a priority score to 0..100.
func ClampScore(n int) int {
	if n < 0 {
		return 0
	}
	if n > 100 {
		return 100
	}
	return n
}

func severityRank(s string) int {
	switch normalizeSeverity(s) {
	case SeverityInfo:
		return 0
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return 2
	}
}

func severityFromRank(rank int) string {
	switch {
	case rank >= 4:
		return SeverityCritical
	case rank == 3:
		return SeverityHigh
	case rank == 2:
		return SeverityMedium
	case rank == 1:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// MaxSeverity returns the more severe of two levels.
func MaxSeverity(a, b string) string {
	if severityRank(b) > severityRank(a) {
		return normalizeSeverity(b)
	}
	return normalizeSeverity(a)
}

// SeverityFromCVSS maps a CVSS base score to a severity level.
func SeverityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// SeverityFromLabel normalizes labels such as "HIGH" or "MODERATE".
func SeverityFromLabel(label string) string {
	switch strings.ToUpper(strings.TrimSpace(label)) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH", "IMPORTANT":
		return SeverityHigh
	case "MEDIUM", "MODERATE":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	case "NONE", "INFO", "INFORMATIONAL":
		return SeverityInfo
	default:
		return ""
	}
}

// InitialScoreNVD computes the pre-enrichment priority for an NVD item.
func InitialScoreNVD(cvss float64, hasMetric bool, label string) (base int, severity string) {
	if !hasMetric {
		return 20, SeverityLow
	}
	base = ClampScore(int(math.Round(cvss * 6)))
	sev := SeverityFromLabel(label)
	if sev == "" {
		sev = SeverityFromCVSS(cvss)
	}
	return base, sev
}

// InitialScoreKEV computes the base priority of a KEV item. RecomputeCVEPriority
// adds the KEV bonus later so KEV and NVD items follow the same unified formula.
func InitialScoreKEV(knownRansomware bool) (base int, severity string) {
	if knownRansomware {
		return 62, SeverityCritical
	}
	return 62, SeverityHigh
}

// EPSSBonus returns priority points for an EPSS percentile.
func EPSSBonus(percentile float64) int {
	switch {
	case percentile >= 0.95:
		return 12
	case percentile >= 0.90:
		return 10
	case percentile >= 0.75:
		return 7
	case percentile >= 0.50:
		return 4
	case percentile >= 0.25:
		return 1
	default:
		return 0
	}
}

// RecomputeCVEPriority applies KEV/EPSS enrichment to a CVE-bearing item.
// base is the score before enrichment; KEV and EPSS data are read from the
// current catalogs.
func RecomputeCVEPriority(base int, itemType string, severity string, kev bool, ransomware bool, hasEPSS bool, epssPercentile float64) (priority int, newSeverity string) {
	priority = ClampScore(base)
	rank := severityRank(severity)
	if kev {
		priority += 25
		if itemType != TypeExploitedVulnerability {
			if rank < severityRank(SeverityHigh) {
				rank = severityRank(SeverityHigh)
			}
		}
		if ransomware {
			priority += 8
			rank = severityRank(SeverityCritical)
		}
	}
	if hasEPSS {
		priority += EPSSBonus(epssPercentile)
	}
	return ClampScore(priority), severityFromRank(rank)
}

// InitialScoreURLHaus scores a malware distribution URL.
func InitialScoreURLHaus(online bool) (base int, severity string) {
	if online {
		return 72, SeverityHigh
	}
	return 45, SeverityMedium
}

// InitialScoreThreatFox scores an IOC from ThreatFox.
func InitialScoreThreatFox(confidence int, isC2 bool) (base int, severity string) {
	if confidence < 0 {
		confidence = 0
	}
	if confidence > 100 {
		confidence = 100
	}
	base = 35 + int(math.Round(float64(confidence)*0.4))
	if isC2 {
		base += 8
	}
	base = ClampScore(base)
	if base >= 70 || (isC2 && confidence >= 75) {
		return base, SeverityHigh
	}
	return base, SeverityMedium
}

// InitialScoreMalwareBazaar scores a new malware sample.
func InitialScoreMalwareBazaar(signature string, ransomwareLike bool) (base int, severity string) {
	base = 55
	if strings.TrimSpace(signature) != "" {
		base += 4
	}
	if ransomwareLike {
		base += 12
		return ClampScore(base), SeverityHigh
	}
	return ClampScore(base), SeverityMedium
}

// InitialScoreOTX scores a community pulse.
func InitialScoreOTX(hasAdversary bool, hasRansomwareTag bool, indicatorCount int) (base int, severity string) {
	base = 45
	if hasAdversary {
		base += 8
	}
	if hasRansomwareTag {
		base += 10
	}
	if indicatorCount >= 25 {
		base += 5
	}
	base = ClampScore(base)
	if base >= 65 {
		return base, SeverityHigh
	}
	return base, SeverityMedium
}

// InitialScorePhishStats scores a phishing URL.
func InitialScorePhishStats(score float64) (base int, severity string) {
	base = ClampScore(int(math.Round(score * 8)))
	if score >= 8 {
		return base, SeverityHigh
	}
	if score >= 5 {
		return base, SeverityMedium
	}
	return base, SeverityLow
}

// InitialScoreRansomware scores a public ransomware victim claim.
func InitialScoreRansomware() (base int, severity string) {
	return 78, SeverityHigh
}

// InitialScoreAdvisory scores a CISA advisory using explicit high-signal terms.
func InitialScoreAdvisory(title, summary string) (base int, severity string) {
	text := strings.ToLower(title + " " + summary)
	if strings.Contains(text, "known exploited") || strings.Contains(text, "actively exploited") || strings.Contains(text, "emergency directive") {
		return 78, SeverityHigh
	}
	if strings.Contains(text, "critical") {
		return 68, SeverityHigh
	}
	return 55, SeverityMedium
}

// ScoreReason returns a human-readable explanation of the priority factors.
func ScoreReason(base int, kev, ransomware bool, hasEPSS bool, epssPercentile float64) string {
	parts := []string{fmt.Sprintf("base %d", base)}
	if kev {
		parts = append(parts, "KEV +25")
		if ransomware {
			parts = append(parts, "ransomware conocido +8")
		}
	}
	if hasEPSS {
		if bonus := EPSSBonus(epssPercentile); bonus > 0 {
			parts = append(parts, fmt.Sprintf("EPSS +%d", bonus))
		}
	}
	return strings.Join(parts, " · ")
}
