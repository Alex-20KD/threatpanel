package engine

import (
	"github.com/Alex-20KD/threatpanel/internal/config"
	"github.com/Alex-20KD/threatpanel/internal/intel"
)

// Source IDs of the eleven built-in feeds.
const (
	SourceCISAKEV        = "cisa_kev"
	SourceNVD            = "nvd"
	SourceMITREAttack    = "mitre_attack"
	SourceEPSS           = "epss"
	SourceOTX            = "otx"
	SourceThreatFox      = "threatfox"
	SourceURLhaus        = "urlhaus"
	SourceMalwareBazaar  = "malwarebazaar"
	SourcePhishStats     = "phishstats"
	SourceRansomwareLive = "ransomware_live"
	SourceCISAAdvisories = "cisa_advisories"
)

// Feed kinds shown in the panel.
const (
	FeedKindCatalog    = "catalog"
	FeedKindEnrichment = "enrichment"
	FeedKindStream     = "stream"
)

// SourceMetas returns the static metadata of every built-in source in
// canonical order, using enabled flags, intervals and the NVD backfill window
// from cfg. It never includes credentials.
func SourceMetas(cfg config.Config) []intel.SourceMeta {
	s := cfg.Sources
	metas := []intel.SourceMeta{
		{
			ID:          SourceCISAKEV,
			Name:        "CISA KEV",
			Category:    "vulnerabilities",
			Description: "Catálogo de vulnerabilidades explotadas y uso conocido en ransomware.",
			DocsURL:     "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
			FeedKind:    FeedKindCatalog,
			Interval:    s.CISAKEV.Interval.Std(),
			Enabled:     s.CISAKEV.EnabledOr(true),
		},
		{
			ID:                SourceNVD,
			Name:              "NVD",
			Category:          "vulnerabilities",
			Description:       "Metadatos CVE, CVSS, CWE y productos afectados de la NVD API 2.0.",
			CredentialEnv:     "THREATPANEL_NVD_API_KEY",
			DocsURL:           "https://nvd.nist.gov/developers/vulnerabilities",
			FeedKind:          FeedKindStream,
			Interval:          s.NVD.Interval.Std(),
			Enabled:           s.NVD.EnabledOr(true),
			InitialWindowDays: s.NVD.InitialWindowDays,
		},
		{
			ID:          SourceMITREAttack,
			Name:        "MITRE ATT&CK",
			Category:    "frameworks",
			Description: "Catálogo Enterprise de tácticas y técnicas vía TAXII 2.1.",
			DocsURL:     "https://attack.mitre.org/",
			FeedKind:    FeedKindCatalog,
			Interval:    s.MITREAttack.Interval.Std(),
			Enabled:     s.MITREAttack.EnabledOr(true),
		},
		{
			ID:          SourceEPSS,
			Name:        "FIRST EPSS",
			Category:    "vulnerabilities",
			Description: "Probabilidad y percentil de explotación por CVE (enriquecimiento).",
			DocsURL:     "https://www.first.org/epss/",
			FeedKind:    FeedKindEnrichment,
			Interval:    s.EPSS.Interval.Std(),
			Enabled:     s.EPSS.EnabledOr(true),
		},
		{
			ID:            SourceOTX,
			Name:          "AlienVault OTX",
			Category:      "community",
			Description:   "Pulsos comunitarios suscritos con campañas, IOCs y referencias.",
			RequiresKey:   true,
			CredentialEnv: "THREATPANEL_OTX_API_KEY",
			DocsURL:       "https://otx.alienvault.com/",
			FeedKind:      FeedKindStream,
			Interval:      s.OTX.Interval.Std(),
			Enabled:       s.OTX.EnabledOr(true),
		},
		{
			ID:            SourceThreatFox,
			Name:          "abuse.ch ThreatFox",
			Category:      "malware",
			Description:   "IOCs recientes de malware y servidores C2 (solo metadatos).",
			RequiresKey:   true,
			CredentialEnv: "THREATPANEL_ABUSECH_AUTH_KEY",
			DocsURL:       "https://threatfox.abuse.ch/",
			FeedKind:      FeedKindStream,
			Interval:      s.ThreatFox.Interval.Std(),
			Enabled:       s.ThreatFox.EnabledOr(true),
		},
		{
			ID:            SourceURLhaus,
			Name:          "abuse.ch URLhaus",
			Category:      "malware",
			Description:   "URLs activas de distribución de malware (solo metadatos).",
			RequiresKey:   true,
			CredentialEnv: "THREATPANEL_ABUSECH_AUTH_KEY",
			DocsURL:       "https://urlhaus.abuse.ch/",
			FeedKind:      FeedKindStream,
			Interval:      s.URLhaus.Interval.Std(),
			Enabled:       s.URLhaus.EnabledOr(true),
		},
		{
			ID:            SourceMalwareBazaar,
			Name:          "abuse.ch MalwareBazaar",
			Category:      "malware",
			Description:   "Detecciones recientes de muestras; nunca descarga binarios.",
			RequiresKey:   true,
			CredentialEnv: "THREATPANEL_ABUSECH_AUTH_KEY",
			DocsURL:       "https://bazaar.abuse.ch/",
			FeedKind:      FeedKindStream,
			Interval:      s.MalwareBazaar.Interval.Std(),
			Enabled:       s.MalwareBazaar.EnabledOr(true),
		},
		{
			ID:            SourcePhishStats,
			Name:          "PhishStats",
			Category:      "phishing",
			Description:   "URLs de phishing con puntuación, host, IP y país (clave opcional).",
			CredentialEnv: "THREATPANEL_PHISHSTATS_API_KEY",
			DocsURL:       "https://phishstats.info/",
			FeedKind:      FeedKindStream,
			Interval:      s.PhishStats.Interval.Std(),
			Enabled:       s.PhishStats.EnabledOr(true),
		},
		{
			ID:            SourceRansomwareLive,
			Name:          "Ransomware.live API-PRO",
			Category:      "ransomware",
			Description:   "Víctimas y grupos de ransomware recientes con atribución a Ransomware.live.",
			RequiresKey:   true,
			CredentialEnv: "THREATPANEL_RANSOMWARE_LIVE_API_KEY",
			DocsURL:       "https://www.ransomware.live/",
			FeedKind:      FeedKindStream,
			Interval:      s.RansomwareLive.Interval.Std(),
			Enabled:       s.RansomwareLive.EnabledOr(true),
		},
		{
			ID:          SourceCISAAdvisories,
			Name:        "CISA Cybersecurity Advisories",
			Category:    "advisories",
			Description: "Alertas, avisos ICS y guías de mitigación de CISA (RSS).",
			DocsURL:     "https://www.cisa.gov/news-events/cybersecurity-advisories",
			FeedKind:    FeedKindStream,
			Interval:    s.CISAAdvisories.Interval.Std(),
			Enabled:     s.CISAAdvisories.EnabledOr(true),
		},
	}
	for i := range metas {
		metas[i].SortOrder = i + 1
	}
	return metas
}
