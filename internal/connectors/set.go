package connectors

// Config holds the credentials and options used to build the connector set.
type Config struct {
	Client               *Client
	NVDAPIKey            string
	NVDInitialWindowDays int
	AbuseCHAuthKey       string
	OTXAPIKey            string
	PhishStatsAPIKey     string
	RansomwareLiveAPIKey string
}

// Set groups the eleven source connectors.
type Set struct {
	KEV            *KEV
	NVD            *NVD
	Attack         *Attack
	EPSS           *EPSS
	OTX            *OTX
	ThreatFox      *ThreatFox
	URLhaus        *URLhaus
	MalwareBazaar  *MalwareBazaar
	PhishStats     *PhishStats
	RansomwareLive *RansomwareLive
	CISAAdvisories *CISAAdvisories

	ordered []Connector
}

// BuildSet instantiates every connector sharing one HTTP client.
func BuildSet(cfg Config) *Set {
	client := cfg.Client
	if client == nil {
		client = NewClient()
	}
	s := &Set{
		KEV:            NewKEV(client),
		NVD:            NewNVD(client, cfg.NVDAPIKey, cfg.NVDInitialWindowDays),
		Attack:         NewAttack(client),
		EPSS:           NewEPSS(client),
		OTX:            NewOTX(client, cfg.OTXAPIKey),
		ThreatFox:      NewThreatFox(client, cfg.AbuseCHAuthKey),
		URLhaus:        NewURLhaus(client, cfg.AbuseCHAuthKey),
		MalwareBazaar:  NewMalwareBazaar(client, cfg.AbuseCHAuthKey),
		PhishStats:     NewPhishStats(client, cfg.PhishStatsAPIKey),
		RansomwareLive: NewRansomwareLive(client, cfg.RansomwareLiveAPIKey),
		CISAAdvisories: NewCISAAdvisories(client),
	}
	s.ordered = []Connector{
		s.KEV, s.NVD, s.Attack, s.EPSS, s.OTX, s.ThreatFox, s.URLhaus,
		s.MalwareBazaar, s.PhishStats, s.RansomwareLive, s.CISAAdvisories,
	}
	return s
}

// All returns the connectors in canonical source order.
func (s *Set) All() []Connector { return s.ordered }

// ByID returns the connector for a source ID.
func (s *Set) ByID(id string) (Connector, bool) {
	for _, c := range s.ordered {
		if c.ID() == id {
			return c, true
		}
	}
	return nil, false
}
