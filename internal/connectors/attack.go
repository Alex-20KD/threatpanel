package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Alex-20KD/threatpanel/internal/intel"
)

const (
	attackDefaultDiscovery = "https://attack-taxii.mitre.org/taxii2/"
	attackAcceptHeader     = "application/taxii+json;version=2.1"
)

var attackReleaseRe = regexp.MustCompile(`(?i)/attack-(\d+)(?:\.(\d+))?(?:\.(\d+))?/?$`)

// tacticOrdering is the display order of Enterprise ATT&CK tactics. Older
// datasets use "defense-evasion"; current ones also include "stealth" and
// "defense-impairment". Unknown future tactics are sorted after these.
var tacticOrdering = []string{
	"reconnaissance", "resource-development", "initial-access", "execution",
	"persistence", "privilege-escalation", "stealth", "defense-evasion",
	"defense-impairment", "credential-access", "discovery", "lateral-movement",
	"collection", "command-and-control", "exfiltration", "impact",
}

func tacticSortOrder(short string) int {
	for i, s := range tacticOrdering {
		if s == short {
			return i + 1
		}
	}
	return 1000
}

// Attack syncs the MITRE ATT&CK Enterprise catalog through TAXII 2.1.
type Attack struct {
	client       *Client
	discoveryURL string
}

// NewAttack builds the MITRE ATT&CK connector.
func NewAttack(client *Client) *Attack {
	return &Attack{client: client, discoveryURL: attackDefaultDiscovery}
}

func (a *Attack) ID() string { return "mitre_attack" }

type taxiiDiscovery struct {
	Title       string   `json:"title"`
	Default     string   `json:"default"`
	APIRoots    []string `json:"api_roots"`
	APIRootsAlt []string `json:"api-roots"`
}

type taxiiCollections struct {
	Collections []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	} `json:"collections"`
}

type stixExternalRef struct {
	SourceName string `json:"source_name"`
	URL        string `json:"url"`
	ExternalID string `json:"external_id"`
}

type stixObject struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	Modified        string `json:"modified"`
	Revoked         bool   `json:"revoked"`
	KillChainPhases []struct {
		PhaseName string `json:"phase_name"`
	} `json:"kill_chain_phases"`
	ExternalReferences   []stixExternalRef `json:"external_references"`
	XMitrePlatforms      []string          `json:"x_mitre_platforms"`
	XMitreIsSubtechnique bool              `json:"x_mitre_is_subtechnique"`
	XMitreDeprecated     bool              `json:"x_mitre_deprecated"`
	XMitreShortname      string            `json:"x_mitre_shortname"`
}

type taxiiEnvelope struct {
	Objects []stixObject `json:"objects"`
	More    bool         `json:"more"`
	Next    string       `json:"next"`
}

// latestRelease inspects the discovered API roots and returns the newest
// stable versioned root such as "attack-20.2". Beta roots are ignored.
func latestRelease(roots []string) string {
	bestMajor, bestMinor, bestPatch := -1, -1, -1
	for _, root := range roots {
		if strings.Contains(strings.ToLower(root), "beta") {
			continue
		}
		m := attackReleaseRe.FindStringSubmatch(root)
		if m == nil {
			continue
		}
		major, _ := strconv.Atoi(m[1])
		minor, patch := 0, 0
		if m[2] != "" {
			minor, _ = strconv.Atoi(m[2])
		}
		if m[3] != "" {
			patch, _ = strconv.Atoi(m[3])
		}
		if major > bestMajor || (major == bestMajor && minor > bestMinor) ||
			(major == bestMajor && minor == bestMinor && patch > bestPatch) {
			bestMajor, bestMinor, bestPatch = major, minor, patch
		}
	}
	if bestMajor < 0 {
		return ""
	}
	if bestPatch > 0 {
		return fmt.Sprintf("attack-%d.%d.%d", bestMajor, bestMinor, bestPatch)
	}
	return fmt.Sprintf("attack-%d.%d", bestMajor, bestMinor)
}

func attackReleaseLabel(release string) string {
	return strings.Replace(release, "attack-", "ATT&CK v", 1)
}

func mitreRef(refs []stixExternalRef) (externalID, refURL string) {
	for _, ref := range refs {
		if strings.EqualFold(ref.SourceName, "mitre-attack") {
			return strings.TrimSpace(ref.ExternalID), strings.TrimSpace(ref.URL)
		}
	}
	return "", ""
}

func buildTactics(objects []stixObject) []intel.Tactic {
	tactics := make([]intel.Tactic, 0, 16)
	seen := map[string]struct{}{}
	for _, o := range objects {
		if o.Type != "x-mitre-tactic" || o.Revoked || o.XMitreDeprecated {
			continue
		}
		extID, _ := mitreRef(o.ExternalReferences)
		short := strings.ToLower(strings.TrimSpace(o.XMitreShortname))
		if short == "" {
			short = extID
		}
		if short == "" {
			continue
		}
		if _, dup := seen[short]; dup {
			continue
		}
		seen[short] = struct{}{}
		tactics = append(tactics, intel.Tactic{
			ShortName:   short,
			ExternalID:  extID,
			Name:        strings.TrimSpace(o.Name),
			Description: strings.TrimSpace(o.Description),
			SortOrder:   tacticSortOrder(short),
		})
	}
	return tactics
}

func buildTechniques(objects []stixObject) []intel.Technique {
	techniques := make([]intel.Technique, 0, 900)
	seen := map[string]struct{}{}
	for _, o := range objects {
		if o.Type != "attack-pattern" || o.Revoked {
			continue
		}
		extID, refURL := mitreRef(o.ExternalReferences)
		extID = strings.ToUpper(extID)
		if extID == "" || strings.TrimSpace(o.Name) == "" {
			continue
		}
		if _, dup := seen[extID]; dup {
			continue
		}
		seen[extID] = struct{}{}
		tactics := make([]string, 0, 4)
		seenTactic := map[string]struct{}{}
		for _, phase := range o.KillChainPhases {
			p := strings.ToLower(strings.TrimSpace(phase.PhaseName))
			if p == "" {
				continue
			}
			if _, dup := seenTactic[p]; dup {
				continue
			}
			seenTactic[p] = struct{}{}
			tactics = append(tactics, p)
		}
		u := intel.SafeHTTPURL(refURL)
		if u == "" {
			u = "https://attack.mitre.org/techniques/" + strings.ReplaceAll(extID, ".", "/") + "/"
		}
		techniques = append(techniques, intel.Technique{
			ExternalID:     extID,
			STIXID:         o.ID,
			Name:           strings.TrimSpace(o.Name),
			Description:    strings.TrimSpace(o.Description),
			Tactics:        tactics,
			Platforms:      o.XMitrePlatforms,
			IsSubtechnique: o.XMitreIsSubtechnique,
			Deprecated:     o.XMitreDeprecated,
			URL:            u,
			Modified:       strings.TrimSpace(o.Modified),
		})
	}
	return techniques
}

// Fetch checks the current Enterprise release through TAXII discovery and only
// downloads the full catalog when the release changed.
func (a *Attack) Fetch(ctx context.Context, req Request) (Result, error) {
	headers := map[string]string{"Accept": attackAcceptHeader}
	_, _, data, err := a.client.do(ctx, "GET", a.discoveryURL, headers, nil, 4<<20)
	if err != nil {
		return Result{}, err
	}
	var disc taxiiDiscovery
	if err := json.NewDecoder(strings.NewReader(string(data))).Decode(&disc); err != nil {
		return Result{}, fmt.Errorf("ATT&CK: discovery inválido: %w", err)
	}
	roots := append(append([]string{}, disc.APIRoots...), disc.APIRootsAlt...)
	release := latestRelease(roots)
	if release != "" && strings.TrimSpace(req.Cursor) == release && !req.Force {
		return Result{
			NotModified: true,
			Cursor:      release,
			Note:        attackReleaseLabel(release) + " ya sincronizado (sin cambios de release)",
		}, nil
	}

	u, err := url.Parse(a.discoveryURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return Result{}, fmt.Errorf("ATT&CK: URL de discovery inválida")
	}
	origin := u.Scheme + "://" + u.Host
	root := strings.TrimSpace(disc.Default)
	if root == "" {
		root = "/api/v21"
	}
	if !strings.HasPrefix(root, "/") {
		root = "/" + root
	}
	root = strings.TrimRight(root, "/")

	_, _, data, err = a.client.do(ctx, "GET", origin+root+"/collections/", headers, nil, 8<<20)
	if err != nil {
		return Result{}, err
	}
	var cols taxiiCollections
	if err := json.Unmarshal(data, &cols); err != nil {
		return Result{}, fmt.Errorf("ATT&CK: colecciones inválidas: %w", err)
	}
	collectionID := ""
	for _, c := range cols.Collections {
		if strings.Contains(strings.ToLower(c.Title), "enterprise") {
			collectionID = c.ID
			break
		}
	}
	if collectionID == "" {
		return Result{}, fmt.Errorf("ATT&CK: no se encontró la colección Enterprise en TAXII")
	}

	query := url.Values{}
	query.Set("match[type]", "attack-pattern,x-mitre-tactic")
	objectsURL := origin + root + "/collections/" + url.PathEscape(collectionID) + "/objects/?" + query.Encode()
	_, _, data, err = a.client.do(ctx, "GET", objectsURL, headers, nil, 64<<20)
	if err != nil {
		return Result{}, err
	}
	var env taxiiEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return Result{}, fmt.Errorf("ATT&CK: objetos inválidos: %w", err)
	}
	tactics := buildTactics(env.Objects)
	techniques := buildTechniques(env.Objects)
	if len(techniques) == 0 || len(tactics) == 0 {
		return Result{}, fmt.Errorf("ATT&CK: respuesta incompleta (%d técnicas, %d tácticas); se conserva el catálogo anterior", len(techniques), len(tactics))
	}
	note := fmt.Sprintf("%s: %d técnicas y %d tácticas", attackReleaseLabel(release), len(techniques), len(tactics))
	if release == "" {
		note = fmt.Sprintf("ATT&CK Enterprise: %d técnicas y %d tácticas", len(techniques), len(tactics))
	}
	return Result{
		Tactics:    tactics,
		Techniques: techniques,
		Cursor:     release,
		Note:       note,
	}, nil
}
