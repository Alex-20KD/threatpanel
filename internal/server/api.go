package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/engine"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

// ---------------------------------------------------------------------------
// response shapes

type healthResponse struct {
	Status  string    `json:"status"`
	Version string    `json:"version"`
	Time    time.Time `json:"time"`
}

type sourceListResponse struct {
	Items []intel.SourceState `json:"items"`
	Total int                 `json:"total"`
}

type triggerResponse struct {
	Status   string `json:"status"`
	SourceID string `json:"source_id"`
}

type ruleRequest struct {
	Name        string `json:"name"`
	Keyword     string `json:"keyword"`
	Type        string `json:"type"`
	SourceID    string `json:"source_id"`
	MinPriority int    `json:"min_priority"`
	Enabled     *bool  `json:"enabled"`
}

func (req ruleRequest) rule() intel.WatchRule {
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return intel.WatchRule{
		Name:        req.Name,
		Keyword:     req.Keyword,
		Type:        req.Type,
		SourceID:    req.SourceID,
		MinPriority: req.MinPriority,
		Enabled:     enabled,
	}
}

type ruleListResponse struct {
	Items []intel.WatchRule `json:"items"`
	Total int               `json:"total"`
}

type alertListResponse struct {
	Items  []intel.Alert `json:"items"`
	Total  int           `json:"total"`
	Unread int64         `json:"unread"`
}

type markAllAlertsResponse struct {
	OK      bool  `json:"ok"`
	Updated int64 `json:"updated"`
}

type kevListResponse struct {
	Items []intel.KEVRecord `json:"items"`
	Total int               `json:"total"`
}

type tacticListResponse struct {
	Items []intel.Tactic `json:"items"`
}

type techniqueListResponse struct {
	Items []intel.Technique `json:"items"`
	Total int               `json:"total"`
}

type itemDetailResponse struct {
	Item          intel.Item         `json:"item"`
	Raw           any                `json:"raw,omitempty"`
	KEV           []intel.KEVRecord  `json:"kev,omitempty"`
	EPSS          []intel.EPSSRecord `json:"epss,omitempty"`
	Corroboration int                `json:"corroboration"`
}

type triageRequest struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

// ---------------------------------------------------------------------------
// health, stats and sources

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", Version: s.version, Time: s.now().UTC()})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.engine.Stats()
	if err != nil {
		s.internalError(w, "estadísticas", err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleGeo(w http.ResponseWriter, r *http.Request) {
	geo, err := s.engine.Geo()
	if err != nil {
		s.internalError(w, "agregado geográfico", err)
		return
	}
	writeJSON(w, http.StatusOK, geo)
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	states, err := s.engine.Sources()
	if err != nil {
		s.internalError(w, "listar fuentes", err)
		return
	}
	if states == nil {
		states = []intel.SourceState{}
	}
	writeJSON(w, http.StatusOK, sourceListResponse{Items: states, Total: len(states)})
}

func (s *Server) handleSourcePoll(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.engine.Trigger(id)
	switch {
	case err == nil:
		writeJSON(w, http.StatusAccepted, triggerResponse{Status: "queued", SourceID: id})
	case errors.Is(err, engine.ErrUnknownSource):
		writeError(w, http.StatusNotFound, "fuente desconocida")
	case errors.Is(err, engine.ErrSourceDisabled):
		writeError(w, http.StatusConflict, "la fuente está deshabilitada")
	case errors.Is(err, connectors.ErrMissingCredentials):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, engine.ErrAlreadyRunning):
		writeError(w, http.StatusConflict, "la fuente ya se está sincronizando")
	case errors.Is(err, engine.ErrNotStarted), errors.Is(err, engine.ErrStopped):
		writeError(w, http.StatusServiceUnavailable, "el motor de sincronización no está disponible")
	default:
		s.internalError(w, "disparar sincronización", err)
	}
}

// ---------------------------------------------------------------------------
// items and lookup

func (s *Server) handleItems(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := store.ItemFilter{
		Query:    q.Get("q"),
		Type:     q.Get("type"),
		SourceID: q.Get("source_id"),
		Severity: q.Get("severity"),
		Triage:   q.Get("triage"),
		Tag:      q.Get("tag"),
		CVE:      q.Get("cve"),
		IOC:      q.Get("ioc"),
		Sort:     q.Get("sort"),
	}
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		since, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "parámetro since inválido (usa RFC3339)")
			return
		}
		filter.Since = since
	}
	limit, err := queryInt(r, "limit", 0)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	offset, err := queryInt(r, "offset", 0)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	minPriority, err := queryInt(r, "min_priority", 0)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	filter.Limit, filter.Offset, filter.MinPriority = limit, offset, minPriority

	page, err := s.store.ListItems(filter)
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.internalError(w, "listar elementos", err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handleItem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	item, found, err := s.store.GetItem(id)
	if err != nil {
		s.internalError(w, "obtener elemento", err)
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "elemento no encontrado")
		return
	}
	resp := itemDetailResponse{Item: item, Raw: item.Raw, Corroboration: 1}
	for _, cve := range item.CVEs {
		kev, ok, err := s.store.GetKEV(cve)
		if err != nil {
			s.internalError(w, "obtener KEV del elemento", err)
			return
		}
		if ok {
			resp.KEV = append(resp.KEV, *kev)
		}
		epss, ok, err := s.store.GetEPSS(cve)
		if err != nil {
			s.internalError(w, "obtener EPSS del elemento", err)
			return
		}
		if ok {
			resp.EPSS = append(resp.EPSS, *epss)
		}
	}
	if item.Fingerprint != "" {
		counts, err := s.store.CorroborationByFingerprint([]string{item.Fingerprint})
		if err != nil {
			s.internalError(w, "calcular corroboración", err)
			return
		}
		if n := counts[item.Fingerprint]; n > 0 {
			resp.Corroboration = n
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTriage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req triageRequest
	if err := decodeJSON(w, r, &req, 16<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	updated, err := s.store.TriageItem(id, req.Status, req.Note, s.now().UTC())
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, updated)
	case errors.Is(err, store.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "elemento no encontrado")
	default:
		s.internalError(w, "actualizar triage", err)
	}
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeError(w, http.StatusBadRequest, "falta el parámetro q")
		return
	}
	limit, err := queryInt(r, "limit", 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.store.LookupIOC(q, limit)
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.internalError(w, "buscar IOC", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// ---------------------------------------------------------------------------
// catalogs

func (s *Server) handleKEV(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	limit, err := queryInt(r, "limit", 100)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	items, total, err := s.store.ListKEV(query, limit)
	if err != nil {
		s.internalError(w, "listar KEV", err)
		return
	}
	if items == nil {
		items = []intel.KEVRecord{}
	}
	writeJSON(w, http.StatusOK, kevListResponse{Items: items, Total: total})
}

func (s *Server) handleTactics(w http.ResponseWriter, r *http.Request) {
	tactics, err := s.store.ListTactics()
	if err != nil {
		s.internalError(w, "listar tácticas", err)
		return
	}
	if tactics == nil {
		tactics = []intel.Tactic{}
	}
	writeJSON(w, http.StatusOK, tacticListResponse{Items: tactics})
}

func (s *Server) handleTechniques(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	tactic := r.URL.Query().Get("tactic")
	limit, err := queryInt(r, "limit", 100)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	items, total, err := s.store.ListTechniques(query, tactic, limit)
	if err != nil {
		s.internalError(w, "listar técnicas", err)
		return
	}
	if items == nil {
		items = []intel.Technique{}
	}
	writeJSON(w, http.StatusOK, techniqueListResponse{Items: items, Total: total})
}

// ---------------------------------------------------------------------------
// alerts

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	onlyUnread := false
	if raw := strings.TrimSpace(q.Get("unread")); raw != "" {
		switch strings.ToLower(raw) {
		case "true":
			onlyUnread = true
		case "false":
		default:
			writeError(w, http.StatusBadRequest, "parámetro unread inválido (true o false)")
			return
		}
	}
	limit, err := queryInt(r, "limit", 50)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	offset, err := queryInt(r, "offset", 0)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	items, total, err := s.store.ListAlerts(onlyUnread, limit, offset)
	if err != nil {
		s.internalError(w, "listar alertas", err)
		return
	}
	if items == nil {
		items = []intel.Alert{}
	}
	unread, err := s.store.CountUnreadAlerts()
	if err != nil {
		s.internalError(w, "contar alertas sin leer", err)
		return
	}
	writeJSON(w, http.StatusOK, alertListResponse{Items: items, Total: total, Unread: unread})
}

func (s *Server) handleAlertRead(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.store.MarkAlertRead(id, s.now().UTC())
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, okResponse{OK: true})
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "alerta no encontrada")
	default:
		s.internalError(w, "marcar alerta leída", err)
	}
}

func (s *Server) handleAlertsReadAll(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.MarkAllAlertsRead(s.now().UTC())
	if err != nil {
		s.internalError(w, "marcar alertas leídas", err)
		return
	}
	writeJSON(w, http.StatusOK, markAllAlertsResponse{OK: true, Updated: n})
}

// ---------------------------------------------------------------------------
// watch rules

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListRules()
	if err != nil {
		s.internalError(w, "listar reglas", err)
		return
	}
	if rules == nil {
		rules = []intel.WatchRule{}
	}
	writeJSON(w, http.StatusOK, ruleListResponse{Items: rules, Total: len(rules)})
}

func (s *Server) handleRuleCreate(w http.ResponseWriter, r *http.Request) {
	var req ruleRequest
	if err := decodeJSON(w, r, &req, 16<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	created, err := s.store.CreateRule(req.rule(), s.now().UTC())
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.internalError(w, "crear regla", err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleRuleUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req ruleRequest
	if err := decodeJSON(w, r, &req, 16<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	rule := req.rule()
	rule.ID = id
	updated, err := s.store.UpdateRule(rule, s.now().UTC())
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, updated)
	case errors.Is(err, store.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "regla no encontrada")
	default:
		s.internalError(w, "actualizar regla", err)
	}
}

func (s *Server) handleRuleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.store.DeleteRule(id)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, okResponse{OK: true})
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "regla no encontrada")
	default:
		s.internalError(w, "eliminar regla", err)
	}
}

// ---------------------------------------------------------------------------
// maintenance

func (s *Server) handlePrune(w http.ResponseWriter, r *http.Request) {
	res, err := s.engine.PruneNow()
	if err != nil {
		s.internalError(w, "poda manual", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAPINotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "endpoint no encontrado")
}
