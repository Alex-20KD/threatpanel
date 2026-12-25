package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

const maxBackoff = 30 * time.Minute

// applyError marks failures while persisting a successful fetch so they are
// not misreported as invalid upstream responses.
type applyError struct{ err error }

func (a applyError) Error() string { return a.err.Error() }
func (a applyError) Unwrap() error { return a.err }

func (e *Engine) timeoutFor(id string) time.Duration {
	if e.pollTimeout > 0 {
		return e.pollTimeout
	}
	switch id {
	case SourceNVD:
		return nvdPollTimeout
	case SourceEPSS:
		return epssPollTimeout
	case SourceMITREAttack:
		return attackPollTimeout
	default:
		return defaultPollTimeout
	}
}

func durationMS(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return d.Milliseconds()
}

func cleanError(err error) string {
	if err == nil {
		return ""
	}
	return intel.Truncate(intel.CleanText(err.Error(), true), 500)
}

// backoffDelay computes the wait before retrying a failed source. It doubles
// the source interval per consecutive failure up to 30 minutes, and always
// honors a larger Retry-After sent by the server.
func backoffDelay(interval time.Duration, failures int, retryAfter time.Duration) time.Duration {
	base := interval
	if base <= 0 {
		base = time.Minute
	}
	if failures < 1 {
		failures = 1
	}
	delay := base
	for i := 1; i < failures && delay < maxBackoff; i++ {
		delay *= 2
	}
	if delay > maxBackoff {
		delay = maxBackoff
	}
	if delay <= 0 {
		delay = time.Minute
	}
	if retryAfter > delay {
		delay = retryAfter
	}
	return delay
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// doPoll runs one fetch for a source. The caller must hold the source slot.
func (e *Engine) doPoll(parent context.Context, id string, force bool) (intel.SourceState, error) {
	start := e.nowUTC()
	st, found, err := e.store.GetSourceState(id, start)
	if err != nil {
		return intel.SourceState{}, err
	}
	if !found {
		return intel.SourceState{}, ErrUnknownSource
	}
	st.CredentialsConfigured = e.hasCredentials(id)
	if !st.Enabled {
		return st, ErrSourceDisabled
	}
	if st.RequiresKey && !st.CredentialsConfigured {
		if st.Status != "needs_credentials" || st.ErrorCode != "missing_credentials" || st.NextPollAt != nil {
			if err := e.markNeedsCredentials(st, start); err != nil {
				return st, err
			}
			if fresh, ok := e.publishSourceState(id, start); ok {
				st = fresh
			}
		}
		return st, fmt.Errorf("%w: %s", connectors.ErrMissingCredentials, credentialMessage(st))
	}
	conn, ok := e.reg.ByID(id)
	if !ok || conn == nil {
		return st, fmt.Errorf("%w: sin conector", ErrUnknownSource)
	}
	meta := e.metas[id]
	interval := time.Duration(st.IntervalSeconds) * time.Second
	if interval <= 0 {
		interval = meta.Interval
	}
	if interval <= 0 {
		interval = 5 * time.Minute
	}

	backfill := st.LastSuccessAt == nil
	req := connectors.Request{
		Cursor:            st.Cursor,
		ETag:              st.ETag,
		LastModified:      st.LastModified,
		Now:               start,
		InitialWindowDays: meta.InitialWindowDays,
		Force:             force,
	}
	pollCtx, cancel := context.WithTimeout(parent, e.timeoutFor(id))
	defer cancel()

	res, fetchErr := conn.Fetch(pollCtx, req)
	if fetchErr != nil {
		if parent.Err() != nil {
			// Engine stop or caller cancellation: do not record a source failure.
			return st, parent.Err()
		}
		return e.recordFailure(st, start, interval, fetchErr)
	}
	return e.recordSuccess(st, start, interval, backfill, res)
}

func (e *Engine) markNeedsCredentials(st intel.SourceState, now time.Time) error {
	st.Status = "needs_credentials"
	st.ErrorCode = "missing_credentials"
	st.LastError = credentialMessage(st)
	st.NextPollAt = nil
	st.ConsecutiveFailures = 0
	return e.store.SaveSourceState(st, now)
}

func (e *Engine) recordFailure(st intel.SourceState, start time.Time, interval time.Duration, fetchErr error) (intel.SourceState, error) {
	now := e.nowUTC()
	st.LastAttemptAt = &start
	st.DurationMS = durationMS(now.Sub(start))
	st.LastError = cleanError(fetchErr)
	st.ErrorCode = "invalid_response"
	st.Status = "error"

	var he *connectors.HTTPError
	isHTTP := errors.As(fetchErr, &he)
	var ae applyError
	var retryAfter time.Duration

	switch {
	case errors.As(fetchErr, &ae):
		st.Status = "error"
		st.ErrorCode = "apply_error"
	case errors.Is(fetchErr, connectors.ErrMissingCredentials):
		st.Status = "needs_credentials"
		st.ErrorCode = "missing_credentials"
		st.LastError = credentialMessage(st)
		st.NextPollAt = nil
		st.ConsecutiveFailures = 0
	case isHTTP && he.IsAuthError():
		st.Status = "auth_error"
		if he.StatusCode == http.StatusForbidden {
			st.ErrorCode = "forbidden"
		} else {
			st.ErrorCode = "unauthorized"
		}
	case isHTTP && he.IsRateLimit():
		st.Status = "rate_limited"
		st.ErrorCode = "rate_limited"
		retryAfter = he.RetryAfter
	case isHTTP && he.StatusCode >= 500:
		st.Status = "backoff"
		st.ErrorCode = "server_error"
		retryAfter = he.RetryAfter
	case isHTTP && he.StatusCode >= 400:
		st.Status = "error"
		st.ErrorCode = "client_error"
	case errors.Is(fetchErr, context.DeadlineExceeded):
		st.Status = "backoff"
		st.ErrorCode = "timeout"
	case errors.Is(fetchErr, context.Canceled):
		st.Status = "error"
		st.ErrorCode = "canceled"
	case isTimeout(fetchErr):
		st.Status = "backoff"
		st.ErrorCode = "timeout"
	case isNetworkError(fetchErr):
		st.Status = "backoff"
		st.ErrorCode = "network"
	}

	if st.Status != "needs_credentials" {
		st.ConsecutiveFailures++
		next := now.Add(backoffDelay(interval, st.ConsecutiveFailures, retryAfter))
		st.NextPollAt = &next
	}
	if err := e.store.SaveSourceState(st, now); err != nil {
		return st, fetchErr
	}
	fresh, ok := e.publishSourceState(st.SourceID, now)
	if !ok {
		fresh = st
	}
	return fresh, fetchErr
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isNetworkError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

func (e *Engine) applyFailure(st intel.SourceState, start time.Time, interval time.Duration, err error) (intel.SourceState, error) {
	return e.recordFailure(st, start, interval, applyError{err: err})
}

func (e *Engine) recordSuccess(st intel.SourceState, start time.Time, interval time.Duration, backfill bool, res connectors.Result) (intel.SourceState, error) {
	now := e.nowUTC()
	var (
		up            store.UpsertResult
		alerts        []intel.Alert
		changed       []intel.Item
		catalogEvents []CatalogEvent
		err           error
	)

	if len(res.KEV) > 0 {
		if err := e.store.ReplaceKEV(res.KEV, now); err != nil {
			return e.applyFailure(st, start, interval, fmt.Errorf("aplicar catálogo KEV: %w", err))
		}
	}
	if len(res.EPSS) > 0 {
		if err := e.store.ReplaceEPSS(res.EPSS, now); err != nil {
			return e.applyFailure(st, start, interval, fmt.Errorf("aplicar catálogo EPSS: %w", err))
		}
	}
	if len(res.Items) > 0 {
		up, err = e.store.UpsertItems(st.SourceID, res.Items, now)
		if err != nil {
			return e.applyFailure(st, start, interval, fmt.Errorf("guardar items: %w", err))
		}
	}
	if len(res.KEV) > 0 || len(res.EPSS) > 0 {
		changed, err = e.store.RecomputeCVEPriorities(now)
		if err != nil {
			return e.applyFailure(st, start, interval, fmt.Errorf("recalcular prioridades CVE: %w", err))
		}
	}
	if len(res.Techniques) > 0 || len(res.Tactics) > 0 {
		if err := e.store.ReplaceAttack(res.Tactics, res.Techniques, now); err != nil {
			return e.applyFailure(st, start, interval, fmt.Errorf("aplicar catálogo ATT&CK: %w", err))
		}
	}
	if !backfill && len(up.New) > 0 {
		alerts, err = e.store.EvaluateRules(up.New, now)
		if err != nil {
			return e.applyFailure(st, start, interval, fmt.Errorf("evaluar reglas: %w", err))
		}
	}

	attackUpdated := len(res.Techniques) > 0 || len(res.Tactics) > 0
	if len(res.KEV) > 0 {
		catalogEvents = append(catalogEvents, CatalogEvent{
			SourceID:     st.SourceID,
			Catalog:      CatalogKEV,
			Version:      firstNonEmpty(res.KEVVersion, res.Cursor),
			Count:        len(res.KEV),
			ChangedItems: len(changed),
		})
	}
	if len(res.EPSS) > 0 {
		catalogEvents = append(catalogEvents, CatalogEvent{
			SourceID:     st.SourceID,
			Catalog:      CatalogEPSS,
			Version:      firstNonEmpty(res.EPSSScoredAt, res.Cursor),
			Count:        len(res.EPSS),
			ChangedItems: len(changed),
		})
	}
	if attackUpdated {
		catalogEvents = append(catalogEvents, CatalogEvent{
			SourceID:     st.SourceID,
			Catalog:      CatalogAttack,
			Version:      res.Cursor,
			Count:        len(res.Techniques),
			TacticsCount: len(res.Tactics),
		})
	}

	st.Status = "ok"
	st.LastError = ""
	st.ErrorCode = ""
	st.ConsecutiveFailures = 0
	st.LastAttemptAt = &start
	st.LastSuccessAt = &now
	st.DurationMS = durationMS(now.Sub(start))
	st.ItemsLastRun = len(res.Items)
	if res.Cursor != "" {
		st.Cursor = res.Cursor
	}
	st.ETag = res.ETag
	st.LastModified = res.LastModified
	st.Note = intel.Truncate(intel.CleanText(res.Note, true), 500)
	if up.NewCount > 0 {
		st.LastItemAt = &now
	}
	nextInterval := interval
	if res.NextInterval > nextInterval {
		nextInterval = res.NextInterval
	}
	next := now.Add(nextInterval)
	st.NextPollAt = &next
	if err := e.store.SaveSourceState(st, now); err != nil {
		return st, fmt.Errorf("guardar estado de %s: %w", st.SourceID, err)
	}
	fresh, ok := e.publishSourceState(st.SourceID, now)
	if !ok {
		fresh = st
	}

	for _, ev := range catalogEvents {
		e.hub.Publish(EventCatalog, ev)
	}
	if up.NewCount > 0 || up.UpdatedCount > 0 {
		items := up.New
		if len(items) > maxEventItems {
			items = items[:maxEventItems]
		}
		if items == nil {
			items = []intel.Item{}
		}
		e.hub.Publish(EventItems, ItemsEvent{
			SourceID:       st.SourceID,
			NewCount:       up.NewCount,
			UpdatedCount:   up.UpdatedCount,
			UnchangedCount: up.UnchangedCount,
			Backfill:       backfill,
			Items:          items,
		})
	}
	if len(alerts) > 0 {
		unread, err := e.store.CountUnreadAlerts()
		if err != nil {
			unread = 0
		}
		e.hub.Publish(EventAlerts, AlertsEvent{
			New:    alerts,
			Count:  len(alerts),
			Unread: unread,
		})
	}
	return fresh, nil
}
