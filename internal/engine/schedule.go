package engine

import (
	"time"

	"github.com/Alex-20KD/threatpanel/internal/store"
)

// scheduler periodically dispatches due sources and runs retention pruning.
func (e *Engine) scheduler() {
	defer e.wg.Done()
	now := e.nowUTC()
	nextPrune := now
	e.schedulerTick(now, &nextPrune)

	ticker := time.NewTicker(e.scheduleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			e.schedulerTick(e.nowUTC(), &nextPrune)
		}
	}
}

func (e *Engine) schedulerTick(now time.Time, nextPrune *time.Time) {
	if !now.Before(*nextPrune) {
		_, _ = e.pruneAt(now)
		*nextPrune = now.Add(e.pruneInterval)
	}
	e.dispatchDue(now)
}

func (e *Engine) pruneAt(now time.Time) (store.PruneResult, error) {
	res, err := e.store.Prune(now)
	if err != nil {
		return res, err
	}
	if res.DeletedItems > 0 || res.ClearedRaw > 0 {
		e.hub.Publish(EventPrune, res)
	}
	return res, nil
}

type launchResult int

const (
	launchOK launchResult = iota
	launchAlreadyRunning
	launchCapacity
	launchStopped
)

func (e *Engine) dispatchDue(now time.Time) {
	states, err := e.store.ListSourceStates(now)
	if err != nil {
		return
	}
	for _, st := range states {
		if !st.Enabled || st.Status == "disabled" || st.Status == "needs_credentials" {
			continue
		}
		if st.NextPollAt != nil && st.NextPollAt.After(now) {
			continue
		}
		switch e.launchScheduled(st.SourceID) {
		case launchAlreadyRunning:
			continue
		case launchCapacity, launchStopped:
			return
		}
	}
}

func (e *Engine) launchScheduled(id string) launchResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopped || e.ctx == nil || e.ctx.Err() != nil {
		return launchStopped
	}
	if e.running[id] {
		return launchAlreadyRunning
	}
	if len(e.running) >= e.maxConcurrent {
		return launchCapacity
	}
	e.running[id] = true
	e.wg.Add(1)
	parent := e.ctx
	go func() {
		defer e.release(id)
		_, _ = e.doPoll(parent, id, false)
	}()
	return launchOK
}
