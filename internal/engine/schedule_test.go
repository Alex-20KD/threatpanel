package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-20KD/threatpanel/internal/connectors"
	"github.com/Alex-20KD/threatpanel/internal/intel"
	"github.com/Alex-20KD/threatpanel/internal/store"
)

func TestTriggerBeforeStartAndErrors(t *testing.T) {
	env := newEnv(t) // sin credenciales: las fuentes con clave están en needs_credentials

	if err := env.eng.Trigger(SourceOTX); !errors.Is(err, connectors.ErrMissingCredentials) {
		t.Fatalf("Trigger sin credenciales: %v", err)
	}
	if err := env.eng.Trigger(SourceCISAKEV); !errors.Is(err, ErrNotStarted) {
		t.Fatalf("Trigger antes de Start: %v", err)
	}
	if err := env.eng.Trigger("desconocida"); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("Trigger desconocida: %v", err)
	}
	if env.fake(SourceOTX).Calls() != 0 || env.fake(SourceCISAKEV).Calls() != 0 {
		t.Fatal("Trigger rechazado no debe consultar conectores")
	}

	// PollOnce es síncrono y funciona antes de Start.
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		return connectors.Result{Cursor: "pre-start"}, nil
	})
	st, err := env.eng.PollOnce(context.Background(), SourceCISAKEV, false)
	if err != nil || st.Status != "ok" || st.Cursor != "pre-start" {
		t.Fatalf("PollOnce antes de Start: st=%+v err=%v", st, err)
	}

	// Fuente deshabilitada.
	env.cfg.Sources.PhishStats.Enabled = boolPtr(false)
	env.newEngine(nil)
	if err := env.eng.Trigger(SourcePhishStats); !errors.Is(err, ErrSourceDisabled) {
		t.Fatalf("Trigger deshabilitada: %v", err)
	}
	if _, err := env.eng.PollOnce(context.Background(), SourcePhishStats, false); !errors.Is(err, ErrSourceDisabled) {
		t.Fatalf("PollOnce deshabilitada: %v", err)
	}

	// Tras Stop (sin haber hecho Start) todo disparo se rechaza.
	env2 := newEnv(t)
	env2.eng.Stop()
	if err := env2.eng.Trigger(SourceCISAKEV); !errors.Is(err, ErrStopped) {
		t.Fatalf("Trigger tras Stop: %v", err)
	}
	if _, err := env2.eng.PollOnce(context.Background(), SourceCISAKEV, false); !errors.Is(err, ErrStopped) {
		t.Fatalf("PollOnce tras Stop: %v", err)
	}
	if err := env2.eng.Start(); !errors.Is(err, ErrStopped) {
		t.Fatalf("Start tras Stop: %v", err)
	}
}

func TestTriggerManualAndAlreadyRunning(t *testing.T) {
	env := newEnv(t)
	env.setAllCreds(true)
	disableAllExcept(&env.cfg, SourceCISAKEV)
	eng := env.newEngine(func(o *Options) { o.ScheduleInterval = time.Hour })

	// Empujar el próximo poll programado al futuro para que el scheduler no
	// compita con el Trigger manual.
	st := env.state(SourceCISAKEV)
	future := fixedNow.Add(time.Hour)
	st.NextPollAt = &future
	if err := env.st.SaveSourceState(st, fixedNow); err != nil {
		t.Fatalf("guardar estado: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		once.Do(func() { close(started) })
		select {
		case <-release:
			return connectors.Result{Cursor: "manual-ok"}, nil
		case <-ctx.Done():
			return connectors.Result{}, ctx.Err()
		}
	})

	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	if err := eng.Trigger(SourceCISAKEV); err != nil {
		t.Fatalf("Trigger manual: %v", err)
	}
	waitChan(t, started, time.Second, "inicio del Trigger")
	if err := eng.Trigger(SourceCISAKEV); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("segundo Trigger: %v", err)
	}
	if _, err := eng.PollOnce(context.Background(), SourceCISAKEV, false); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("PollOnce durante Trigger: %v", err)
	}
	if got := env.fake(SourceCISAKEV).Calls(); got != 1 {
		t.Fatalf("llamadas durante Trigger en curso=%d", got)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("Start idempotente: %v", err)
	}

	close(release)
	waitFor(t, 2*time.Second, "fin del Trigger manual", func() bool {
		s := env.state(SourceCISAKEV)
		return s.Status == "ok" && s.Cursor == "manual-ok" && s.LastSuccessAt != nil && s.LastSuccessAt.Equal(fixedNow)
	})
	if got := env.fake(SourceCISAKEV).Calls(); got != 1 {
		t.Fatalf("llamadas tras Trigger manual=%d", got)
	}

	eng.Stop()
	if err := eng.Trigger(SourceCISAKEV); !errors.Is(err, ErrStopped) {
		t.Fatalf("Trigger tras Stop: %v", err)
	}
	if _, err := eng.PollOnce(context.Background(), SourceCISAKEV, false); !errors.Is(err, ErrStopped) {
		t.Fatalf("PollOnce tras Stop: %v", err)
	}
	if err := eng.Start(); !errors.Is(err, ErrStopped) {
		t.Fatalf("Start tras Stop: %v", err)
	}
}

func TestStopCancelsInFlightPoll(t *testing.T) {
	env := newEnv(t)
	disableAllExcept(&env.cfg, SourceCISAKEV)
	eng := env.newEngine(nil)

	started := make(chan struct{})
	ctxDone := make(chan struct{})
	var startOnce, doneOnce sync.Once
	env.setFetch(SourceCISAKEV, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
		startOnce.Do(func() { close(started) })
		<-ctx.Done()
		doneOnce.Do(func() { close(ctxDone) })
		return connectors.Result{}, ctx.Err()
	})
	ch, cancel := eng.Hub().Subscribe(8)
	defer cancel()

	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitChan(t, started, time.Second, "inicio del poll programado")
	expectNoEvent(t, ch, 20*time.Millisecond)
	eng.Stop()

	select {
	case <-ctxDone:
	default:
		t.Fatal("el fetch no observó la cancelación de Stop")
	}
	persisted := env.state(SourceCISAKEV)
	if persisted.Status != "pending" || persisted.ConsecutiveFailures != 0 || persisted.LastError != "" ||
		persisted.ErrorCode != "" || persisted.LastAttemptAt != nil || persisted.LastSuccessAt != nil {
		t.Fatalf("Stop no debe registrar fallo: %+v", persisted)
	}
	if persisted.NextPollAt == nil || !persisted.NextPollAt.Equal(fixedNow) {
		t.Fatalf("NextPollAt tras Stop=%v", persisted.NextPollAt)
	}
	if _, ok := <-ch; ok {
		t.Fatal("el hub debería estar cerrado tras Stop")
	}
	eng.Stop() // idempotente
	if err := eng.Trigger(SourceCISAKEV); !errors.Is(err, ErrStopped) {
		t.Fatalf("Trigger tras Stop: %v", err)
	}
	if _, err := eng.PollOnce(context.Background(), SourceCISAKEV, false); !errors.Is(err, ErrStopped) {
		t.Fatalf("PollOnce tras Stop: %v", err)
	}
	if err := eng.Start(); !errors.Is(err, ErrStopped) {
		t.Fatalf("Start tras Stop: %v", err)
	}
	if got := env.fake(SourceCISAKEV).Calls(); got != 1 {
		t.Fatalf("llamadas al conector=%d", got)
	}
}

func TestSchedulerDispatchesDue(t *testing.T) {
	env := newEnv(t)
	env.setAllCreds(true)
	for _, id := range allSourceIDs {
		id := id
		env.setFetch(id, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
			n := env.fake(id).Calls()
			return connectors.Result{Cursor: fmt.Sprintf("%s-%d", id, n)}, nil
		})
	}
	eng := env.newEngine(func(o *Options) {
		o.ScheduleInterval = 2 * time.Millisecond
		o.MaxConcurrent = 4
	})
	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	wantInterval := map[string]time.Duration{
		SourceCISAKEV:        5 * time.Minute,
		SourceNVD:            5 * time.Minute,
		SourceMITREAttack:    24 * time.Hour,
		SourceEPSS:           24 * time.Hour,
		SourceOTX:            2 * time.Minute,
		SourceThreatFox:      5 * time.Minute,
		SourceURLhaus:        5 * time.Minute,
		SourceMalwareBazaar:  5 * time.Minute,
		SourcePhishStats:     90 * time.Minute,
		SourceRansomwareLive: 30 * time.Minute,
		SourceCISAAdvisories: 15 * time.Minute,
	}

	waitFor(t, 3*time.Second, "las once fuentes sondeadas una vez", func() bool {
		list, err := eng.Sources()
		if err != nil || len(list) != len(allSourceIDs) {
			return false
		}
		for _, st := range list {
			if st.Status != "ok" || st.Cursor != st.SourceID+"-1" {
				return false
			}
			if st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(fixedNow) {
				return false
			}
			if st.LastAttemptAt == nil || !st.LastAttemptAt.Equal(fixedNow) {
				return false
			}
			wantNext := fixedNow.Add(wantInterval[st.SourceID])
			if st.NextPollAt == nil || !st.NextPollAt.Equal(wantNext) {
				return false
			}
		}
		return true
	})
	for _, id := range allSourceIDs {
		if got := env.fake(id).Calls(); got != 1 {
			t.Fatalf("%s: calls=%d tras el primer ciclo", id, got)
		}
	}
	stats := env.stats()
	if stats.SourcesTotal != 11 || stats.SourcesOK != 11 || stats.SourcesPending != 0 ||
		stats.SourcesError != 0 || stats.SourcesNeedsCredentials != 0 || stats.SourcesDisabled != 0 {
		t.Fatalf("stats tras el primer ciclo: %+v", stats)
	}

	// Avanzar 5 minutos: vencen las fuentes con NextPollAt <= t0+5m.
	env.clock.Advance(5 * time.Minute)
	t1 := fixedNow.Add(5 * time.Minute)
	dueAt5 := []string{SourceCISAKEV, SourceNVD, SourceOTX, SourceThreatFox, SourceURLhaus, SourceMalwareBazaar}
	notDueAt5 := []string{SourceMITREAttack, SourceEPSS, SourcePhishStats, SourceRansomwareLive, SourceCISAAdvisories}
	waitFor(t, 3*time.Second, "fuentes vencidas a los 5m", func() bool {
		for _, id := range dueAt5 {
			st := env.state(id)
			wantNext := t1.Add(wantInterval[id])
			if st.Cursor != id+"-2" || st.Status != "ok" || st.NextPollAt == nil || !st.NextPollAt.Equal(wantNext) {
				return false
			}
			if st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(t1) {
				return false
			}
		}
		return true
	})
	time.Sleep(20 * time.Millisecond)
	for _, id := range notDueAt5 {
		if got := env.fake(id).Calls(); got != 1 {
			t.Fatalf("%s no debería repetirse a los 5m: calls=%d", id, got)
		}
	}

	// Avanzar 10 minutos más (t0+15m): se repiten las vencidas y advisors.
	env.clock.Advance(10 * time.Minute)
	t2 := fixedNow.Add(15 * time.Minute)
	waitFor(t, 3*time.Second, "fuentes vencidas a los 15m", func() bool {
		for _, id := range dueAt5 {
			st := env.state(id)
			wantCursor := id + "-3"
			wantNext := t2.Add(wantInterval[id])
			if st.Cursor != wantCursor || st.Status != "ok" || st.NextPollAt == nil || !st.NextPollAt.Equal(wantNext) {
				return false
			}
			if st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(t2) {
				return false
			}
		}
		st := env.state(SourceCISAAdvisories)
		if st.Cursor != SourceCISAAdvisories+"-2" || st.Status != "ok" ||
			st.NextPollAt == nil || !st.NextPollAt.Equal(t2.Add(wantInterval[SourceCISAAdvisories])) {
			return false
		}
		return true
	})
	time.Sleep(20 * time.Millisecond)
	for _, id := range []string{SourceMITREAttack, SourceEPSS, SourcePhishStats, SourceRansomwareLive} {
		if got := env.fake(id).Calls(); got != 1 {
			t.Fatalf("%s no debería repetirse a los 15m: calls=%d", id, got)
		}
	}
}

func TestSchedulerMaxConcurrent(t *testing.T) {
	env := newEnv(t)
	env.setAllCreds(true)
	release := make(chan struct{})
	var inFlight, maxInFlight, startedCount atomic.Int32
	for _, id := range allSourceIDs {
		id := id
		env.setFetch(id, func(ctx context.Context, req connectors.Request) (connectors.Result, error) {
			cur := inFlight.Add(1)
			for {
				max := maxInFlight.Load()
				if cur <= max || maxInFlight.CompareAndSwap(max, cur) {
					break
				}
			}
			startedCount.Add(1)
			defer inFlight.Add(-1)
			select {
			case <-release:
				return connectors.Result{Cursor: id + "-done"}, nil
			case <-ctx.Done():
				return connectors.Result{}, ctx.Err()
			}
		})
	}
	eng := env.newEngine(func(o *Options) {
		o.ScheduleInterval = 2 * time.Millisecond
		o.MaxConcurrent = 2
	})
	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	waitFor(t, 2*time.Second, "dos polls concurrentes", func() bool {
		return startedCount.Load() == 2
	})
	time.Sleep(40 * time.Millisecond) // deja pasar varios ticks del scheduler
	if got := startedCount.Load(); got != 2 {
		t.Fatalf("se lanzaron %d polls con MaxConcurrent=2", got)
	}
	if got := maxInFlight.Load(); got != 2 {
		t.Fatalf("maxInFlight=%d, se esperaba 2", got)
	}

	close(release)
	waitFor(t, 3*time.Second, "las once fuentes completan", func() bool {
		for _, id := range allSourceIDs {
			st := env.state(id)
			if st.Status != "ok" || st.Cursor != id+"-done" {
				return false
			}
			if got := env.fake(id).Calls(); got != 1 {
				return false
			}
		}
		return true
	})
	if got := maxInFlight.Load(); got > 2 {
		t.Fatalf("se excedió MaxConcurrent: %d", got)
	}
	if got := startedCount.Load(); got != 11 {
		t.Fatalf("startedCount=%d, se esperaban 11", got)
	}
	if got := inFlight.Load(); got != 0 {
		t.Fatalf("inFlight final=%d", got)
	}
}

func TestPruneNow(t *testing.T) {
	env := newEnvWithStoreOpts(t, store.Options{RetentionDays: 2, RawRetentionDays: 1})

	oldItem := phishingItem("old", "Viejo", fixedNow.Add(-80*time.Hour))
	rawExpired := phishingItem("raw-old", "Raw vencido", fixedNow.Add(-40*time.Hour))
	rawExpired.Raw = map[string]any{"raw": "viejo"}
	fresh := phishingItem("fresh", "Reciente", fixedNow.Add(-2*time.Hour))
	fresh.Raw = map[string]any{"raw": "nuevo"}
	if _, err := env.st.UpsertItems(SourcePhishStats, []intel.Item{oldItem}, fixedNow.Add(-72*time.Hour)); err != nil {
		t.Fatalf("insertar item viejo: %v", err)
	}
	if _, err := env.st.UpsertItems(SourcePhishStats, []intel.Item{rawExpired}, fixedNow.Add(-36*time.Hour)); err != nil {
		t.Fatalf("insertar item con raw vencido: %v", err)
	}
	if _, err := env.st.UpsertItems(SourcePhishStats, []intel.Item{fresh}, fixedNow.Add(-1*time.Hour)); err != nil {
		t.Fatalf("insertar item reciente: %v", err)
	}
	if s := env.stats(); s.ItemsTotal != 3 {
		t.Fatalf("ItemsTotal inicial=%d", s.ItemsTotal)
	}
	var rawBefore int
	if err := env.st.DB().QueryRow(`SELECT COUNT(*) FROM items WHERE raw_payload IS NOT NULL`).Scan(&rawBefore); err != nil || rawBefore != 2 {
		t.Fatalf("raw_payload iniciales=%d err=%v", rawBefore, err)
	}

	ch, cancel := env.eng.Hub().Subscribe(8)
	defer cancel()
	res, err := env.eng.PruneNow()
	if err != nil {
		t.Fatalf("PruneNow: %v", err)
	}
	if res.DeletedItems != 1 || res.ClearedRaw != 1 {
		t.Fatalf("PruneNow=%+v, se esperaba 1 item y 1 raw", res)
	}
	ev := eventPrune(t, expectEvent(t, ch, time.Second))
	if ev.DeletedItems != 1 || ev.ClearedRaw != 1 {
		t.Fatalf("evento prune inesperado: %+v", ev)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)
	if s := env.stats(); s.ItemsTotal != 2 {
		t.Fatalf("ItemsTotal tras poda=%d", s.ItemsTotal)
	}
	var rawAfter int
	if err := env.st.DB().QueryRow(`SELECT COUNT(*) FROM items WHERE raw_payload IS NOT NULL`).Scan(&rawAfter); err != nil || rawAfter != 1 {
		t.Fatalf("raw_payload tras poda=%d err=%v", rawAfter, err)
	}

	res, err = env.eng.PruneNow()
	if err != nil || res.DeletedItems != 0 || res.ClearedRaw != 0 {
		t.Fatalf("segunda poda=%+v err=%v", res, err)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)
}

func TestSchedulerPruneEvents(t *testing.T) {
	env := newEnvWithStoreOpts(t, store.Options{RetentionDays: 2, RawRetentionDays: 0})
	disableAllExcept(&env.cfg)
	eng := env.newEngine(func(o *Options) {
		o.PruneInterval = 30 * time.Second
		o.ScheduleInterval = 2 * time.Millisecond
	})

	old := phishingItem("old-sched", "Viejo", fixedNow.Add(-80*time.Hour))
	if _, err := env.st.UpsertItems(SourcePhishStats, []intel.Item{old}, fixedNow.Add(-72*time.Hour)); err != nil {
		t.Fatalf("insertar item viejo: %v", err)
	}
	if s := env.stats(); s.ItemsTotal != 1 {
		t.Fatalf("ItemsTotal previo=%d", s.ItemsTotal)
	}
	ch, cancel := eng.Hub().Subscribe(16)
	defer cancel()
	if err := eng.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	ev := eventPrune(t, expectEvent(t, ch, time.Second))
	if ev.DeletedItems != 1 || ev.ClearedRaw != 0 {
		t.Fatalf("poda inicial inesperada: %+v", ev)
	}
	if s := env.stats(); s.ItemsTotal != 0 {
		t.Fatalf("ItemsTotal tras poda inicial=%d", s.ItemsTotal)
	}
	expectNoEvent(t, ch, 20*time.Millisecond)

	// Un item viejo nuevo no se poda hasta que avance el reloj (intervalo de poda).
	old2 := phishingItem("old-sched-2", "Viejo 2", fixedNow.Add(-80*time.Hour))
	if _, err := env.st.UpsertItems(SourcePhishStats, []intel.Item{old2}, fixedNow.Add(-72*time.Hour)); err != nil {
		t.Fatalf("insertar segundo item viejo: %v", err)
	}
	time.Sleep(25 * time.Millisecond) // varios ticks con el reloj quieto
	if s := env.stats(); s.ItemsTotal != 1 {
		t.Fatalf("se podó antes de tiempo: ItemsTotal=%d", s.ItemsTotal)
	}

	env.clock.Advance(31 * time.Second)
	ev = eventPrune(t, expectEvent(t, ch, time.Second))
	if ev.DeletedItems != 1 || ev.ClearedRaw != 0 {
		t.Fatalf("poda periódica inesperada: %+v", ev)
	}
	waitFor(t, time.Second, "ItemsTotal a cero", func() bool { return env.stats().ItemsTotal == 0 })
	if s := env.stats(); s.SourcesDisabled != 11 {
		t.Fatalf("fuentes deshabilitadas=%d, se esperaban 11", s.SourcesDisabled)
	}
}

func TestBackoffDelay(t *testing.T) {
	cases := []struct {
		name       string
		interval   time.Duration
		failures   int
		retryAfter time.Duration
		want       time.Duration
	}{
		{"primer fallo", 5 * time.Minute, 1, 0, 5 * time.Minute},
		{"cero fallos", 5 * time.Minute, 0, 0, 5 * time.Minute},
		{"fallos negativos", 5 * time.Minute, -3, 0, 5 * time.Minute},
		{"segundo", 5 * time.Minute, 2, 0, 10 * time.Minute},
		{"tercero", 5 * time.Minute, 3, 0, 20 * time.Minute},
		{"cuarto", 5 * time.Minute, 4, 0, 30 * time.Minute},
		{"tope 30m", 5 * time.Minute, 8, 0, 30 * time.Minute},
		{"base 1m", time.Minute, 4, 0, 8 * time.Minute},
		{"retry-after mayor", 5 * time.Minute, 1, 37 * time.Minute, 37 * time.Minute},
		{"retry-after menor", 5 * time.Minute, 3, 2 * time.Minute, 20 * time.Minute},
		{"retry-after supera tope", 5 * time.Minute, 8, 90 * time.Minute, 90 * time.Minute},
		{"intervalo cero", 0, 1, 0, time.Minute},
		{"intervalo cero con fallos", 0, 2, 0, 2 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := backoffDelay(tc.interval, tc.failures, tc.retryAfter); got != tc.want {
				t.Fatalf("backoffDelay(%s, %d, %s)=%s, se esperaba %s",
					tc.interval, tc.failures, tc.retryAfter, got, tc.want)
			}
		})
	}
}
