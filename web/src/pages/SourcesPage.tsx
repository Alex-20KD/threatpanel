import { useMemo, useState } from 'react'
import { api, errorMessage } from '../api'
import { Badge, ErrorBanner, Loading, Panel, SourceStatusBadge } from '../components/ui'
import {
  CATEGORY_LABELS,
  FEED_KIND_LABELS,
  formatDateTime,
  formatDurationMs,
  formatInterval,
  formatNumber,
  formatRelative,
  label,
  safeExternalUrl,
} from '../format'
import { useSources } from '../sources'
import type { PruneResult, SourceState } from '../types'

interface Feedback {
  tone: 'ok' | 'err'
  text: string
}

export function SourcesPage() {
  const { sources, loading, refreshing, error, refresh } = useSources()

  const [polling, setPolling] = useState<Record<string, boolean>>({})
  const [feedback, setFeedback] = useState<Record<string, Feedback>>({})
  const [pruning, setPruning] = useState(false)
  const [pruneResult, setPruneResult] = useState<PruneResult | null>(null)
  const [pruneError, setPruneError] = useState<string | null>(null)

  const ordered = useMemo(
    () => [...sources].sort((a, b) => a.sort_order - b.sort_order),
    [sources],
  )

  const counts = useMemo(() => {
    const result = { ok: 0, problems: 0, missing: 0, disabled: 0, pending: 0 }
    for (const src of ordered) {
      if (src.status === 'ok') result.ok += 1
      else if (src.status === 'needs_credentials') result.missing += 1
      else if (src.status === 'disabled') result.disabled += 1
      else if (src.status === 'pending') result.pending += 1
      else result.problems += 1
    }
    return result
  }, [ordered])

  const poll = async (source: SourceState) => {
    const id = source.source_id
    if (polling[id]) return
    setPolling((prev) => ({ ...prev, [id]: true }))
    setFeedback((prev) => {
      const next = { ...prev }
      delete next[id]
      return next
    })
    try {
      const res = await api.pollSource(id)
      setFeedback((prev) => ({
        ...prev,
        [id]: {
          tone: 'ok',
          text:
            res.status === 'queued'
              ? 'Sincronización encolada. El estado se actualizará en vivo cuando termine.'
              : `Estado: ${res.status}`,
        },
      }))
    } catch (err) {
      setFeedback((prev) => ({
        ...prev,
        [id]: { tone: 'err', text: errorMessage(err) },
      }))
    } finally {
      setPolling((prev) => {
        const next = { ...prev }
        delete next[id]
        return next
      })
    }
  }

  const prune = async () => {
    if (pruning) return
    setPruning(true)
    setPruneError(null)
    setPruneResult(null)
    try {
      const res = await api.prune()
      setPruneResult(res)
      refresh(true)
    } catch (err) {
      setPruneError(errorMessage(err))
    } finally {
      setPruning(false)
    }
  }

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Salud de las fuentes</h2>
          <p className="page-desc">
            Estado de sincronización de las 11 fuentes directas: errores, credenciales, intervalos y última actividad.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => refresh(true)} disabled={refreshing}>
            {refreshing ? 'Actualizando…' : 'Actualizar'}
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => refresh(false)} />}
      {loading && ordered.length === 0 && <Loading label="Cargando fuentes…" />}

      {ordered.length > 0 && (
        <div className="summary-line">
          <Badge tone="ok">{counts.ok} operativas</Badge>
          {counts.problems > 0 && <Badge tone="danger">{counts.problems} con problemas</Badge>}
          {counts.missing > 0 && <Badge tone="warn">{counts.missing} sin credenciales</Badge>}
          {counts.pending > 0 && <Badge tone="info">{counts.pending} pendientes</Badge>}
          {counts.disabled > 0 && <Badge tone="neutral">{counts.disabled} deshabilitadas</Badge>}
        </div>
      )}

      <div className="stack">
        {ordered.map((src) => {
          const blockedReason = !src.enabled || src.status === 'disabled'
            ? 'La fuente está deshabilitada en la configuración'
            : src.status === 'needs_credentials' || (src.requires_key && !src.credentials_configured)
              ? 'Falta configurar la credencial de esta fuente'
              : ''
          const blocked = Boolean(polling[src.source_id]) || blockedReason !== ''
          const docsUrl = safeExternalUrl(src.docs_url)
          const fb = feedback[src.source_id]
          return (
            <article key={src.source_id} className={`source-card${src.enabled ? '' : ' is-muted'}`}>
              <header className="source-head">
                <div className="source-title">
                  <h3>{src.name}</h3>
                  <div className="source-tags">
                    <code>{src.source_id}</code>
                    <span className="chip">{label(CATEGORY_LABELS, src.category)}</span>
                    <span className="chip">{label(FEED_KIND_LABELS, src.feed_kind)}</span>
                    {!src.enabled && <span className="chip">Deshabilitada en configuración</span>}
                  </div>
                </div>
                <SourceStatusBadge status={src.status} />
              </header>

              {src.description && <p className="source-desc">{src.description}</p>}

              <dl className="facts-grid">
                <div>
                  <dt>Intervalo</dt>
                  <dd>{formatInterval(src.interval_seconds)}</dd>
                </div>
                <div>
                  <dt>Último éxito</dt>
                  <dd title={formatDateTime(src.last_success_at)}>
                    {src.last_success_at ? formatRelative(src.last_success_at) : '—'}
                  </dd>
                </div>
                <div>
                  <dt>Último intento</dt>
                  <dd title={formatDateTime(src.last_attempt_at)}>
                    {src.last_attempt_at ? formatRelative(src.last_attempt_at) : '—'}
                  </dd>
                </div>
                <div>
                  <dt>Último elemento</dt>
                  <dd title={formatDateTime(src.last_item_at)}>
                    {src.last_item_at ? formatRelative(src.last_item_at) : '—'}
                  </dd>
                </div>
                <div>
                  <dt>Próximo poll</dt>
                  <dd title={formatDateTime(src.next_poll_at)}>
                    {src.next_poll_at ? formatRelative(src.next_poll_at) : '—'}
                  </dd>
                </div>
                <div>
                  <dt>Elementos</dt>
                  <dd>
                    {formatNumber(src.total_items)}{' '}
                    <span className="muted">({formatNumber(src.items_24h)} en 24 h)</span>
                  </dd>
                </div>
                <div>
                  <dt>Última ronda</dt>
                  <dd>{formatNumber(src.items_last_run)} elementos</dd>
                </div>
                <div>
                  <dt>Duración</dt>
                  <dd>{formatDurationMs(src.duration_ms)}</dd>
                </div>
                <div>
                  <dt>Fallos consecutivos</dt>
                  <dd className={src.consecutive_failures > 0 ? 'text-warn' : undefined}>
                    {src.consecutive_failures}
                  </dd>
                </div>
                <div>
                  <dt>Credencial</dt>
                  <dd>
                    {src.requires_key ? (
                      <>
                        {src.credentials_configured ? (
                          <Badge tone="ok">Configurada</Badge>
                        ) : (
                          <Badge tone="warn">Falta</Badge>
                        )}{' '}
                        <code>{src.credential_env || '—'}</code>
                      </>
                    ) : (
                      <span className="muted">No requiere</span>
                    )}
                  </dd>
                </div>
              </dl>

              {src.last_error && (
                <div className="banner banner-error source-error" role="status">
                  {src.error_code && <strong>{src.error_code}: </strong>}
                  {src.last_error}
                </div>
              )}
              {src.note && <p className="source-note">{src.note}</p>}
              {fb && (
                <div
                  className={`banner ${fb.tone === 'ok' ? 'banner-ok' : 'banner-error'}`}
                  role={fb.tone === 'ok' ? 'status' : 'alert'}
                >
                  {fb.text}
                </div>
              )}

              <footer className="source-foot">
                {docsUrl && (
                  <a
                    className="btn btn-ghost btn-xs"
                    href={docsUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    Documentación de la fuente ↗
                  </a>
                )}
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={blocked}
                  title={blockedReason || 'Lanza una sincronización manual de esta fuente'}
                  onClick={() => void poll(src)}
                >
                  {polling[src.source_id] ? 'Encolando…' : 'Sincronizar ahora'}
                </button>
              </footer>
            </article>
          )
        })}
      </div>

      <Panel title="Mantenimiento">
        <div className="maintenance">
          <div>
            <p>
              Ejecuta la poda de retención de inmediato. Elimina elementos más antiguos que la retención configurada y
              limpia payloads crudos caducados; los catálogos, reglas y alertas se conservan. El planificador ya la
              ejecuta cada hora.
            </p>
            {pruneResult && (
              <div className="banner banner-ok" role="status">
                Poda completada: {formatNumber(pruneResult.deleted_items)} elementos eliminados ·{' '}
                {formatNumber(pruneResult.cleared_raw)} payloads crudos limpiados.
              </div>
            )}
            {pruneError && (
              <div className="banner banner-error" role="alert">
                {pruneError}
              </div>
            )}
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => void prune()}
            disabled={pruning}
          >
            {pruning ? 'Ejecutando…' : 'Ejecutar poda ahora'}
          </button>
        </div>
      </Panel>
    </div>
  )
}
