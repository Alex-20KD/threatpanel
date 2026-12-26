import { useState } from 'react'
import { api, errorMessage } from '../api'
import { Badge, EmptyState, ErrorBanner, Loading, Pagination, SeverityBadge } from '../components/ui'
import {
  TYPE_LABELS,
  formatDateTime,
  formatNumber,
  formatRelative,
  label,
  priorityTone,
} from '../format'
import { useFetch } from '../hooks'
import { useLiveActions, useLiveEvents } from '../live'
import { Link } from '../router'
import type { Alert } from '../types'

const PAGE_SIZE = 50

export function AlertsPage() {
  const [filter, setFilter] = useState<'all' | 'unread'>('all')
  const [offset, setOffset] = useState(0)
  const [busy, setBusy] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const { emitLocal } = useLiveActions()

  const { data, loading, refreshing, error, reload } = useFetch(`alerts:${filter}:${offset}`, (signal) =>
    api.alerts({ unread: filter === 'unread', limit: PAGE_SIZE, offset }, signal),
  )

  useLiveEvents(['alerts'], () => reload(true), { debounceMs: 300 })

  const switchFilter = (next: 'all' | 'unread') => {
    if (next === filter) return
    setFilter(next)
    setOffset(0)
    setActionError(null)
  }

  const markRead = async (alert: Alert) => {
    if (busy) return
    setBusy(alert.id)
    setActionError(null)
    try {
      await api.markAlertRead(alert.id)
      const nextUnread = Math.max(0, (data?.unread ?? 1) - 1)
      emitLocal('alerts', { unread: nextUnread })
    } catch (err) {
      setActionError(errorMessage(err))
    } finally {
      setBusy(null)
    }
  }

  const markAll = async () => {
    if (busy) return
    setBusy('all')
    setActionError(null)
    try {
      await api.markAllAlertsRead()
      emitLocal('alerts', { unread: 0 })
      if (offset !== 0) setOffset(0)
    } catch (err) {
      setActionError(errorMessage(err))
    } finally {
      setBusy(null)
    }
  }

  const unread = data?.unread ?? 0

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Alertas internas</h2>
          <p className="page-desc">
            Avisos generados por las reglas de vigilancia al llegar elementos nuevos. Viven solo dentro del panel: no
            hay email, webhooks ni mensajería externa.
          </p>
        </div>
        <div className="page-actions">
          {refreshing && <span className="muted small">Actualizando…</span>}
        </div>
      </div>

      <div className="toolbar">
        <div className="segmented" role="group" aria-label="Filtro de alertas">
          <button
            type="button"
            className={`seg-btn${filter === 'all' ? ' is-active' : ''}`}
            aria-pressed={filter === 'all'}
            onClick={() => switchFilter('all')}
          >
            Todas
          </button>
          <button
            type="button"
            className={`seg-btn${filter === 'unread' ? ' is-active' : ''}`}
            aria-pressed={filter === 'unread'}
            onClick={() => switchFilter('unread')}
          >
            Sin leer{data ? ` (${formatNumber(unread)})` : ''}
          </button>
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          disabled={busy !== null || unread === 0}
          onClick={() => void markAll()}
        >
          {busy === 'all' ? 'Marcando…' : 'Marcar todas como leídas'}
        </button>
      </div>

      {actionError && (
        <div className="banner banner-error" role="alert">
          {actionError}
        </div>
      )}
      {error && <ErrorBanner message={error} onRetry={() => reload(false)} />}
      {!data && loading && <Loading label="Cargando alertas…" />}

      {data && (
        <>
          {data.items.length === 0 ? (
            <EmptyState
              title={filter === 'unread' ? 'No hay alertas sin leer' : 'Todavía no hay alertas'}
            >
              {filter === 'unread' ? (
                <p>
                  Has leído todas las alertas. Puedes ver el histórico en <button type="button" className="link-btn" onClick={() => switchFilter('all')}>Todas</button>.
                </p>
              ) : (
                <p>
                  Las alertas aparecen cuando un elemento nuevo cumple una regla de vigilancia. Crea o ajusta reglas
                  en <Link to="/rules">Reglas</Link> y revisa el flujo en <Link to="/stream">Flujo de amenazas</Link>.
                </p>
              )}
            </EmptyState>
          ) : (
            <div className="stack">
              {data.items.map((alert) => {
                const isUnread = !alert.read_at
                return (
                  <article key={alert.id} className={`alert-card${isUnread ? ' is-unread' : ''}`}>
                    <span className="alert-state" aria-hidden="true" />
                    <div className="alert-main">
                      <div className="alert-top">
                        <span className="alert-rule">{alert.rule_name || 'Regla'}</span>
                        <SeverityBadge severity={alert.severity} />
                        <span
                          className={`priority-inline tone-${priorityTone(alert.priority)}`}
                          title={`Prioridad ${alert.priority}/100`}
                        >
                          {alert.priority}
                        </span>
                        <Badge tone={isUnread ? 'warn' : 'neutral'}>{isUnread ? 'Sin leer' : 'Leída'}</Badge>
                      </div>
                      <h3 className="alert-title">
                        <Link to={`/items/${encodeURIComponent(alert.item_id)}`}>
                          {alert.item_title || '(elemento sin título)'}
                        </Link>
                      </h3>
                      <p className="alert-meta">
                        {alert.source_name || alert.source_id} · {label(TYPE_LABELS, alert.item_type)} ·{' '}
                        <span title={formatDateTime(alert.created_at)}>{formatDateTime(alert.created_at)}</span>{' '}
                        <span className="muted">({formatRelative(alert.created_at)})</span>
                        {alert.read_at && (
                          <>
                            {' '}
                            · Leída {formatDateTime(alert.read_at)}
                          </>
                        )}
                      </p>
                      <div className="alert-actions">
                        <Link className="btn btn-ghost btn-xs" to={`/items/${encodeURIComponent(alert.item_id)}`}>
                          Ver elemento
                        </Link>
                        {isUnread && (
                          <button
                            type="button"
                            className="btn btn-primary btn-xs"
                            disabled={busy !== null}
                            onClick={() => void markRead(alert)}
                          >
                            {busy === alert.id ? 'Marcando…' : 'Marcar leída'}
                          </button>
                        )}
                      </div>
                    </div>
                  </article>
                )
              })}
            </div>
          )}

          <Pagination total={data.total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
        </>
      )}
    </div>
  )
}
