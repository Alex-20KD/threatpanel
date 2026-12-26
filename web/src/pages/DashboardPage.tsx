import { api } from '../api'
import { EmptyState, ErrorBanner, ItemCard, Loading, Panel, SourceStatusBadge } from '../components/ui'
import {
  SEVERITY_LABELS,
  TRIAGE_LABELS,
  formatDateTime,
  formatInterval,
  formatNumber,
  formatRelative,
} from '../format'
import { useFetch } from '../hooks'
import { useLiveEvents } from '../live'
import { Link } from '../router'
import { useSources } from '../sources'
import type { ItemPage, Stats } from '../types'

interface DashboardData {
  stats: Stats
  top: ItemPage
}

function DistBars({
  counts,
  order,
  labels,
  emptyText,
}: {
  counts: Record<string, number>
  order: string[]
  labels: Record<string, string>
  emptyText: string
}) {
  const values = order.map((key) => counts[key] ?? 0)
  const total = values.reduce((acc, value) => acc + value, 0)
  if (total === 0) return <p className="muted small">{emptyText}</p>
  const max = Math.max(1, ...values)
  return (
    <div className="bars">
      {order.map((key, index) => (
        <div className="bar-row" key={key}>
          <span className="bar-label">{labels[key] ?? key}</span>
          <div className="bar-track">
            <div
              className={`bar-fill bar-${key}`}
              style={{ width: `${values[index] > 0 ? Math.max(4, (values[index] / max) * 100) : 0}%` }}
            />
          </div>
          <span className="bar-value">{formatNumber(values[index])}</span>
        </div>
      ))}
    </div>
  )
}

export function DashboardPage() {
  const { data, loading, refreshing, error, reload } = useFetch<DashboardData>('dashboard', async (signal) => {
    const [stats, top] = await Promise.all([
      api.stats(signal),
      api.items({ sort: 'priority', limit: 8 }, signal),
    ])
    return { stats, top }
  })
  const { sources } = useSources()

  useLiveEvents(['source', 'items', 'alerts', 'catalog', 'prune'], () => reload(true), { debounceMs: 600 })

  const stats = data?.stats
  const top = data?.top

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Resumen operativo</h2>
          <p className="page-desc">Estado de las fuentes, catálogos y elementos priorizados para revisión.</p>
        </div>
        <div className="page-actions">
          {stats && <span className="muted small">Actualizado {formatDateTime(stats.generated_at)}</span>}
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => reload(true)}
            disabled={refreshing}
          >
            {refreshing ? 'Actualizando…' : 'Actualizar'}
          </button>
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => reload(false)} />}
      {!stats && loading && <Loading label="Cargando resumen…" />}

      {stats && top && (
        <>
          <div className="stat-grid">
            <article className="stat-card">
              <span className="stat-label">Elementos en el flujo</span>
              <strong className="stat-value">{formatNumber(stats.items_total)}</strong>
              <span className="stat-foot">
                +{formatNumber(stats.items_24h)} en 24 h · +{formatNumber(stats.items_7d)} en 7 días
              </span>
            </article>
            <article className={`stat-card${stats.alerts_unread > 0 ? ' stat-warn' : ''}`}>
              <span className="stat-label">Alertas sin leer</span>
              <strong className="stat-value">{formatNumber(stats.alerts_unread)}</strong>
              <span className="stat-foot">
                de {formatNumber(stats.alerts_total)} alertas ·{' '}
                <Link to="/alerts">ver alertas</Link>
              </span>
            </article>
            <article
              className={`stat-card${
                stats.sources_error + stats.sources_needs_credentials > 0 ? ' stat-warn' : ' stat-ok'
              }`}
            >
              <span className="stat-label">Fuentes operativas</span>
              <strong className="stat-value">
                {stats.sources_ok}
                <span className="stat-value-sub">/{stats.sources_total}</span>
              </strong>
              <span className="stat-foot">
                {stats.sources_error} con error · {stats.sources_needs_credentials} sin credenciales ·{' '}
                {stats.sources_pending} pendientes · {stats.sources_disabled} deshabilitadas
              </span>
            </article>
            <article className="stat-card">
              <span className="stat-label">Catálogos</span>
              <div className="stat-catalog">
                <span>
                  KEV <strong>{formatNumber(stats.kev_count)}</strong>
                </span>
                <span>
                  EPSS <strong>{formatNumber(stats.epss_count)}</strong>
                </span>
                <span>
                  ATT&amp;CK{' '}
                  <strong>
                    {formatNumber(stats.techniques_count)} téc. / {formatNumber(stats.tactics_count)} táct.
                  </strong>
                </span>
              </div>
            </article>
            <article className="stat-card">
              <span className="stat-label">Reglas y último elemento</span>
              <strong className="stat-value">{formatNumber(stats.rules_total)}</strong>
              <span className="stat-foot">
                reglas de vigilancia · <Link to="/rules">gestionar</Link>
                <br />
                Último elemento:{' '}
                {stats.last_item_at ? (
                  <span title={formatDateTime(stats.last_item_at)}>{formatRelative(stats.last_item_at)}</span>
                ) : (
                  'sin datos todavía'
                )}
              </span>
            </article>
          </div>

          <div className="dash-grid">
            <div className="stack">
              <Panel
                title="Radar priorizado"
                action={<Link to="/stream">Ver todo el flujo →</Link>}
              >
                {top.items.length === 0 ? (
                  <EmptyState title="Todavía no hay elementos en el flujo">
                    <p>
                      Las fuentes se sincronizan en segundo plano según su intervalo. Revisa su estado y
                      credenciales en <Link to="/sources">Fuentes</Link>.
                    </p>
                  </EmptyState>
                ) : (
                  <div className="items-list">
                    {top.items.map((item) => (
                      <ItemCard key={item.id} item={item} showSummary={false} />
                    ))}
                  </div>
                )}
              </Panel>
            </div>

            <div className="stack">
              <Panel
                title="Salud de fuentes"
                action={<Link to="/sources">Gestionar →</Link>}
              >
                <ul className="source-mini-list">
                  {sources.map((src) => (
                    <li key={src.source_id}>
                      <Link className="source-mini" to="/sources">
                        <span className="source-mini-main">
                          <span className="source-mini-name">{src.name}</span>
                          <span className="source-mini-meta">
                            cada {formatInterval(src.interval_seconds)} · {formatNumber(src.total_items)} elem.
                          </span>
                        </span>
                        <SourceStatusBadge status={src.status} />
                      </Link>
                    </li>
                  ))}
                </ul>
              </Panel>

              <Panel title="Severidad (24 h)">
                <DistBars
                  counts={stats.by_severity}
                  order={['critical', 'high', 'medium', 'low', 'info']}
                  labels={SEVERITY_LABELS}
                  emptyText="Sin elementos publicados en las últimas 24 horas."
                />
              </Panel>

              <Panel title="Triage (elementos retenidos)">
                <DistBars
                  counts={stats.triage}
                  order={['new', 'reviewing', 'relevant', 'dismissed']}
                  labels={TRIAGE_LABELS}
                  emptyText="Sin elementos que mostrar."
                />
              </Panel>
            </div>
          </div>
        </>
      )}

      {!stats && !loading && error && (
        <EmptyState title="No se pudo cargar el resumen">
          <p>
            Comprueba que el servidor siga disponible y pulsa <em>Reintentar</em>.
          </p>
        </EmptyState>
      )}

    </div>
  )
}
