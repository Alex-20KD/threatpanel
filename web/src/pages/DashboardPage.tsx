import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { api } from '../api'
import { GeoGlobe } from '../components/GeoGlobe'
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
import { useLiveEvents, useLiveMeta, type LiveStatus } from '../live'
import { Link } from '../router'
import { useSources } from '../sources'
import type { GeoCountry, GeoSummary, ItemPage, SourceState, Stats } from '../types'

interface DashboardData {
  stats: Stats
  top: ItemPage
  geo: GeoSummary
}

const CLOCKS = [
  { label: 'MADRID', timeZone: 'Europe/Madrid' },
  { label: 'CIUDAD DE MÉXICO', timeZone: 'America/Mexico_City' },
  { label: 'NUEVA YORK', timeZone: 'America/New_York' },
  { label: 'SÃO PAULO', timeZone: 'America/Sao_Paulo' },
  { label: 'LONDRES', timeZone: 'Europe/London' },
  { label: 'DUBÁI', timeZone: 'Asia/Dubai' },
] as const

const CLOCK_FORMATTERS = CLOCKS.map((clock) => ({
  ...clock,
  formatter: new Intl.DateTimeFormat('es-ES', {
    timeZone: clock.timeZone,
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }),
}))

// ClockStrip aísla el tick de cada segundo para no re-renderizar el resto del
// panel mientras cambian los relojes.
function ClockStrip() {
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000)
    return () => window.clearInterval(id)
  }, [])
  return (
    <div className="clock-strip" aria-label="Relojes por zona horaria">
      {CLOCK_FORMATTERS.map(({ label, formatter }) => (
        <span className="clock-item" key={label}>
          <span className="clock-city">{label}</span>{' '}
          <span className="clock-time">{formatter.format(now)}</span>
        </span>
      ))}
    </div>
  )
}

const LIVE_TEXT: Record<LiveStatus, string> = {
  connected: 'LIVE',
  connecting: 'CONECTANDO',
  reconnecting: 'RECONECTANDO',
}

type KpiTone = 'default' | 'ok' | 'warn' | 'danger'

interface KpiMeterSegment {
  className: string
  pct: number
}

interface KpiCard {
  id: string
  label: string
  value: string
  foot: ReactNode
  tone?: KpiTone
  unavailable?: boolean
  meter?: KpiMeterSegment[]
}

interface SourceKpiValue {
  value: string
  foot: ReactNode
  unavailable: boolean
}

function sourceStatus(sources: SourceState[], sourceId: string): SourceState | undefined {
  return sources.find((src) => src.source_id === sourceId)
}

// sourceKpi muestra el recuento real de las últimas 24 h. Si no hay datos y la
// fuente está pendiente, deshabilitada o le falta la credencial, enseña «—» y
// el motivo en vez de un 0 que podría confundirse con «sin actividad».
function sourceKpi(
  stats: Stats,
  sources: SourceState[],
  sourceId: string,
  credentialHint: string,
  normalFoot: string,
): SourceKpiValue {
  const count = stats.by_source[sourceId] ?? 0
  const source = sourceStatus(sources, sourceId)
  if (count > 0) {
    return { value: formatNumber(count), foot: normalFoot, unavailable: false }
  }
  if (source) {
    if (source.status === 'needs_credentials') {
      const env = source.credential_env || credentialHint
      return {
        value: '—',
        foot: (
          <>
            Sin credencial{env ? (
              <>
                {' '}
                · <code>{env}</code>
              </>
            ) : null}
          </>
        ),
        unavailable: true,
      }
    }
    if (source.status === 'disabled') {
      return { value: '—', foot: 'Fuente deshabilitada', unavailable: true }
    }
    if (source.status === 'pending') {
      return { value: '—', foot: 'Pendiente de sincronizar', unavailable: true }
    }
  }
  return { value: formatNumber(0), foot: normalFoot, unavailable: false }
}

function buildKpis(stats: Stats, sources: SourceState[]): KpiCard[] {
  const nvd = sourceKpi(stats, sources, 'nvd', '', 'CVE publicados en 24 h')
  const ransomware = sourceKpi(
    stats,
    sources,
    'ransomware_live',
    'THREATPANEL_RANSOMWARE_LIVE_API_KEY',
    'Víctimas reportadas en 24 h',
  )
  const phishing = sourceKpi(
    stats,
    sources,
    'phishstats',
    '',
    'Registros de phishing en 24 h',
  )

  const totalSources = Math.max(1, stats.sources_total)
  const meter: KpiMeterSegment[] = [
    { className: 'is-ok', value: stats.sources_ok },
    { className: 'is-warn', value: stats.sources_needs_credentials + stats.sources_pending },
    { className: 'is-danger', value: stats.sources_error },
    { className: 'is-off', value: stats.sources_disabled },
  ]
    .filter((segment) => segment.value > 0)
    .map((segment) => ({ className: segment.className, pct: (segment.value / totalSources) * 100 }))

  const sourceIssues = stats.sources_error + stats.sources_needs_credentials
  const sourcesTone: KpiTone =
    sourceIssues > 0
      ? 'warn'
      : stats.sources_total > 0 && stats.sources_ok === stats.sources_total
        ? 'ok'
        : 'default'

  return [
    {
      id: 'events',
      label: 'Eventos · 24 h',
      value: formatNumber(stats.items_24h),
      foot: `${formatNumber(stats.items_total)} retenidos · ${formatNumber(stats.items_7d)} en 7 días`,
    },
    {
      id: 'nvd',
      label: 'CVE NVD · 24 h',
      value: nvd.value,
      foot: nvd.foot,
      unavailable: nvd.unavailable,
    },
    {
      id: 'ransomware',
      label: 'Ransomware · 24 h',
      value: ransomware.value,
      foot: ransomware.foot,
      unavailable: ransomware.unavailable,
    },
    {
      id: 'phishing',
      label: 'Phishing · 24 h',
      value: phishing.value,
      foot: phishing.foot,
      unavailable: phishing.unavailable,
    },
    {
      id: 'kev',
      label: 'CISA KEV',
      value: formatNumber(stats.kev_count),
      foot: 'Vulnerabilidades explotadas conocidas',
    },
    {
      id: 'epss',
      label: 'EPSS',
      value: formatNumber(stats.epss_count),
      foot: 'Puntuaciones de explotación (FIRST)',
    },
    {
      id: 'alerts',
      label: 'Alertas sin leer',
      value: formatNumber(stats.alerts_unread),
      foot: `${formatNumber(stats.alerts_total)} alertas · ${formatNumber(stats.rules_total)} reglas`,
      tone: stats.alerts_unread > 0 ? 'warn' : 'default',
    },
    {
      id: 'sources',
      label: 'Fuentes operativas',
      value: `${stats.sources_ok}/${stats.sources_total}`,
      foot: `${stats.sources_error} con error · ${stats.sources_needs_credentials} sin credencial · ${stats.sources_pending} pendientes · ${stats.sources_disabled} deshabilitadas`,
      tone: sourcesTone,
      meter,
    },
  ]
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

function geoSummaryLine(country: GeoCountry): string {
  const bits: string[] = []
  if (country.ransomware > 0) {
    bits.push(
      `${formatNumber(country.ransomware)} víctima${country.ransomware === 1 ? '' : 's'} de ransomware`,
    )
  }
  if (country.phishing > 0) {
    bits.push(
      `${formatNumber(country.phishing)} registro${country.phishing === 1 ? '' : 's'} de phishing`,
    )
  }
  return bits.join(' · ')
}

export function DashboardPage() {
  const { data, loading, refreshing, error, reload } = useFetch<DashboardData>(
    'dashboard',
    async (signal) => {
      const [stats, top, geo] = await Promise.all([
        api.stats(signal),
        api.items({ sort: 'priority', limit: 8 }, signal),
        api.geo(signal),
      ])
      return { stats, top, geo }
    },
  )
  const { sources } = useSources()
  const { status, lastEventAt } = useLiveMeta()
  const [selectedCode, setSelectedCode] = useState<string | null>(null)
  const [globeResetKey, setGlobeResetKey] = useState(0)
  const [globePaused, setGlobePaused] = useState(false)

  useLiveEvents(['source', 'items', 'alerts', 'catalog', 'prune'], () => reload(true), {
    debounceMs: 600,
  })

  const stats = data?.stats
  const top = data?.top
  const geo = data?.geo

  const kpis = useMemo(() => (stats ? buildKpis(stats, sources) : []), [stats, sources])
  const topCountries = useMemo(() => (geo ? geo.countries.slice(0, 8) : []), [geo])
  const selectedCountry = useMemo(
    () => geo?.countries.find((country) => country.code === selectedCode) ?? null,
    [geo, selectedCode],
  )
  const maxCountryTotal = useMemo(
    () => (geo ? Math.max(1, ...geo.countries.map((country) => country.total)) : 1),
    [geo],
  )
  const geo24h = useMemo(
    () => (geo ? geo.countries.reduce((acc, country) => acc + country.items_24h, 0) : 0),
    [geo],
  )

  const liveTitle = lastEventAt
    ? `Último evento ${formatRelative(new Date(lastEventAt).toISOString())}`
    : 'Conectando al flujo SSE /api/stream'

  return (
    <div className="page-stack dash-page">
      <div className="dash-masthead">
        <div className="dash-masthead-main">
          <h2 className="dash-title">
            <span className="dash-title-num">01 ·</span>{' '}
            <span className="dash-title-text">MONITOR GLOBAL</span>
          </h2>
          <p className="dash-sub">
            Centro de mando de fuentes abiertas: dónde se reportan víctimas de ransomware y
            registros de phishing.
          </p>
        </div>
        <div className="page-actions">
          {stats && (
            <span className="muted small">Actualizado {formatDateTime(stats.generated_at)}</span>
          )}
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
      {!stats && loading && <Loading label="Cargando monitor global…" />}

      {stats && top && geo && (
        <>
          <section className="command-panel" aria-label="Monitor global">
            <div className="command-bar">
              <span className="win-dots" aria-hidden="true">
                <i />
                <i />
                <i />
              </span>
              <span className="command-tab">Monitor global</span>
              <span className={`hero-live is-${status}`} title={liveTitle}>
                <span className="hero-live-dot" aria-hidden="true" />
                {LIVE_TEXT[status]}
              </span>
            </div>

            <div className="command-body">
              <div className="monitor-head">
                <h3 className="monitor-title">Monitoreo global</h3>
                <span className="monitor-last">
                  Último elemento:{' '}
                  {stats.last_item_at ? (
                    <span title={formatDateTime(stats.last_item_at)}>
                      {formatRelative(stats.last_item_at)}
                    </span>
                  ) : (
                    'sin datos todavía'
                  )}
                </span>
              </div>

              <ClockStrip />

              <div className="globe-layout">
                <div className="globe-stage">
                  <GeoGlobe
                    countries={geo.countries}
                    selected={selectedCode}
                    onSelect={setSelectedCode}
                    resetKey={globeResetKey}
                    paused={globePaused}
                  />
                  <div className="globe-stat">
                    <span className="globe-stat-label">Registros con país</span>
                    <strong className="globe-stat-value">
                      {formatNumber(geo.records_with_country)}
                    </strong>
                    <span className="globe-stat-foot">
                      {formatNumber(geo24h)} en 24 h · {geo.countries.length}{' '}
                      {geo.countries.length === 1 ? 'país' : 'países'}
                    </span>
                  </div>
                  <div className="globe-legend">
                    <span className="globe-legend-item">
                      <i className="geo-dot geo-dot-r" aria-hidden="true" />
                      Ransomware · víctimas
                    </span>
                    <span className="globe-legend-item">
                      <i className="geo-dot geo-dot-p" aria-hidden="true" />
                      Phishing · registros
                    </span>
                    <span className="globe-legend-item">
                      <i className="geo-dot geo-dot-m" aria-hidden="true" />
                      Ambos
                    </span>
                    <span className="globe-legend-item">
                      <i className="geo-dot geo-dot-trail" aria-hidden="true" />
                      Trazas de ataque
                    </span>
                    <span className="globe-legend-hint">
                      El globo gira solo y se detiene al pasar el ratón, arrastrarlo o seleccionar
                      un país. Clic en un punto para seleccionar; el origen de las trazas es
                      ilustrativo.
                    </span>
                    <div className="globe-controls">
                      <button
                        type="button"
                        className="link-btn globe-reset"
                        aria-pressed={globePaused}
                        onClick={() => setGlobePaused((value) => !value)}
                      >
                        {globePaused ? 'Reanudar giro' : 'Pausar giro'}
                      </button>
                      <button
                        type="button"
                        className="link-btn globe-reset"
                        onClick={() => {
                          setGlobeResetKey((key) => key + 1)
                          setGlobePaused(true)
                        }}
                      >
                        Centrar globo
                      </button>
                    </div>
                  </div>
                </div>

                <aside className="geo-panel" aria-label="Países con reportes">
                  <div className="geo-panel-head">
                    <div>
                      <p className="geo-panel-kicker">Dónde se reporta</p>
                      <h3 className="geo-panel-title">Países con reportes</h3>
                    </div>
                    <span className="geo-panel-count">
                      {formatNumber(geo.countries.length)}{' '}
                      {geo.countries.length === 1 ? 'país' : 'países'}
                    </span>
                  </div>
                  <p className="geo-disclaimer">
                    País informado por la fuente: víctima en Ransomware.live y registro en
                    PhishStats. No representa el origen del atacante: las trazas animadas salen
                    del borde del globo hacia el país reportado y su origen es ilustrativo.
                  </p>

                  {selectedCountry && (
                    <div className="geo-selected" role="status">
                      <div className="geo-selected-head">
                        <strong>{selectedCountry.name}</strong>
                        <span className="geo-code">{selectedCountry.code}</span>
                        <button
                          type="button"
                          className="link-btn geo-clear"
                          onClick={() => setSelectedCode(null)}
                        >
                          Quitar selección
                        </button>
                      </div>
                      <p className="geo-selected-line">{geoSummaryLine(selectedCountry)}</p>
                      <p className="geo-selected-meta">
                        {formatNumber(selectedCountry.total)} en total ·{' '}
                        {formatNumber(selectedCountry.items_24h)} en 24 h
                        {selectedCountry.last_at
                          ? ` · último ${formatRelative(selectedCountry.last_at)}`
                          : ''}
                      </p>
                    </div>
                  )}

                  {topCountries.length === 0 ? (
                    <EmptyState title="Sin países reportados todavía">
                      <p>
                        El globo solo usa el país informado por Ransomware.live (víctima) y
                        PhishStats (registro). Configura sus credenciales o espera la primera
                        sincronización en <Link to="/sources">Fuentes</Link>.
                      </p>
                    </EmptyState>
                  ) : (
                    <ol className="geo-list">
                      {topCountries.map((country, index) => (
                        <li key={country.code}>
                          <button
                            type="button"
                            className={`geo-row${selectedCode === country.code ? ' is-selected' : ''}`}
                            aria-pressed={selectedCode === country.code}
                            onClick={() =>
                              setSelectedCode((current) =>
                                current === country.code ? null : country.code,
                              )
                            }
                          >
                            <span className="geo-rank">{String(index + 1).padStart(2, '0')}</span>
                            <span className="geo-row-main">
                              <span className="geo-row-name">
                                {country.name} <span className="geo-code">{country.code}</span>
                              </span>
                              <span className="geo-row-bar" aria-hidden="true">
                                <span
                                  className="geo-row-bar-r"
                                  style={{
                                    width: `${(country.ransomware / maxCountryTotal) * 100}%`,
                                  }}
                                />
                                <span
                                  className="geo-row-bar-p"
                                  style={{
                                    width: `${(country.phishing / maxCountryTotal) * 100}%`,
                                  }}
                                />
                              </span>
                            </span>
                            <span className="geo-row-side">
                              <span className="geo-row-total">{formatNumber(country.total)}</span>
                              <span className="geo-row-split">
                                {country.ransomware > 0 && (
                                  <span
                                    className="geo-tag geo-tag-r"
                                    title="Víctimas de ransomware"
                                  >
                                    R {formatNumber(country.ransomware)}
                                  </span>
                                )}
                                {country.phishing > 0 && (
                                  <span
                                    className="geo-tag geo-tag-p"
                                    title="Registros de phishing"
                                  >
                                    P {formatNumber(country.phishing)}
                                  </span>
                                )}
                              </span>
                            </span>
                          </button>
                        </li>
                      ))}
                    </ol>
                  )}

                  {geo.countries.length > topCountries.length && (
                    <p className="geo-more">
                      +{formatNumber(geo.countries.length - topCountries.length)} países más con
                      reportes en <code>/api/geo</code>
                    </p>
                  )}

                  {geo.records_total > 0 && (
                    <p className="geo-foot">
                      {formatNumber(geo.records_with_country)} con país de{' '}
                      {formatNumber(geo.records_total)} registros de ransomware y phishing ·{' '}
                      {formatNumber(geo.records_without_country)} sin país no se muestran en el
                      globo.
                    </p>
                  )}
                </aside>
              </div>

              <div className="kpi-grid" aria-label="Indicadores clave">
                {kpis.map((kpi) => (
                  <article
                    key={kpi.id}
                    className={`kpi-card${kpi.tone && kpi.tone !== 'default' ? ` is-${kpi.tone}` : ''}${kpi.unavailable ? ' is-unavailable' : ''}`}
                    data-kpi={kpi.id}
                  >
                    <span className="kpi-label">{kpi.label}</span>
                    <strong className="kpi-value">{kpi.value}</strong>
                    {kpi.meter && kpi.meter.length > 0 && (
                      <span className="kpi-meter" aria-hidden="true">
                        {kpi.meter.map((segment) => (
                          <span
                            key={segment.className}
                            className={`kpi-meter-seg ${segment.className}`}
                            style={{ width: `${segment.pct}%` }}
                          />
                        ))}
                      </span>
                    )}
                    <span className="kpi-foot">{kpi.foot}</span>
                  </article>
                ))}
              </div>
            </div>
          </section>

          <div className="dash-grid">
            <div className="stack">
              <Panel title="Radar priorizado" action={<Link to="/stream">Ver todo el flujo →</Link>}>
                {top.items.length === 0 ? (
                  <EmptyState title="Todavía no hay elementos en el flujo">
                    <p>
                      Las fuentes se sincronizan en segundo plano según su intervalo. Revisa su
                      estado y credenciales en <Link to="/sources">Fuentes</Link>.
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
              <Panel title="Salud de fuentes" action={<Link to="/sources">Gestionar →</Link>}>
                <ul className="source-mini-list">
                  {sources.map((src) => (
                    <li key={src.source_id}>
                      <Link className="source-mini" to="/sources">
                        <span className="source-mini-main">
                          <span className="source-mini-name">{src.name}</span>
                          <span className="source-mini-meta">
                            cada {formatInterval(src.interval_seconds)} ·{' '}
                            {formatNumber(src.total_items)} elem.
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
