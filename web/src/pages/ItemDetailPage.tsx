import { useEffect, useRef, useState, type FormEvent } from 'react'
import { api, errorMessage } from '../api'
import { KEVCard } from '../components/kev'
import {
  Badge,
  CopyButton,
  ErrorBanner,
  Loading,
  Panel,
  SeverityBadge,
  TriageBadge,
} from '../components/ui'
import {
  TRIAGE_LABELS,
  TYPE_LABELS,
  formatDate,
  formatDateTime,
  formatPercent,
  formatRelative,
  humanKey,
  iocKindLabel,
  label,
  prettyJSON,
  priorityTone,
  safeExternalUrl,
  triageTone,
} from '../format'
import { useFetch } from '../hooks'
import { useLiveEvents } from '../live'
import { Link } from '../router'
import { useSources } from '../sources'
import { TRIAGE_OPTIONS } from '../types'

function DetailValue({ value }: { value: unknown }) {
  if (typeof value === 'string') {
    const url = safeExternalUrl(value)
    if (url) {
      return (
        <a href={url} target="_blank" rel="noopener noreferrer">
          {value}
        </a>
      )
    }
    if (value === '') return <span className="muted">—</span>
    return <span className="break">{value}</span>
  }
  if (typeof value === 'number' || typeof value === 'boolean') return <span>{String(value)}</span>
  if (value === null || value === undefined) return <span className="muted">—</span>
  return <pre className="json json-inline">{prettyJSON(value)}</pre>
}

export function ItemDetailPage({ id }: { id: string }) {
  const { nameOf } = useSources()
  const { data, loading, refreshing, error, reload, setData } = useFetch(`item:${id}`, (signal) =>
    api.item(id, signal),
  )

  useLiveEvents(['items', 'source', 'catalog'], () => reload(true), { debounceMs: 700 })

  const item = data?.item ?? null

  const [status, setStatus] = useState('new')
  const [note, setNote] = useState('')
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)
  const [savedAt, setSavedAt] = useState<string | null>(null)
  const syncedId = useRef<string | null>(null)

  // Inicializa el formulario de triage una sola vez por elemento para no
  // pisar lo que el usuario está escribiendo cuando llega una recarga SSE.
  useEffect(() => {
    if (!item || syncedId.current === item.id) return
    syncedId.current = item.id
    setStatus(item.triage_status || 'new')
    setNote(item.triage_note || '')
    setSaveError(null)
    setSavedAt(null)
  }, [item])

  const saveTriage = async (event: FormEvent) => {
    event.preventDefault()
    if (!item || saving) return
    setSaving(true)
    setSaveError(null)
    setSavedAt(null)
    try {
      const updated = await api.triage(item.id, status, note)
      setData((prev) => (prev ? { ...prev, item: updated } : prev))
      setSavedAt(new Date().toISOString())
    } catch (err) {
      setSaveError(errorMessage(err))
    } finally {
      setSaving(false)
    }
  }

  if (loading && !data) {
    return (
      <div className="page-stack">
        <Link to="/stream" className="back-link">
          ← Volver al flujo
        </Link>
        <Loading label="Cargando elemento…" />
      </div>
    )
  }

  if (!item) {
    return (
      <div className="page-stack">
        <Link to="/stream" className="back-link">
          ← Volver al flujo
        </Link>
        <ErrorBanner
          message={error ?? 'No se pudo cargar el elemento'}
          onRetry={() => reload(false)}
        />
        <p className="muted">
          Puede que el elemento haya caducado por la retención configurada o que el enlace no sea válido.
        </p>
      </div>
    )
  }

  const sourceUrl = safeExternalUrl(item.url)
  const kevRecords = data?.kev ?? []
  const epssRecords = data?.epss ?? []
  const corroboration = data?.corroboration ?? 1
  const details = Object.entries(item.details ?? {})
  const rawAvailable = data?.raw !== undefined && data?.raw !== null

  return (
    <div className="page-stack">
      <div className="page-head">
        <div className="page-head-main">
          <Link to="/stream" className="back-link">
            ← Volver al flujo
          </Link>
          <h2 className="page-title page-title-item">{item.title || '(sin título)'}</h2>
        </div>
        <div className="page-actions">
          {refreshing && <span className="muted small">Actualizando…</span>}
        </div>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => reload(true)} />}

      <article className="panel hero-card">
        <div className="hero-badges">
          <SeverityBadge severity={item.severity} />
          <TriageBadge status={item.triage_status} />
          <Badge>{label(TYPE_LABELS, item.type)}</Badge>
          {item.is_kev && (
            <Badge tone="danger" title="Incluido en el catálogo CISA KEV">
              KEV
            </Badge>
          )}
          {item.kev_ransomware && <Badge tone="warn">Ransomware conocido</Badge>}
          {corroboration > 1 && (
            <Badge tone="ok" title="Fuentes distintas que comparten el fingerprint">
              {corroboration} fuentes corroboran
            </Badge>
          )}
        </div>
        {item.summary && <p className="hero-summary">{item.summary}</p>}
        <dl className="meta-grid">
          <div>
            <dt>Prioridad de revisión</dt>
            <dd>
              <span className={`priority-inline tone-${priorityTone(item.priority)}`}>{item.priority}</span> / 100
            </dd>
          </div>
          <div>
            <dt>Puntuación base</dt>
            <dd>{item.base_score} / 100</dd>
          </div>
          <div>
            <dt>Confianza</dt>
            <dd>{item.confidence > 0 ? `${item.confidence} %` : '—'}</dd>
          </div>
          <div>
            <dt>Fuente</dt>
            <dd>
              {nameOf(item.source_id)} <code>{item.source_id}</code>
            </dd>
          </div>
          <div>
            <dt>Publicado</dt>
            <dd title={formatDateTime(item.published_at)}>
              {formatDateTime(item.published_at)}{' '}
              <span className="muted">({formatRelative(item.published_at)})</span>
            </dd>
          </div>
          <div>
            <dt>Ingerido</dt>
            <dd title={formatDateTime(item.ingested_at)}>
              {formatDateTime(item.ingested_at)}{' '}
              <span className="muted">({formatRelative(item.ingested_at)})</span>
            </dd>
          </div>
        </dl>
        {item.cves.length > 0 && (
          <div className="chip-row">
            {item.cves.map((cve) => (
              <Link key={cve} className="chip chip-cve" to={`/lookup?q=${encodeURIComponent(cve)}`}>
                {cve}
              </Link>
            ))}
          </div>
        )}
        {item.tags.length > 0 && (
          <div className="chip-row">
            {item.tags.map((tag) => (
              <span key={tag} className="chip">
                {tag}
              </span>
            ))}
          </div>
        )}
        {sourceUrl && (
          <div className="hero-actions">
            <a className="btn btn-ghost btn-sm" href={sourceUrl} target="_blank" rel="noopener noreferrer">
              Ver en la fuente ↗
            </a>
          </div>
        )}
      </article>

      <div className="detail-grid">
        <div className="stack">
          <Panel title="Detalles de la fuente">
            {details.length === 0 ? (
              <p className="muted">Sin metadatos adicionales.</p>
            ) : (
              <dl className="detail-list">
                {details.map(([key, value]) => (
                  <div key={key} className="detail-row">
                    <dt>{humanKey(key)}</dt>
                    <dd>
                      <DetailValue value={value} />
                    </dd>
                  </div>
                ))}
              </dl>
            )}
          </Panel>

          <Panel title={`Indicadores (${item.iocs.length})`}>
            {item.iocs.length === 0 ? (
              <p className="muted">Este elemento no tiene IOCs normalizados.</p>
            ) : (
              <div className="table-wrap">
                <table className="data">
                  <thead>
                    <tr>
                      <th scope="col">Tipo</th>
                      <th scope="col">Valor</th>
                      <th scope="col">Normalizado</th>
                      <th scope="col">
                        <span className="sr-only">Acciones</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {item.iocs.map((ioc, index) => (
                      <tr key={`${ioc.kind}:${ioc.normalized}:${index}`}>
                        <td>
                          <Badge>{iocKindLabel(ioc.kind)}</Badge>
                        </td>
                        <td>
                          <code className="break">{ioc.value}</code>
                        </td>
                        <td>
                          <code className="break">{ioc.normalized}</code>
                        </td>
                        <td className="cell-actions">
                          <Link
                            className="btn btn-ghost btn-xs"
                            to={`/lookup?q=${encodeURIComponent(ioc.normalized)}`}
                          >
                            Buscar
                          </Link>
                          <CopyButton text={ioc.normalized} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel title="Payload original">
            {rawAvailable ? (
              <details className="raw-details">
                <summary>Mostrar payload crudo de la fuente</summary>
                <pre className="json">{prettyJSON(data?.raw)}</pre>
              </details>
            ) : (
              <p className="muted">
                El payload original ya no está retenido (caducó por la retención de payloads crudos o la fuente no lo
                incluía).
              </p>
            )}
          </Panel>
        </div>

        <div className="stack">
          <Panel title="Triage">
            <form className="triage-form" onSubmit={saveTriage}>
              <div className="segmented" role="group" aria-label="Estado de triage">
                {TRIAGE_OPTIONS.map((option) => (
                  <button
                    key={option}
                    type="button"
                    className={`seg-btn tone-${triageTone(option)}${status === option ? ' is-active' : ''}`}
                    aria-pressed={status === option}
                    onClick={() => setStatus(option)}
                  >
                    {label(TRIAGE_LABELS, option)}
                  </button>
                ))}
              </div>
              <label className="field">
                <span>
                  Nota de triage <span className="muted">({note.length}/1000)</span>
                </span>
                <textarea
                  className="textarea"
                  rows={4}
                  maxLength={1000}
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                  placeholder="Contexto, decisión o siguiente paso…"
                />
              </label>
              {saveError && (
                <div className="banner banner-error" role="alert">
                  {saveError}
                </div>
              )}
              {savedAt && !saveError && (
                <div className="banner banner-ok" role="status">
                  Triage guardado ({formatDateTime(savedAt)}).
                </div>
              )}
              <div className="triage-actions">
                <button type="submit" className="btn btn-primary btn-sm" disabled={saving}>
                  {saving ? 'Guardando…' : 'Guardar triage'}
                </button>
                {item.triaged_at && (
                  <span className="muted small">Último cambio: {formatDateTime(item.triaged_at)}</span>
                )}
              </div>
            </form>
          </Panel>

          <Panel title="Procedencia y corroboración">
            <dl className="detail-list">
              <div className="detail-row">
                <dt>Fuente</dt>
                <dd>
                  {nameOf(item.source_id)} <code>{item.source_id}</code>
                </dd>
              </div>
              <div className="detail-row">
                <dt>ID externo</dt>
                <dd>
                  <code className="break">{item.external_id || '—'}</code>
                </dd>
              </div>
              <div className="detail-row">
                <dt>ID interno</dt>
                <dd>
                  <code className="break">{item.id}</code>
                </dd>
              </div>
              <div className="detail-row">
                <dt>Fingerprint</dt>
                <dd>
                  <code className="break">{item.fingerprint || '—'}</code>
                </dd>
              </div>
              <div className="detail-row">
                <dt>Corroboración</dt>
                <dd>
                  <strong>{corroboration}</strong> fuente{corroboration === 1 ? '' : 's'} con el mismo fingerprint
                </dd>
              </div>
            </dl>
            <p className="muted small">
              La corroboración cuenta fuentes distintas que comparten la misma identidad canónica (CVE, URL, dominio
              o hash).
            </p>
          </Panel>

          {kevRecords.length > 0 && (
            <Panel title={`CISA KEV (${kevRecords.length})`}>
              <div className="stack-sm">
                {kevRecords.map((record) => (
                  <KEVCard key={record.cve_id} record={record} />
                ))}
              </div>
            </Panel>
          )}

          {epssRecords.length > 0 && (
            <Panel title={`EPSS (${epssRecords.length})`}>
              <div className="table-wrap">
                <table className="data epss-table">
                  <thead>
                    <tr>
                      <th scope="col">CVE</th>
                      <th scope="col">Score</th>
                      <th scope="col">Percentil</th>
                      <th scope="col">Fecha</th>
                    </tr>
                  </thead>
                  <tbody>
                    {epssRecords.map((record) => (
                      <tr key={record.cve_id}>
                        <td>
                          <code>{record.cve_id}</code>
                        </td>
                        <td title={`Probabilidad estimada de explotación ${formatPercent(record.score, 2)}`}>
                          <strong>{record.score.toFixed(5)}</strong>
                        </td>
                        <td>{formatPercent(record.percentile, 1)}</td>
                        <td>{formatDate(record.scored_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}
