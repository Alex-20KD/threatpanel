import { useMemo, useState } from 'react'
import { api } from '../api'
import { Badge, EmptyState, ErrorBanner, Loading, Panel } from '../components/ui'
import { formatDate, formatNumber, safeExternalUrl } from '../format'
import { useDebouncedValue, useFetch } from '../hooks'
import { useLiveEvents } from '../live'
import { Link } from '../router'

export function AttackPage() {
  const [qInput, setQInput] = useState('')
  const q = useDebouncedValue(qInput.trim(), 300)
  const [tactic, setTactic] = useState('')

  const tacticsFetch = useFetch('attack:tactics', (signal) => api.tactics(signal))
  const techniquesFetch = useFetch(`attack:techniques:${q}:${tactic}`, (signal) =>
    api.techniques({ q: q || undefined, tactic: tactic || undefined, limit: 100 }, signal),
  )
  const { reload: reloadTactics } = tacticsFetch
  const { reload: reloadTechniques } = techniquesFetch

  useLiveEvents(
    ['catalog'],
    () => {
      reloadTactics(true)
      reloadTechniques(true)
    },
    { debounceMs: 700 },
  )

  const tactics = useMemo(
    () => [...(tacticsFetch.data?.items ?? [])].sort((a, b) => a.sort_order - b.sort_order),
    [tacticsFetch.data],
  )
  const tacticNames = useMemo(() => new Map(tactics.map((item) => [item.shortname, item.name])), [tactics])
  const selectedTactic = tactics.find((item) => item.shortname === tactic) ?? null
  const techniques = techniquesFetch.data?.items ?? []
  const total = techniquesFetch.data?.total ?? 0

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">MITRE ATT&amp;CK Enterprise</h2>
          <p className="page-desc">
            Explorador de tácticas y técnicas del catálogo TAXII 2.1. ATT&amp;CK se actualiza como catálogo y no
            inunda el flujo de amenazas.
          </p>
        </div>
        <div className="page-actions">
          {(techniquesFetch.refreshing || tacticsFetch.refreshing) && (
            <span className="muted small">Actualizando…</span>
          )}
        </div>
      </div>

      <Panel title={`Tácticas (${formatNumber(tactics.length)})`}>
        {tacticsFetch.error && (
          <ErrorBanner message={tacticsFetch.error} onRetry={() => tacticsFetch.reload(false)} />
        )}
        {tacticsFetch.loading && tactics.length === 0 && <Loading label="Cargando tácticas…" />}
        {!tacticsFetch.loading && tactics.length === 0 && !tacticsFetch.error && (
          <p className="muted">
            El catálogo de tácticas aún no está descargado. Sincroniza MITRE ATT&amp;CK desde{' '}
            <Link to="/sources">Fuentes</Link>.
          </p>
        )}
        {tactics.length > 0 && (
          <div className="chip-row tactic-row">
            <button
              type="button"
              className={`tactic-chip${tactic === '' ? ' is-active' : ''}`}
              aria-pressed={tactic === ''}
              onClick={() => setTactic('')}
            >
              Todas
            </button>
            {tactics.map((item) => (
              <button
                key={item.shortname}
                type="button"
                className={`tactic-chip${tactic === item.shortname ? ' is-active' : ''}`}
                aria-pressed={tactic === item.shortname}
                title={item.description}
                onClick={() => setTactic(tactic === item.shortname ? '' : item.shortname)}
              >
                <span className="mono">{item.external_id}</span> {item.name}
              </button>
            ))}
          </div>
        )}
        {selectedTactic && (
          <div className="tactic-detail">
            <strong>
              {selectedTactic.external_id} · {selectedTactic.name}
            </strong>
            <p className="muted small">{selectedTactic.description || 'Sin descripción.'}</p>
          </div>
        )}
      </Panel>

      <Panel
        title="Técnicas y subtécnicas"
        action={
          <span className="muted small">
            {techniquesFetch.refreshing
              ? 'Actualizando…'
              : techniquesFetch.loading && !techniquesFetch.data
                ? 'Cargando…'
                : `Mostrando ${formatNumber(techniques.length)} de ${formatNumber(total)}`}
          </span>
        }
      >
        <div className="lookup-form technique-search">
          <label className="field field-search">
            <span>Filtrar técnicas</span>
            <input
              className="input"
              type="search"
              placeholder="ID (T1566), nombre, descripción…"
              value={qInput}
              onChange={(event) => setQInput(event.target.value)}
              maxLength={200}
            />
          </label>
          {qInput && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setQInput('')}>
              Limpiar
            </button>
          )}
        </div>

        {techniquesFetch.error && (
          <ErrorBanner message={techniquesFetch.error} onRetry={() => techniquesFetch.reload(false)} />
        )}
        {techniquesFetch.loading && techniques.length === 0 && <Loading label="Cargando técnicas…" />}

        {!techniquesFetch.loading && techniques.length === 0 && !techniquesFetch.error && (
          <EmptyState
            title={q || tactic ? 'Sin técnicas para este filtro' : 'El catálogo ATT&CK aún no está disponible'}
          >
            {q || tactic ? (
              <p>Prueba con otro término o quita el filtro de táctica.</p>
            ) : (
              <p>
                Sincroniza la fuente MITRE ATT&amp;CK desde <Link to="/sources">Fuentes</Link> para descargar el
                catálogo Enterprise.
              </p>
            )}
          </EmptyState>
        )}

        {techniques.length > 0 && (
          <div className="stack">
            {techniques.map((tech) => {
              const url = safeExternalUrl(tech.url)
              return (
                <article key={tech.external_id} className="tech-card">
                  <div className="tech-head">
                    <span className="mono tech-id">{tech.external_id}</span>
                    <h3 className="tech-name">{tech.name}</h3>
                    {tech.is_subtechnique && <Badge tone="info">Subtécnica</Badge>}
                    {tech.deprecated && <Badge tone="warn">Obsoleta</Badge>}
                    {url && (
                      <a
                        className="tech-link"
                        href={url}
                        target="_blank"
                        rel="noopener noreferrer"
                        title="Abrir en attack.mitre.org"
                        aria-label={`Abrir ${tech.external_id} en attack.mitre.org`}
                      >
                        ↗
                      </a>
                    )}
                  </div>
                  <div className="chip-row">
                    {tech.tactics.map((short) => (
                      <button
                        key={short}
                        type="button"
                        className="chip chip-btn"
                        title="Filtrar por esta táctica"
                        onClick={() => setTactic(short)}
                      >
                        {tacticNames.get(short) ?? short}
                      </button>
                    ))}
                    {tech.platforms.map((platform) => (
                      <span key={platform} className="chip chip-muted">
                        {platform}
                      </span>
                    ))}
                  </div>
                  {tech.description && <p className="tech-desc">{tech.description}</p>}
                  {tech.modified && <p className="muted small tech-modified">Actualizado {formatDate(tech.modified)}</p>}
                </article>
              )
            })}
          </div>
        )}
      </Panel>
    </div>
  )
}
