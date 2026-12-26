import { useEffect, useState, type FormEvent } from 'react'
import { api } from '../api'
import { KEVCard } from '../components/kev'
import { EmptyState, ErrorBanner, Loading, Panel } from '../components/ui'
import { formatNumber } from '../format'
import { useFetch } from '../hooks'
import { useLiveEvents } from '../live'
import { Link, useRouter } from '../router'

export function KEVPage() {
  const { search, navigate } = useRouter()
  const q = (new URLSearchParams(search).get('q') ?? '').trim()
  const [input, setInput] = useState(q)

  useEffect(() => {
    setInput(q)
  }, [q])

  const { data, loading, refreshing, error, reload } = useFetch(`kev:${q}`, (signal) =>
    api.kev(q, 100, signal),
  )

  useLiveEvents(['catalog', 'source'], () => reload(true), { debounceMs: 700 })

  const submit = (event: FormEvent) => {
    event.preventDefault()
    const trimmed = input.trim()
    navigate(trimmed ? `/kev?q=${encodeURIComponent(trimmed)}` : '/kev')
  }

  const clear = () => {
    setInput('')
    navigate('/kev')
  }

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Catálogo CISA KEV</h2>
          <p className="page-desc">
            Vulnerabilidades explotadas conocidas por CISA, con ransomware asociado, fecha límite de mitigación y
            acción requerida. Este catálogo enriquece los CVE del flujo.
          </p>
        </div>
        <div className="page-actions">
          {refreshing && <span className="muted small">Actualizando…</span>}
        </div>
      </div>

      <Panel>
        <form className="lookup-form" onSubmit={submit}>
          <label className="field field-search">
            <span>Buscar en KEV</span>
            <input
              className="input"
              type="search"
              placeholder="CVE, fabricante, producto, CWE, ransomware, acción requerida…"
              value={input}
              onChange={(event) => setInput(event.target.value)}
              maxLength={200}
            />
          </label>
          <button type="submit" className="btn btn-primary">
            Buscar
          </button>
          {q && (
            <button type="button" className="btn btn-ghost" onClick={clear}>
              Limpiar
            </button>
          )}
        </form>
      </Panel>

      {error && <ErrorBanner message={error} onRetry={() => reload(false)} />}
      {loading && !data && <Loading label="Cargando catálogo KEV…" />}

      {data && (
        <>
          <p className="list-summary muted">
            Mostrando <strong>{formatNumber(data.items.length)}</strong> de <strong>{formatNumber(data.total)}</strong>{' '}
            entradas{q ? ` para «${q}»` : ''}.
            {data.total > data.items.length && ' Refina la búsqueda para acotar los resultados (máximo 100 visibles).'}
          </p>

          {data.items.length === 0 ? (
            <EmptyState
              title={q ? 'Sin coincidencias en KEV' : 'El catálogo KEV aún no está disponible'}
            >
              {q ? (
                <p>Prueba con otro CVE, fabricante o palabra clave.</p>
              ) : (
                <p>
                  Sincroniza la fuente CISA KEV desde <Link to="/sources">Fuentes</Link> para descargar el catálogo.
                </p>
              )}
            </EmptyState>
          ) : (
            <div className="stack">
              {data.items.map((record) => (
                <KEVCard key={record.cve_id} record={record} />
              ))}
            </div>
          )}
        </>
      )}
    </div>
  )
}
