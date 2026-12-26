import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { api, type ItemsQuery } from '../api'
import { EmptyState, ErrorBanner, ItemCard, Loading, Pagination, Panel } from '../components/ui'
import {
  SEVERITY_LABELS,
  SORT_LABELS,
  TRIAGE_LABELS,
  TYPE_LABELS,
  formatNumber,
  label,
} from '../format'
import { useFetch } from '../hooks'
import { useLiveEvents } from '../live'
import { useRouter } from '../router'
import { useSources } from '../sources'
import { SEVERITY_OPTIONS, SORT_OPTIONS, TRIAGE_OPTIONS, TYPE_OPTIONS } from '../types'

const PAGE_SIZE = 25

const PRIORITY_OPTIONS = [
  { value: '', label: 'Cualquiera' },
  { value: '40', label: '≥ 40 · media' },
  { value: '60', label: '≥ 60 · alta' },
  { value: '80', label: '≥ 80 · crítica' },
]

export function StreamPage() {
  const { search, navigate } = useRouter()
  const { sources } = useSources()

  const params = useMemo(() => new URLSearchParams(search), [search])
  const q = params.get('q') ?? ''
  const type = params.get('type') ?? ''
  const sourceId = params.get('source_id') ?? ''
  const severity = params.get('severity') ?? ''
  const triage = params.get('triage') ?? ''
  const minPriority = params.get('min_priority') ?? ''
  const sortParam = params.get('sort') ?? ''
  const sort = (SORT_OPTIONS as readonly string[]).includes(sortParam) ? sortParam : 'priority'
  const parsedOffset = Number.parseInt(params.get('offset') ?? '0', 10)
  const offset = Number.isFinite(parsedOffset) && parsedOffset > 0 ? parsedOffset : 0

  const [qInput, setQInput] = useState(q)
  useEffect(() => {
    setQInput(q)
  }, [q])

  // applyPatch actualiza la query de la URL (replace) para que filtros y
  // paginación sean compartibles y sobrevivan al botón Atrás.
  const applyPatch = useCallback(
    (patch: Record<string, string>, keepOffset: boolean) => {
      const next = new URLSearchParams(search)
      for (const [key, value] of Object.entries(patch)) {
        if (value === '') next.delete(key)
        else next.set(key, value)
      }
      if (!keepOffset) next.delete('offset')
      const qs = next.toString()
      navigate(`/stream${qs ? `?${qs}` : ''}`, { replace: true })
    },
    [search, navigate],
  )

  // Búsqueda de texto con debounce hacia la URL.
  useEffect(() => {
    const trimmed = qInput.trim()
    if (trimmed === q) return
    const timer = window.setTimeout(() => applyPatch({ q: trimmed }, false), 350)
    return () => window.clearTimeout(timer)
  }, [qInput, q, applyPatch])

  const query = useMemo<ItemsQuery>(() => {
    const minPriorityNumber = Number.parseInt(minPriority, 10)
    return {
      q: q || undefined,
      type: type || undefined,
      source_id: sourceId || undefined,
      severity: severity || undefined,
      triage: triage || undefined,
      min_priority:
        Number.isFinite(minPriorityNumber) && minPriorityNumber > 0 ? minPriorityNumber : undefined,
      sort,
      limit: PAGE_SIZE,
      offset,
    }
  }, [q, type, sourceId, severity, triage, minPriority, sort, offset])

  const queryKey = useMemo(() => {
    const sp = new URLSearchParams()
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== '') sp.set(key, String(value))
    }
    return sp.toString()
  }, [query])

  const { data, loading, refreshing, error, reload } = useFetch(`items?${queryKey}`, (signal) =>
    api.items(query, signal),
  )

  useLiveEvents(['items', 'source', 'catalog', 'prune'], () => reload(true), { debounceMs: 500 })

  const clearFilters = () => {
    setQInput('')
    applyPatch(
      { q: '', type: '', source_id: '', severity: '', triage: '', min_priority: '', sort: '' },
      false,
    )
  }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    applyPatch({ q: qInput.trim() }, false)
  }

  const hasFilters = Boolean(q || type || sourceId || severity || triage || minPriority || sortParam)
  const orderedSources = useMemo(
    () => [...sources].sort((a, b) => a.sort_order - b.sort_order),
    [sources],
  )

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Flujo unificado</h2>
          <p className="page-desc">
            Elementos normalizados de las 11 fuentes, ordenados por prioridad de revisión. Los datos se actualizan en
            vivo por SSE.
          </p>
        </div>
        <div className="page-actions">
          {refreshing && <span className="muted small">Actualizando…</span>}
        </div>
      </div>

      <Panel className="filters-panel">
        <form className="filters-form" onSubmit={submit}>
          <label className="field field-search">
            <span>Buscar</span>
            <input
              className="input"
              type="search"
              placeholder="Título, resumen, etiqueta, IOC o CVE…"
              value={qInput}
              onChange={(event) => setQInput(event.target.value)}
              maxLength={200}
            />
          </label>
          <label className="field">
            <span>Tipo</span>
            <select
              className="select"
              value={type}
              onChange={(event) => applyPatch({ type: event.target.value }, false)}
            >
              <option value="">Todos</option>
              {TYPE_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {label(TYPE_LABELS, option)}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Severidad</span>
            <select
              className="select"
              value={severity}
              onChange={(event) => applyPatch({ severity: event.target.value }, false)}
            >
              <option value="">Todas</option>
              {SEVERITY_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {label(SEVERITY_LABELS, option)}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Fuente</span>
            <select
              className="select"
              value={sourceId}
              onChange={(event) => applyPatch({ source_id: event.target.value }, false)}
            >
              <option value="">Todas</option>
              {orderedSources.map((source) => (
                <option key={source.source_id} value={source.source_id}>
                  {source.name}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Triage</span>
            <select
              className="select"
              value={triage}
              onChange={(event) => applyPatch({ triage: event.target.value }, false)}
            >
              <option value="">Cualquiera</option>
              {TRIAGE_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {label(TRIAGE_LABELS, option)}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Prioridad mínima</span>
            <select
              className="select"
              value={PRIORITY_OPTIONS.some((option) => option.value === minPriority) ? minPriority : ''}
              onChange={(event) => applyPatch({ min_priority: event.target.value }, false)}
            >
              {PRIORITY_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Orden</span>
            <select
              className="select"
              value={sort}
              onChange={(event) =>
                applyPatch({ sort: event.target.value === 'priority' ? '' : event.target.value }, false)
              }
            >
              {SORT_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {label(SORT_LABELS, option)}
                </option>
              ))}
            </select>
          </label>
          <div className="filter-actions">
            <button type="submit" className="btn btn-primary btn-sm">
              Aplicar
            </button>
            {hasFilters && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={clearFilters}>
                Limpiar filtros
              </button>
            )}
          </div>
        </form>
      </Panel>

      {error && <ErrorBanner message={error} onRetry={() => reload(false)} />}
      {!data && loading && <Loading label="Cargando flujo…" />}

      {data && (
        <>
          <div className="list-summary">
            <span>
              <strong>{formatNumber(data.total)}</strong> elemento{data.total === 1 ? '' : 's'}
              {hasFilters ? ' con los filtros actuales' : ''}
            </span>
            {data.total > 0 && offset >= data.total && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => applyPatch({ offset: '' }, true)}
              >
                Volver al principio
              </button>
            )}
          </div>

          {data.items.length === 0 ? (
            <EmptyState
              title={
                offset > 0 && data.total > 0
                  ? 'Esta página está fuera de rango'
                  : hasFilters
                    ? 'Sin resultados para estos filtros'
                    : 'El flujo está vacío'
              }
            >
              {hasFilters ? (
                <>
                  <p>Prueba a ampliar la prioridad mínima o a quitar algún filtro.</p>
                  <button type="button" className="btn btn-ghost btn-sm" onClick={clearFilters}>
                    Limpiar filtros
                  </button>
                </>
              ) : (
                <p>
                  Las fuentes aún no han aportado elementos. Revisa su estado en la sección de fuentes o espera al
                  siguiente ciclo de sincronización.
                </p>
              )}
            </EmptyState>
          ) : (
            <div className="items-list">
              {data.items.map((item) => (
                <ItemCard key={item.id} item={item} />
              ))}
            </div>
          )}

          <Pagination
            total={data.total}
            limit={PAGE_SIZE}
            offset={offset}
            onChange={(nextOffset) => applyPatch({ offset: nextOffset > 0 ? String(nextOffset) : '' }, true)}
          />
        </>
      )}
    </div>
  )
}
