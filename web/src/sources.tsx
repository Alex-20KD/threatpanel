import { createContext, useContext, useMemo, type ReactNode } from 'react'
import { api } from './api'
import { useFetch } from './hooks'
import { useLiveEvents } from './live'
import type { ListResponse, SourceState } from './types'

interface SourcesValue {
  sources: SourceState[]
  loading: boolean
  refreshing: boolean
  error: string | null
  byId: (id: string) => SourceState | undefined
  nameOf: (id: string) => string
  refresh: (silent?: boolean) => void
}

const SourcesContext = createContext<SourcesValue | null>(null)

// SourcesProvider carga el catálogo de fuentes una vez y lo mantiene al día
// con los eventos SSE de estado de fuente, catálogos y poda.
export function SourcesProvider({ children }: { children: ReactNode }) {
  const { data, loading, refreshing, error, reload } = useFetch<ListResponse<SourceState>>(
    'sources',
    (signal) => api.sources(signal),
  )

  useLiveEvents(['source', 'catalog', 'prune'], () => reload(true), { debounceMs: 500 })

  const value = useMemo<SourcesValue>(() => {
    const items = data?.items ?? []
    const map = new Map(items.map((src) => [src.source_id, src]))
    return {
      sources: items,
      loading,
      refreshing,
      error,
      byId: (id) => map.get(id),
      nameOf: (id) => map.get(id)?.name ?? id,
      refresh: reload,
    }
  }, [data, loading, refreshing, error, reload])

  return <SourcesContext.Provider value={value}>{children}</SourcesContext.Provider>
}

export function useSources(): SourcesValue {
  const value = useContext(SourcesContext)
  if (!value) throw new Error('useSources debe usarse dentro de SourcesProvider')
  return value
}
