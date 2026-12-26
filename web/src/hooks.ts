import { useCallback, useEffect, useRef, useState, type Dispatch, type SetStateAction } from 'react'
import { errorMessage, isAbortError } from './api'

export function useDebouncedValue<T>(value: T, delayMs: number): T {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), delayMs)
    return () => window.clearTimeout(id)
  }, [value, delayMs])
  return debounced
}

export interface FetchState<T> {
  data: T | null
  loading: boolean
  refreshing: boolean
  error: string | null
  reload: (silent?: boolean) => void
  setData: Dispatch<SetStateAction<T | null>>
}

interface Snapshot<T> {
  key: string
  data: T | null
  error: string | null
  loading: boolean
  refreshing: boolean
}

// useFetch ejecuta un fetcher cancelable asociado a una clave. Cuando la clave
// cambia se aborta la petición anterior, se ignoran respuestas obsoletas y los
// datos de la clave anterior dejan de exponerse de inmediato (sin parpadeo de
// resultados viejos bajo la nueva búsqueda). `reload(true)` refresca en segundo
// plano sin vaciar los datos.
export function useFetch<T>(key: string, fetcher: (signal: AbortSignal) => Promise<T>): FetchState<T> {
  const [snapshot, setSnapshot] = useState<Snapshot<T> | null>(null)

  const fetcherRef = useRef(fetcher)
  fetcherRef.current = fetcher
  const keyRef = useRef(key)
  keyRef.current = key
  const abortRef = useRef<AbortController | null>(null)
  const seqRef = useRef(0)

  const execute = useCallback((silent: boolean) => {
    abortRef.current?.abort()
    const seq = ++seqRef.current
    const requestKey = keyRef.current
    const controller = new AbortController()
    abortRef.current = controller

    setSnapshot((prev) => {
      const sameKey = prev?.key === requestKey
      return {
        key: requestKey,
        data: sameKey ? (prev?.data ?? null) : null,
        error: null,
        loading: !silent,
        refreshing: silent,
      }
    })

    void (async () => {
      try {
        const result = await fetcherRef.current(controller.signal)
        if (seqRef.current !== seq) return
        setSnapshot({
          key: requestKey,
          data: result,
          error: null,
          loading: false,
          refreshing: false,
        })
      } catch (err) {
        if (isAbortError(err) || seqRef.current !== seq) return
        setSnapshot((prev) => ({
          key: requestKey,
          data: prev?.key === requestKey ? (prev.data ?? null) : null,
          error: errorMessage(err),
          loading: false,
          refreshing: false,
        }))
      }
    })()
  }, [])

  useEffect(() => {
    execute(false)
  }, [key, execute])

  useEffect(
    () => () => {
      abortRef.current?.abort()
    },
    [],
  )

  const reload = useCallback((silent = true) => execute(silent), [execute])

  const setData = useCallback<Dispatch<SetStateAction<T | null>>>((action) => {
    const requestKey = keyRef.current
    setSnapshot((prev) => {
      if (!prev || prev.key !== requestKey) return prev
      const next =
        typeof action === 'function'
          ? (action as (current: T | null) => T | null)(prev.data ?? null)
          : action
      return { ...prev, data: next }
    })
  }, [])

  const current = snapshot && snapshot.key === key ? snapshot : null
  const data = current?.data ?? null
  const error = current?.error ?? null
  // Una clave nueva aún sin respuesta se considera en carga: el efecto
  // disparará la petición justo después de este render.
  const loading = current ? current.loading : true
  const refreshing = current?.refreshing ?? false

  return { data, loading, refreshing, error, reload, setData }
}
