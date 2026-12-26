import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'

export type LiveStatus = 'connecting' | 'connected' | 'reconnecting'

export interface LiveEvent {
  name: string
  data: unknown
  at: number
}

type Listener = (event: LiveEvent) => void

interface LiveActionsValue {
  on: (name: string, listener: Listener) => () => void
  emitLocal: (name: string, data?: unknown) => void
}

interface LiveMetaValue {
  status: LiveStatus
  lastEventAt: number | null
  resyncToken: number
}

const LiveActionsContext = createContext<LiveActionsValue | null>(null)
const LiveMetaContext = createContext<LiveMetaValue | null>(null)
const LiveResyncContext = createContext<number>(0)

const SSE_EVENTS = ['ready', 'source', 'items', 'alerts', 'catalog', 'prune'] as const

// LiveProvider mantiene una única conexión EventSource a /api/stream y
// reparte los eventos entre las vistas suscritas. El navegador reconecta solo
// respetando `retry: 3000`; al recibir de nuevo `ready` se incrementa
// resyncToken para que las vistas recarguen datos por REST y reconcilien.
export function LiveProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<LiveStatus>('connecting')
  const [lastEventAt, setLastEventAt] = useState<number | null>(null)
  const [resyncToken, setResyncToken] = useState(0)
  const listenersRef = useRef<Map<string, Set<Listener>>>(new Map())

  const emit = useCallback((name: string, data: unknown) => {
    const event: LiveEvent = { name, data, at: Date.now() }
    setLastEventAt(event.at)
    for (const key of [name, '*']) {
      const listeners = listenersRef.current.get(key)
      if (!listeners) continue
      for (const listener of Array.from(listeners)) {
        try {
          listener(event)
        } catch (err) {
          console.error('Error en un listener SSE', err)
        }
      }
    }
  }, [])

  const on = useCallback((name: string, listener: Listener) => {
    let listeners = listenersRef.current.get(name)
    if (!listeners) {
      listeners = new Set()
      listenersRef.current.set(name, listeners)
    }
    listeners.add(listener)
    return () => {
      const current = listenersRef.current.get(name)
      if (!current) return
      current.delete(listener)
      if (current.size === 0) listenersRef.current.delete(name)
    }
  }, [])

  useEffect(() => {
    const source = new EventSource('/api/stream')
    let hadReady = false
    const handlers: Array<[string, (event: Event) => void]> = []

    for (const name of SSE_EVENTS) {
      const handler = (event: Event) => {
        const message = event as MessageEvent<string>
        let data: unknown = null
        if (typeof message.data === 'string' && message.data !== '') {
          try {
            data = JSON.parse(message.data)
          } catch {
            data = null
          }
        }
        if (name === 'ready') {
          setStatus('connected')
          if (hadReady) setResyncToken((n) => n + 1)
          hadReady = true
        }
        emit(name, data)
      }
      source.addEventListener(name, handler)
      handlers.push([name, handler])
    }

    source.onerror = () => {
      // readyState CONNECTING: el navegador reintentará con retry: 3000.
      // CLOSED: el stream se cerró de forma definitiva (p. ej. 401); se
      // muestra como reconexión pendiente y se ofrecerá volver a autenticarse.
      setStatus('reconnecting')
    }

    return () => {
      for (const [name, handler] of handlers) source.removeEventListener(name, handler)
      source.close()
    }
  }, [emit])

  const actions = useMemo<LiveActionsValue>(
    () => ({ on, emitLocal: (name, data) => emit(name, data ?? null) }),
    [on, emit],
  )
  const meta = useMemo<LiveMetaValue>(
    () => ({ status, lastEventAt, resyncToken }),
    [status, lastEventAt, resyncToken],
  )

  return (
    <LiveActionsContext.Provider value={actions}>
      <LiveMetaContext.Provider value={meta}>
        <LiveResyncContext.Provider value={resyncToken}>{children}</LiveResyncContext.Provider>
      </LiveMetaContext.Provider>
    </LiveActionsContext.Provider>
  )
}

export function useLiveActions(): LiveActionsValue {
  const value = useContext(LiveActionsContext)
  if (!value) throw new Error('useLiveActions debe usarse dentro de LiveProvider')
  return value
}

export function useLiveMeta(): LiveMetaValue {
  const value = useContext(LiveMetaContext)
  if (!value) throw new Error('useLiveMeta debe usarse dentro de LiveProvider')
  return value
}

export function useLiveResync(): number {
  return useContext(LiveResyncContext)
}

// useLiveEvents suscribe un handler a uno o varios eventos SSE (o '*') con
// debounce opcional. Al reconectar (cambio de resyncToken) también se invoca
// con un evento sintético `ready` para que la vista recargue por REST.
export function useLiveEvents(
  names: string[],
  handler: (event: LiveEvent) => void,
  opts?: { debounceMs?: number; resync?: boolean },
): void {
  const { on } = useLiveActions()
  const resyncToken = useLiveResync()
  const handlerRef = useRef(handler)
  handlerRef.current = handler
  const namesKey = names.join('|')
  const debounceMs = opts?.debounceMs ?? 0
  const resync = opts?.resync ?? true
  const timerRef = useRef<number | undefined>(undefined)

  const schedule = useCallback(
    (event: LiveEvent) => {
      if (debounceMs <= 0) {
        handlerRef.current(event)
        return
      }
      if (timerRef.current !== undefined) window.clearTimeout(timerRef.current)
      timerRef.current = window.setTimeout(() => {
        timerRef.current = undefined
        handlerRef.current(event)
      }, debounceMs)
    },
    [debounceMs],
  )

  useEffect(() => {
    const subscriptions = namesKey
      .split('|')
      .filter(Boolean)
      .map((name) => on(name, schedule))
    return () => {
      for (const unsubscribe of subscriptions) unsubscribe()
      if (timerRef.current !== undefined) {
        window.clearTimeout(timerRef.current)
        timerRef.current = undefined
      }
    }
  }, [on, namesKey, schedule])

  const resyncRef = useRef(resyncToken)
  useEffect(() => {
    if (!resync || resyncToken === resyncRef.current) return
    resyncRef.current = resyncToken
    schedule({ name: 'ready', data: null, at: Date.now() })
  }, [resyncToken, resync, schedule])
}
