import type {
  AlertListResponse,
  AuthStatus,
  GeoSummary,
  IOCLookup,
  Item,
  ItemDetail,
  ItemPage,
  KEVRecord,
  ListResponse,
  PruneResult,
  RulePayload,
  SourceState,
  Stats,
  Tactic,
  Technique,
  WatchRule,
} from './types'

export class ApiError extends Error {
  status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError'
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message
  if (err instanceof Error) return err.message
  return 'Error inesperado'
}

type UnauthorizedHandler = () => void
let unauthorizedHandler: UnauthorizedHandler | null = null

export function onUnauthorized(handler: UnauthorizedHandler): () => void {
  unauthorizedHandler = handler
  return () => {
    if (unauthorizedHandler === handler) unauthorizedHandler = null
  }
}

interface RequestOptions {
  method?: string
  body?: unknown
  signal?: AbortSignal
}

async function apiRequest<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  let body: string | undefined
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(opts.body)
  }

  let resp: Response
  try {
    resp = await fetch(path, {
      method: opts.method ?? 'GET',
      headers,
      body,
      credentials: 'same-origin',
      signal: opts.signal,
      cache: 'no-store',
    })
  } catch (err) {
    if (isAbortError(err)) throw err
    throw new ApiError(0, 'No se pudo conectar con el servidor')
  }

  let text = ''
  try {
    text = await resp.text()
  } catch (err) {
    if (isAbortError(err)) throw err
  }

  let data: unknown
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = undefined
    }
  }

  if (!resp.ok) {
    let message = `Error ${resp.status}`
    if (data && typeof data === 'object' && 'error' in data) {
      const detail = (data as { error?: unknown }).error
      if (typeof detail === 'string' && detail) message = detail
    }
    if (resp.status === 401 && unauthorizedHandler) unauthorizedHandler()
    throw new ApiError(resp.status, message)
  }

  return data as T
}

function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const sp = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue
    sp.set(key, String(value))
  }
  const s = sp.toString()
  return s ? `?${s}` : ''
}

export interface ItemsQuery {
  q?: string
  type?: string
  source_id?: string
  severity?: string
  triage?: string
  tag?: string
  cve?: string
  ioc?: string
  min_priority?: number
  sort?: string
  limit?: number
  offset?: number
}

export const api = {
  authStatus(signal?: AbortSignal): Promise<AuthStatus> {
    return apiRequest<AuthStatus>('/api/auth/status', { signal })
  },

  login(password: string): Promise<{ ok: boolean; authenticated: boolean; expires_at: string }> {
    return apiRequest('/api/auth/login', { method: 'POST', body: { password } })
  },

  logout(): Promise<{ ok: boolean }> {
    return apiRequest('/api/auth/logout', { method: 'POST' })
  },

  stats(signal?: AbortSignal): Promise<Stats> {
    return apiRequest<Stats>('/api/stats', { signal })
  },

  geo(signal?: AbortSignal): Promise<GeoSummary> {
    return apiRequest<GeoSummary>('/api/geo', { signal })
  },

  sources(signal?: AbortSignal): Promise<ListResponse<SourceState>> {
    return apiRequest<ListResponse<SourceState>>('/api/sources', { signal })
  },

  pollSource(id: string): Promise<{ status: string; source_id: string }> {
    return apiRequest(`/api/sources/${encodeURIComponent(id)}/poll`, { method: 'POST' })
  },

  prune(): Promise<PruneResult> {
    return apiRequest<PruneResult>('/api/prune', { method: 'POST' })
  },

  items(query: ItemsQuery, signal?: AbortSignal): Promise<ItemPage> {
    return apiRequest<ItemPage>(`/api/items${qs({ ...query })}`, { signal })
  },

  item(id: string, signal?: AbortSignal): Promise<ItemDetail> {
    return apiRequest<ItemDetail>(`/api/items/${encodeURIComponent(id)}`, { signal })
  },

  triage(id: string, status: string, note: string): Promise<Item> {
    return apiRequest<Item>(`/api/items/${encodeURIComponent(id)}/triage`, {
      method: 'PATCH',
      body: { status, note },
    })
  },

  lookup(q: string, limit = 100, signal?: AbortSignal): Promise<IOCLookup> {
    return apiRequest<IOCLookup>(`/api/lookup${qs({ q, limit })}`, { signal })
  },

  kev(q: string, limit = 100, signal?: AbortSignal): Promise<ListResponse<KEVRecord>> {
    return apiRequest<ListResponse<KEVRecord>>(`/api/kev${qs({ q, limit })}`, { signal })
  },

  tactics(signal?: AbortSignal): Promise<{ items: Tactic[] }> {
    return apiRequest<{ items: Tactic[] }>('/api/attack/tactics', { signal })
  },

  techniques(
    params: { q?: string; tactic?: string; limit?: number },
    signal?: AbortSignal,
  ): Promise<ListResponse<Technique>> {
    return apiRequest<ListResponse<Technique>>(`/api/attack/techniques${qs({ ...params })}`, { signal })
  },

  alerts(
    params: { unread?: boolean; limit?: number; offset?: number },
    signal?: AbortSignal,
  ): Promise<AlertListResponse> {
    return apiRequest<AlertListResponse>(
      `/api/alerts${qs({
        unread: params.unread ? 'true' : undefined,
        limit: params.limit,
        offset: params.offset,
      })}`,
      { signal },
    )
  },

  markAlertRead(id: string): Promise<{ ok: boolean }> {
    return apiRequest(`/api/alerts/${encodeURIComponent(id)}/read`, { method: 'POST' })
  },

  markAllAlertsRead(): Promise<{ ok: boolean; updated: number }> {
    return apiRequest('/api/alerts/read-all', { method: 'POST' })
  },

  rules(signal?: AbortSignal): Promise<ListResponse<WatchRule>> {
    return apiRequest<ListResponse<WatchRule>>('/api/rules', { signal })
  },

  createRule(payload: RulePayload): Promise<WatchRule> {
    return apiRequest<WatchRule>('/api/rules', { method: 'POST', body: payload })
  },

  updateRule(id: string, payload: RulePayload): Promise<WatchRule> {
    return apiRequest<WatchRule>(`/api/rules/${encodeURIComponent(id)}`, { method: 'PUT', body: payload })
  },

  deleteRule(id: string): Promise<{ ok: boolean }> {
    return apiRequest(`/api/rules/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },
}
