// Utilidades de formato y etiquetas en español.

export type Tone = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'neutral' | 'ok' | 'warn' | 'danger'

export const TYPE_LABELS: Record<string, string> = {
  exploited_vulnerability: 'Vulnerabilidad explotada',
  vulnerability: 'Vulnerabilidad',
  campaign: 'Campaña',
  c2: 'Infraestructura C2',
  malware: 'Malware',
  malicious_url: 'URL maliciosa',
  phishing: 'Phishing',
  ransomware: 'Ransomware',
  advisory: 'Aviso',
}

export const SEVERITY_LABELS: Record<string, string> = {
  critical: 'Crítica',
  high: 'Alta',
  medium: 'Media',
  low: 'Baja',
  info: 'Info',
}

export const TRIAGE_LABELS: Record<string, string> = {
  new: 'Nuevo',
  reviewing: 'En revisión',
  relevant: 'Relevante',
  dismissed: 'Descartado',
}

export const SOURCE_STATUS_LABELS: Record<string, string> = {
  pending: 'Pendiente',
  ok: 'OK',
  error: 'Error',
  backoff: 'Backoff',
  rate_limited: 'Límite de tasa',
  auth_error: 'Error de autenticación',
  needs_credentials: 'Falta credencial',
  disabled: 'Deshabilitada',
}

export const CATEGORY_LABELS: Record<string, string> = {
  vulnerabilities: 'Vulnerabilidades',
  iocs: 'IOCs',
  phishing: 'Phishing',
  ransomware: 'Ransomware',
  advisories: 'Avisos',
  attack: 'MITRE ATT&CK',
  enrichment: 'Enriquecimiento',
}

export const FEED_KIND_LABELS: Record<string, string> = {
  catalog: 'Catálogo',
  stream: 'Flujo',
  enrichment: 'Enriquecimiento',
}

export const IOC_KIND_LABELS: Record<string, string> = {
  cve: 'CVE',
  url: 'URL',
  domain: 'Dominio',
  ip: 'IP',
  'ip:port': 'IP:puerto',
  md5: 'MD5',
  sha1: 'SHA-1',
  sha256: 'SHA-256',
  sha512: 'SHA-512',
  email: 'Email',
  other: 'Otro',
}

export const SORT_LABELS: Record<string, string> = {
  priority: 'Prioridad',
  published: 'Publicación',
  ingested: 'Ingesta',
}

export function label(map: Record<string, string>, key: string | undefined | null): string {
  if (!key) return '—'
  return map[key] ?? key
}

export function severityTone(severity: string): Tone {
  switch (severity) {
    case 'critical':
      return 'critical'
    case 'high':
      return 'high'
    case 'medium':
      return 'medium'
    case 'low':
      return 'low'
    default:
      return 'info'
  }
}

export function priorityTone(priority: number): Tone {
  if (priority >= 80) return 'critical'
  if (priority >= 60) return 'high'
  if (priority >= 40) return 'medium'
  if (priority >= 20) return 'low'
  return 'info'
}

export function triageTone(status: string): Tone {
  switch (status) {
    case 'relevant':
      return 'ok'
    case 'reviewing':
      return 'warn'
    case 'dismissed':
      return 'neutral'
    case 'new':
    default:
      return 'info'
  }
}

export function sourceStatusTone(status: string): Tone {
  switch (status) {
    case 'ok':
      return 'ok'
    case 'error':
    case 'auth_error':
      return 'danger'
    case 'backoff':
    case 'rate_limited':
    case 'needs_credentials':
      return 'warn'
    case 'pending':
      return 'info'
    case 'disabled':
    default:
      return 'neutral'
  }
}

export function iocKindLabel(kind: string): string {
  return IOC_KIND_LABELS[kind] ?? kind
}

const numberFormat = new Intl.NumberFormat('es-ES')

export function formatNumber(n: number): string {
  return numberFormat.format(n)
}

export function formatPercent(v: number, digits = 1): string {
  if (!Number.isFinite(v)) return '—'
  return `${(v * 100).toFixed(digits)} %`
}

export function formatInterval(seconds: number): string {
  if (!seconds || seconds <= 0) return '—'
  if (seconds % 86400 === 0) return `${seconds / 86400} d`
  if (seconds % 3600 === 0) return `${seconds / 3600} h`
  if (seconds % 60 === 0) return `${seconds / 60} min`
  return `${seconds} s`
}

export function formatDurationMs(ms: number): string {
  if (!ms || ms <= 0) return '—'
  if (ms < 1000) return `${ms} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

function parseDate(value: string | undefined | null): Date | null {
  if (!value) return null
  const d = new Date(value)
  if (Number.isNaN(d.getTime())) return null
  return d
}

const dateTimeFormat = new Intl.DateTimeFormat('es-ES', {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
})

const dateFormat = new Intl.DateTimeFormat('es-ES', {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
})

const relativeFormat = new Intl.RelativeTimeFormat('es', { numeric: 'auto' })

export function formatDateTime(value: string | undefined | null): string {
  const d = parseDate(value)
  return d ? dateTimeFormat.format(d) : '—'
}

const dateOnlyFormat = new Intl.DateTimeFormat('es-ES', {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
  timeZone: 'UTC',
})

export function formatDate(value: string | undefined | null): string {
  if (!value) return '—'
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    const d = new Date(`${value}T00:00:00Z`)
    return Number.isNaN(d.getTime()) ? value : dateOnlyFormat.format(d)
  }
  const d = parseDate(value)
  return d ? dateFormat.format(d) : '—'
}

export function formatRelative(value: string | undefined | null): string {
  const d = parseDate(value)
  if (!d) return '—'
  const diffMs = d.getTime() - Date.now()
  const abs = Math.abs(diffMs)
  const sign = diffMs < 0 ? -1 : 1
  if (abs < 60_000) return 'ahora mismo'
  if (abs < 3_600_000) return relativeFormat.format(sign * Math.round(abs / 60_000), 'minute')
  if (abs < 86_400_000) return relativeFormat.format(sign * Math.round(abs / 3_600_000), 'hour')
  if (abs < 30 * 86_400_000) return relativeFormat.format(sign * Math.round(abs / 86_400_000), 'day')
  if (abs < 365 * 86_400_000) return relativeFormat.format(sign * Math.round(abs / (30 * 86_400_000)), 'month')
  return relativeFormat.format(sign * Math.round(abs / (365 * 86_400_000)), 'year')
}

// safeExternalUrl only accepts http(s) URLs so untrusted data can never
// produce javascript:/data: links.
export function safeExternalUrl(raw: string | undefined | null): string | undefined {
  if (!raw) return undefined
  try {
    const u = new URL(raw)
    if (u.protocol === 'http:' || u.protocol === 'https:') return u.toString()
  } catch {
    // URL inválida: se ignora
  }
  return undefined
}

export function prettyJSON(value: unknown): string {
  if (typeof value === 'string') return value
  try {
    return JSON.stringify(value, null, 2) ?? String(value)
  } catch {
    return String(value)
  }
}

export function isPrimitive(value: unknown): value is string | number | boolean | null | undefined {
  return value === null || value === undefined || ['string', 'number', 'boolean'].includes(typeof value)
}

export function humanKey(key: string): string {
  return key.replace(/_/g, ' ')
}

export function truncate(text: string, max: number): string {
  if (text.length <= max) return text
  return `${text.slice(0, Math.max(0, max - 1))}…`
}
