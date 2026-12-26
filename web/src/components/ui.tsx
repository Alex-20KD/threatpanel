import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  SEVERITY_LABELS,
  SOURCE_STATUS_LABELS,
  TRIAGE_LABELS,
  TYPE_LABELS,
  formatDateTime,
  formatNumber,
  formatPercent,
  formatRelative,
  label,
  priorityTone,
  severityTone,
  sourceStatusTone,
  triageTone,
  type Tone,
} from '../format'
import { Link } from '../router'
import { useSources } from '../sources'
import type { Item } from '../types'

export function Badge({
  tone = 'neutral',
  title,
  children,
}: {
  tone?: Tone
  title?: string
  children: ReactNode
}) {
  return (
    <span className={`badge tone-${tone}`} title={title}>
      {children}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge tone={severityTone(severity)}>{label(SEVERITY_LABELS, severity)}</Badge>
}

export function TriageBadge({ status }: { status: string }) {
  return <Badge tone={triageTone(status)}>Triage: {label(TRIAGE_LABELS, status)}</Badge>
}

export function SourceStatusBadge({ status }: { status: string }) {
  return (
    <span className={`status-pill tone-${sourceStatusTone(status)}`}>
      <span className="status-pill-dot" aria-hidden="true" />
      {label(SOURCE_STATUS_LABELS, status)}
    </span>
  )
}

export function Loading({ label: text = 'Cargando…' }: { label?: string }) {
  return (
    <div className="loading" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{text}</span>
    </div>
  )
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="banner banner-error" role="alert">
      <span>{message}</span>
      {onRetry && (
        <button type="button" className="btn btn-ghost btn-sm" onClick={onRetry}>
          Reintentar
        </button>
      )}
    </div>
  )
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <p className="empty-title">{title}</p>
      {children && <div className="empty-text">{children}</div>}
    </div>
  )
}

export function Panel({
  title,
  action,
  children,
  className,
}: {
  title?: ReactNode
  action?: ReactNode
  children: ReactNode
  className?: string
}) {
  return (
    <section className={`panel${className ? ` ${className}` : ''}`}>
      {(title || action) && (
        <header className="panel-head">
          {title && <h2 className="panel-title">{title}</h2>}
          {action && <div className="panel-action">{action}</div>}
        </header>
      )}
      <div className="panel-body">{children}</div>
    </section>
  )
}

export function Pagination({
  total,
  limit,
  offset,
  onChange,
}: {
  total: number
  limit: number
  offset: number
  onChange: (offset: number) => void
}) {
  if (total <= 0) return null
  const safeLimit = Math.max(1, limit)
  const pages = Math.max(1, Math.ceil(total / safeLimit))
  const page = Math.min(pages, Math.floor(offset / safeLimit) + 1)
  const from = offset + 1
  const to = Math.min(total, offset + safeLimit)
  return (
    <nav className="pagination" aria-label="Paginación">
      <span className="pagination-info">
        {formatNumber(from)}–{formatNumber(to)} de {formatNumber(total)}
      </span>
      <div className="pagination-controls">
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          disabled={offset <= 0}
          onClick={() => onChange(Math.max(0, offset - safeLimit))}
        >
          ← Anterior
        </button>
        <span className="pagination-page">
          Página {formatNumber(page)} de {formatNumber(pages)}
        </span>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          disabled={offset + safeLimit >= total}
          onClick={() => onChange(offset + safeLimit)}
        >
          Siguiente →
        </button>
      </div>
    </nav>
  )
}

export function CopyButton({ text, label: textLabel = 'Copiar' }: { text: string; label?: string }) {
  const [state, setState] = useState<'idle' | 'ok' | 'err'>('idle')
  const timerRef = useRef<number | undefined>(undefined)

  useEffect(
    () => () => {
      if (timerRef.current !== undefined) window.clearTimeout(timerRef.current)
    },
    [],
  )

  const copy = async () => {
    try {
      if (!navigator.clipboard) throw new Error('sin portapapeles')
      await navigator.clipboard.writeText(text)
      setState('ok')
    } catch {
      setState('err')
    }
    if (timerRef.current !== undefined) window.clearTimeout(timerRef.current)
    timerRef.current = window.setTimeout(() => setState('idle'), 1600)
  }

  return (
    <button type="button" className="btn btn-ghost btn-xs" onClick={copy} title="Copiar al portapapeles">
      {state === 'ok' ? 'Copiado' : state === 'err' ? 'No se pudo' : textLabel}
    </button>
  )
}

export function ItemCard({ item, showSummary = true }: { item: Item; showSummary?: boolean }) {
  const { nameOf } = useSources()
  const tone = priorityTone(item.priority)
  const hasEpss = typeof item.epss_score === 'number'
  return (
    <article className="item-card">
      <div className={`priority-box tone-${tone}`} title={`Prioridad de revisión ${item.priority}/100`}>
        <span className="priority-num">{item.priority}</span>
        <span className="priority-cap">prioridad</span>
      </div>
      <div className="item-body">
        <div className="item-top">
          <SeverityBadge severity={item.severity} />
          <TriageBadge status={item.triage_status} />
          <Badge>{label(TYPE_LABELS, item.type)}</Badge>
          {item.is_kev && (
            <Badge tone="danger" title="Incluido en el catálogo CISA KEV">
              KEV
            </Badge>
          )}
          {item.kev_ransomware && <Badge tone="warn">Ransomware</Badge>}
          {hasEpss && (
            <Badge
              tone="info"
              title={`EPSS ${formatPercent(item.epss_score ?? 0, 2)} · percentil ${
                typeof item.epss_percentile === 'number' ? formatPercent(item.epss_percentile, 1) : '—'
              }`}
            >
              EPSS {formatPercent(item.epss_score ?? 0, 1)}
            </Badge>
          )}
          <span className="item-source">{nameOf(item.source_id)}</span>
        </div>
        <h3 className="item-title">
          <Link to={`/items/${encodeURIComponent(item.id)}`}>{item.title || '(sin título)'}</Link>
        </h3>
        {showSummary && item.summary && <p className="item-summary">{item.summary}</p>}
        <div className="item-foot">
          <span title={formatDateTime(item.published_at)}>Publicado {formatRelative(item.published_at)}</span>
          <span title={formatDateTime(item.ingested_at)}>Ingerido {formatRelative(item.ingested_at)}</span>
          {item.cves.length > 0 && (
            <span className="item-foot-group">
              {item.cves.slice(0, 3).map((cve) => (
                <Link key={cve} className="chip chip-cve" to={`/lookup?q=${encodeURIComponent(cve)}`}>
                  {cve}
                </Link>
              ))}
              {item.cves.length > 3 && <span className="chip-more">+{item.cves.length - 3}</span>}
            </span>
          )}
          {item.iocs.length > 0 && (
            <span>
              {item.iocs.length} IOC{item.iocs.length === 1 ? '' : 's'}
            </span>
          )}
          {item.tags.slice(0, 4).map((tag) => (
            <span key={tag} className="chip">
              {tag}
            </span>
          ))}
        </div>
      </div>
    </article>
  )
}
