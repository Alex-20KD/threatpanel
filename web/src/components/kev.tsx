import { formatDate, safeExternalUrl } from '../format'
import { Link } from '../router'
import type { KEVRecord } from '../types'
import { Badge } from './ui'

// KEVCard muestra una entrada del catálogo CISA KEV con su procedencia,
// acción requerida y enlaces (ficha NVD externa y búsqueda interna del CVE).
export function KEVCard({ record }: { record: KEVRecord }) {
  const known = (record.known_ransomware || '').trim()
  const hasRansomware = record.ransomware || known.toLowerCase() === 'known'
  const ransomwareDetail =
    known && known.toLowerCase() !== 'known' && known.toLowerCase() !== 'unknown' ? known : ''
  const nvdUrl = safeExternalUrl(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(record.cve_id)}`)

  return (
    <article className="kev-card">
      <div className="kev-head">
        <Link className="mono kev-cve" to={`/lookup?q=${encodeURIComponent(record.cve_id)}`}>
          {record.cve_id}
        </Link>
        {hasRansomware && (
          <Badge tone="warn">Ransomware conocido{ransomwareDetail ? `: ${ransomwareDetail}` : ''}</Badge>
        )}
        {record.cwes.map((cwe) => (
          <span key={cwe} className="chip">
            {cwe}
          </span>
        ))}
        {record.catalog_version && <span className="muted small kev-version">Catálogo {record.catalog_version}</span>}
      </div>
      <h3 className="kev-name">{record.name || record.cve_id}</h3>
      {(record.vendor || record.product) && (
        <p className="kev-vendor">{[record.vendor, record.product].filter(Boolean).join(' · ')}</p>
      )}
      {record.short_description && <p className="kev-desc">{record.short_description}</p>}
      {record.required_action && (
        <div className="kev-action">
          <span className="kev-label">Acción requerida</span>
          <p>{record.required_action}</p>
        </div>
      )}
      <dl className="kev-meta">
        <div>
          <dt>Añadido a KEV</dt>
          <dd>{formatDate(record.date_added)}</dd>
        </div>
        <div>
          <dt>Fecha límite</dt>
          <dd>{formatDate(record.due_date)}</dd>
        </div>
        {record.notes && (
          <div className="kev-notes">
            <dt>Notas</dt>
            <dd>{record.notes}</dd>
          </div>
        )}
      </dl>
      <div className="kev-links">
        {nvdUrl && (
          <a className="btn btn-ghost btn-xs" href={nvdUrl} target="_blank" rel="noopener noreferrer">
            Ficha NVD ↗
          </a>
        )}
        <Link className="btn btn-ghost btn-xs" to={`/lookup?q=${encodeURIComponent(record.cve_id)}`}>
          Buscar en el flujo
        </Link>
      </div>
    </article>
  )
}
