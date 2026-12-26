import { useEffect, useState, type FormEvent } from 'react'
import { api } from '../api'
import { Badge, EmptyState, ErrorBanner, ItemCard, Loading, Panel } from '../components/ui'
import { formatNumber, iocKindLabel } from '../format'
import { useFetch } from '../hooks'
import { useLiveEvents } from '../live'
import { Link, useRouter } from '../router'

const EXAMPLES = [
  'CVE-2021-44228',
  '8.8.8.8',
  'https://example.com/login',
  '44d88612fea8a8f36de82e1278abb02f',
]

export function LookupPage() {
  const { search, navigate } = useRouter()
  const q = (new URLSearchParams(search).get('q') ?? '').trim()
  const [input, setInput] = useState(q)

  useEffect(() => {
    setInput(q)
  }, [q])

  const { data, loading, error, reload } = useFetch(`lookup:${q}`, (signal) =>
    q ? api.lookup(q, 100, signal) : Promise.resolve(null),
  )

  useLiveEvents(
    ['items', 'source', 'catalog'],
    () => {
      if (q) reload(true)
    },
    { debounceMs: 600 },
  )

  const submitValue = (value: string) => {
    const trimmed = value.trim()
    if (!trimmed) return
    setInput(trimmed)
    navigate(`/lookup?q=${encodeURIComponent(trimmed)}`)
  }

  const onSubmit = (event: FormEvent) => {
    event.preventDefault()
    submitValue(input)
  }

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Búsqueda de IOC / CVE</h2>
          <p className="page-desc">
            Normaliza un indicador o CVE y localiza todos los elementos del flujo que lo contienen, con su
            procedencia y prioridad.
          </p>
        </div>
      </div>

      <Panel>
        <form className="lookup-form" onSubmit={onSubmit}>
          <label className="field field-search">
            <span>Indicador o CVE</span>
            <input
              className="input"
              type="search"
              placeholder="CVE-2024-3400, dominio, URL, IP, hash MD5/SHA-1/SHA-256/512, email…"
              value={input}
              onChange={(event) => setInput(event.target.value)}
              maxLength={2048}
              autoFocus
            />
          </label>
          <button type="submit" className="btn btn-primary" disabled={!input.trim()}>
            Buscar
          </button>
        </form>
        <div className="examples">
          <span className="muted small">Ejemplos:</span>
          {EXAMPLES.map((example) => (
            <button
              key={example}
              type="button"
              className="chip chip-btn"
              onClick={() => submitValue(example)}
            >
              {example}
            </button>
          ))}
        </div>
      </Panel>

      {!q && (
        <Panel title="¿Qué puedes buscar?">
          <ul className="plain-list">
            <li>
              <strong>CVEs</strong>: cualquier identificador <code>CVE-AAAA-NNNN</code>. Encuentra el elemento y su
              enriquecimiento KEV/EPSS.
            </li>
            <li>
              <strong>URLs</strong>: se normalizan esquema, host, ruta y consulta; además se indexa el dominio
              derivado.
            </li>
            <li>
              <strong>Dominios e IPs</strong>: dominios sin esquema, IPv4/IPv6 y <code>IP:puerto</code>.
            </li>
            <li>
              <strong>Hashes</strong>: MD5, SHA-1, SHA-256 o SHA-512 en hexadecimal.
            </li>
            <li>
              <strong>Emails</strong>: direcciones de correo completas.
            </li>
          </ul>
        </Panel>
      )}

      {q && error && (
        <>
          <ErrorBanner message={error} />
          <p className="muted small">
            Revisa el formato del indicador o prueba con un ejemplo. También puedes buscar texto libre en el{' '}
            <Link to="/stream">flujo de amenazas</Link>.
          </p>
        </>
      )}

      {q && loading && !data && <Loading label="Resolviendo indicador…" />}

      {q && data && (
        <>
          <Panel title={`Resultados (${formatNumber(data.total)})`}>
            <dl className="lookup-meta">
              <div>
                <dt>Entrada</dt>
                <dd>
                  <code className="break">{data.input}</code>
                </dd>
              </div>
              <div>
                <dt>Tipo detectado</dt>
                <dd>
                  <Badge tone="info">{iocKindLabel(data.kind)}</Badge>
                </dd>
              </div>
              <div>
                <dt>Forma normalizada</dt>
                <dd>
                  <code className="break">{data.normalized}</code>
                </dd>
              </div>
            </dl>
            {data.total > data.items.length && (
              <p className="muted small">
                Se muestran {data.items.length} de {formatNumber(data.total)} elementos ordenados por prioridad.
                Acota la búsqueda desde el <Link to="/stream">flujo</Link>.
              </p>
            )}
            <div className="lookup-actions">
              <Link className="btn btn-ghost btn-xs" to={`/stream?q=${encodeURIComponent(data.normalized)}`}>
                Buscar en el texto del flujo →
              </Link>
            </div>
          </Panel>

          {data.items.length === 0 ? (
            <EmptyState title="Sin coincidencias en el flujo">
              <p>
                Ningún elemento retenido contiene <code>{data.normalized}</code>. Puede que aún no se haya
                ingerido o que haya caducado por la retención.
              </p>
            </EmptyState>
          ) : (
            <div className="items-list">
              {data.items.map((item) => (
                <ItemCard key={item.id} item={item} />
              ))}
            </div>
          )}
        </>
      )}
    </div>
  )
}
