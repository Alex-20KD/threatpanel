import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { api, errorMessage } from '../api'
import { formatRelative } from '../format'
import { useLiveEvents, useLiveMeta } from '../live'
import { Link, useRouter } from '../router'

type IconName = 'dashboard' | 'stream' | 'lookup' | 'kev' | 'attack' | 'sources' | 'alerts' | 'rules'

const ICONS: Record<IconName, ReactNode> = {
  dashboard: (
    <>
      <rect x="3" y="3" width="7" height="7" rx="1.5" />
      <rect x="14" y="3" width="7" height="7" rx="1.5" />
      <rect x="3" y="14" width="7" height="7" rx="1.5" />
      <rect x="14" y="14" width="7" height="7" rx="1.5" />
    </>
  ),
  stream: (
    <>
      <path d="M4 6h16" />
      <path d="M4 12h16" />
      <path d="M4 18h10" />
      <circle cx="19" cy="18" r="2" />
    </>
  ),
  lookup: (
    <>
      <circle cx="11" cy="11" r="7" />
      <path d="m20 20-3.5-3.5" />
    </>
  ),
  kev: (
    <>
      <path d="M12 3 4 6v6c0 4.5 3.2 7.7 8 9 4.8-1.3 8-4.5 8-9V6l-8-3Z" />
      <path d="M12 8v5" />
      <circle cx="12" cy="16" r="0.8" fill="currentColor" />
    </>
  ),
  attack: (
    <>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="5" />
      <circle cx="12" cy="12" r="1" fill="currentColor" />
      <path d="M12 3v3M12 18v3M3 12h3M18 12h3" />
    </>
  ),
  sources: (
    <>
      <path d="M4 11a9 9 0 0 1 9 9" />
      <path d="M4 4a16 16 0 0 1 16 16" />
      <circle cx="5" cy="19" r="1.2" fill="currentColor" />
    </>
  ),
  alerts: (
    <>
      <path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9" />
      <path d="M10 21h4" />
    </>
  ),
  rules: (
    <>
      <path d="M4 7h10M18 7h2M4 17h2M10 17h10" />
      <circle cx="16" cy="7" r="2" />
      <circle cx="8" cy="17" r="2" />
    </>
  ),
}

const NAV: Array<{ label: string; items: Array<{ to: string; label: string; icon: IconName }> }> = [
  {
    label: 'Inteligencia',
    items: [
      { to: '/', label: 'Panel', icon: 'dashboard' },
      { to: '/stream', label: 'Flujo de amenazas', icon: 'stream' },
      { to: '/lookup', label: 'Búsqueda IOC/CVE', icon: 'lookup' },
      { to: '/kev', label: 'Catálogo KEV', icon: 'kev' },
      { to: '/attack', label: 'MITRE ATT&CK', icon: 'attack' },
    ],
  },
  {
    label: 'Operación',
    items: [
      { to: '/sources', label: 'Fuentes', icon: 'sources' },
      { to: '/alerts', label: 'Alertas', icon: 'alerts' },
      { to: '/rules', label: 'Reglas', icon: 'rules' },
    ],
  },
]

function normalizePath(pathname: string): string {
  return pathname.length > 1 && pathname.endsWith('/') ? pathname.slice(0, -1) : pathname
}

function isActive(pathname: string, to: string): boolean {
  const path = normalizePath(pathname)
  if (to === '/') return path === '/'
  if (path === to || path.startsWith(`${to}/`)) return true
  return to === '/stream' && path.startsWith('/items/')
}

export function pageTitle(pathname: string): string {
  const path = normalizePath(pathname)
  if (path === '/') return 'Panel'
  if (path === '/stream') return 'Flujo de amenazas'
  if (path === '/lookup') return 'Búsqueda IOC / CVE'
  if (path.startsWith('/items/')) return 'Detalle del elemento'
  if (path === '/sources') return 'Fuentes de inteligencia'
  if (path === '/kev') return 'Catálogo CISA KEV'
  if (path === '/attack') return 'MITRE ATT&CK'
  if (path === '/alerts') return 'Alertas internas'
  if (path === '/rules') return 'Reglas de vigilancia'
  return 'Página no encontrada'
}

const LIVE_LABELS = {
  connecting: 'Conectando…',
  connected: 'En vivo',
  reconnecting: 'Reconectando…',
} as const

export function Layout({
  authRequired,
  version,
  onLogout,
  children,
}: {
  authRequired: boolean
  version: string
  onLogout: () => Promise<void>
  children: ReactNode
}) {
  const { pathname } = useRouter()
  const { status, lastEventAt } = useLiveMeta()
  const [unread, setUnread] = useState(0)
  const [loggingOut, setLoggingOut] = useState(false)
  const [logoutError, setLogoutError] = useState<string | null>(null)
  const title = pageTitle(pathname)

  useEffect(() => {
    document.title = title === 'Panel' ? 'ThreatPanel' : `${title} · ThreatPanel`
  }, [title])

  const refreshUnread = useCallback(async () => {
    try {
      const res = await api.alerts({ unread: true, limit: 1 })
      setUnread(res.unread)
    } catch {
      // El badge es auxiliar; si falla se reintentará con el próximo evento.
    }
  }, [])

  useEffect(() => {
    void refreshUnread()
  }, [refreshUnread])

  useLiveEvents(
    ['alerts'],
    (event) => {
      const data = event.data as { unread?: unknown } | null
      if (data && typeof data === 'object' && typeof data.unread === 'number') {
        setUnread(data.unread)
      } else {
        void refreshUnread()
      }
    },
    { debounceMs: 200 },
  )

  const handleLogout = async () => {
    if (loggingOut) return
    setLoggingOut(true)
    setLogoutError(null)
    try {
      await onLogout()
    } catch (err) {
      setLogoutError(errorMessage(err))
    } finally {
      setLoggingOut(false)
    }
  }

  const liveTitle = lastEventAt
    ? `Último evento ${formatRelative(new Date(lastEventAt).toISOString())}`
    : 'Conectando al flujo SSE /api/stream'

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main">
        Saltar al contenido
      </a>
      <aside className="sidebar">
        <div className="brand">
          <img className="brand-logo" src="/favicon.svg" width={34} height={34} alt="" />
          <div className="brand-text">
            <span className="brand-name">ThreatPanel</span>
            <span className="brand-sub">v{version}</span>
          </div>
        </div>
        <nav className="nav" aria-label="Navegación principal">
          {NAV.map((section) => (
            <div className="nav-section" key={section.label}>
              <p className="nav-section-label">{section.label}</p>
              <ul className="nav-list">
                {section.items.map((item) => {
                  const active = isActive(pathname, item.to)
                  return (
                    <li key={item.to}>
                      <Link
                        to={item.to}
                        className={`nav-link${active ? ' is-active' : ''}`}
                        aria-current={active ? 'page' : undefined}
                      >
                        <svg
                          className="nav-icon"
                          viewBox="0 0 24 24"
                          width="18"
                          height="18"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="1.8"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                          aria-hidden="true"
                        >
                          {ICONS[item.icon]}
                        </svg>
                        <span className="nav-label">{item.label}</span>
                        {item.to === '/alerts' && unread > 0 && (
                          <span className="nav-badge" aria-label={`${unread} alertas sin leer`}>
                            {unread > 99 ? '99+' : unread}
                          </span>
                        )}
                      </Link>
                    </li>
                  )
                })}
              </ul>
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <p className="sidebar-note">
            Datos directos de 11 fuentes.
            <br />
            SQLite local, sin intermediarios.
          </p>
          {authRequired && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={handleLogout} disabled={loggingOut}>
              {loggingOut ? 'Cerrando…' : 'Cerrar sesión'}
            </button>
          )}
          {logoutError && (
            <p className="sidebar-note text-warn" role="alert">
              {logoutError}
            </p>
          )}
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <h1 className="topbar-title">{title}</h1>
          <div className="topbar-right">
            <span className={`live-pill live-${status}`} title={liveTitle}>
              <span className="live-dot" aria-hidden="true" />
              {LIVE_LABELS[status]}
            </span>
            {authRequired && (
              <button type="button" className="btn btn-ghost btn-sm topbar-logout" onClick={handleLogout} disabled={loggingOut}>
                {loggingOut ? 'Cerrando…' : 'Salir'}
              </button>
            )}
          </div>
        </header>
        {logoutError && (
          <div className="banner banner-error topbar-error" role="alert">
            {logoutError}
          </div>
        )}
        <main id="main" className="content">
          {children}
        </main>
      </div>
    </div>
  )
}
