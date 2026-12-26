import { useCallback, useEffect, useState } from 'react'
import { ApiError, api, errorMessage, isAbortError, onUnauthorized } from './api'
import { Layout } from './components/Layout'
import { LoginPage } from './components/LoginPage'
import { LiveProvider } from './live'
import { AlertsPage } from './pages/AlertsPage'
import { AttackPage } from './pages/AttackPage'
import { DashboardPage } from './pages/DashboardPage'
import { ItemDetailPage } from './pages/ItemDetailPage'
import { KEVPage } from './pages/KEVPage'
import { LookupPage } from './pages/LookupPage'
import { NotFoundPage } from './pages/NotFoundPage'
import { RulesPage } from './pages/RulesPage'
import { SourcesPage } from './pages/SourcesPage'
import { StreamPage } from './pages/StreamPage'
import { RouterProvider, useRouter } from './router'
import { SourcesProvider } from './sources'
import type { AuthStatus } from './types'

interface AuthState {
  authRequired: boolean
  authenticated: boolean
  version: string
}

function toAuthState(status: AuthStatus): AuthState {
  return {
    authRequired: status.auth_required,
    authenticated: status.authenticated,
    version: status.version,
  }
}

function normalizePath(pathname: string): string {
  if (pathname.length > 1 && pathname.endsWith('/')) {
    const trimmed = pathname.replace(/\/+$/, '')
    return trimmed === '' ? '/' : trimmed
  }
  return pathname
}

function AppRoutes() {
  const { pathname } = useRouter()
  const path = normalizePath(pathname)

  switch (path) {
    case '/':
      return <DashboardPage />
    case '/stream':
      return <StreamPage />
    case '/lookup':
      return <LookupPage />
    case '/sources':
      return <SourcesPage />
    case '/kev':
      return <KEVPage />
    case '/attack':
      return <AttackPage />
    case '/alerts':
      return <AlertsPage />
    case '/rules':
      return <RulesPage />
    default:
      break
  }

  if (path.startsWith('/items/')) {
    const encoded = path.slice('/items/'.length)
    if (encoded && !encoded.includes('/')) {
      let id: string
      try {
        id = decodeURIComponent(encoded)
      } catch {
        return <NotFoundPage />
      }
      if (id) return <ItemDetailPage key={id} id={id} />
    }
  }

  return <NotFoundPage />
}

function AuthenticatedApp({
  auth,
  onLogout,
}: {
  auth: AuthState
  onLogout: () => Promise<void>
}) {
  return (
    <RouterProvider>
      <LiveProvider>
        <SourcesProvider>
          <Layout authRequired={auth.authRequired} version={auth.version} onLogout={onLogout}>
            <AppRoutes />
          </Layout>
        </SourcesProvider>
      </LiveProvider>
    </RouterProvider>
  )
}

export default function App() {
  const [auth, setAuth] = useState<AuthState | null>(null)
  const [checking, setChecking] = useState(true)
  const [checkError, setCheckError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    setChecking(true)
    setCheckError(null)
    api
      .authStatus(controller.signal)
      .then((status) => {
        if (controller.signal.aborted) return
        setAuth(toAuthState(status))
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || isAbortError(err)) return
        setCheckError(errorMessage(err))
      })
      .finally(() => {
        if (!controller.signal.aborted) setChecking(false)
      })
    return () => controller.abort()
  }, [reloadKey])

  // Cualquier 401 de la API (sesión caducada, contraseña cambiada, cookie
  // revocada) devuelve al login si la autenticación está habilitada.
  useEffect(
    () =>
      onUnauthorized(() => {
        setAuth((prev) =>
          prev && prev.authRequired && prev.authenticated ? { ...prev, authenticated: false } : prev,
        )
      }),
    [],
  )

  const logout = useCallback(async () => {
    try {
      await api.logout()
      setAuth((prev) => (prev ? { ...prev, authenticated: false } : prev))
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setAuth((prev) => (prev ? { ...prev, authenticated: false } : prev))
        return
      }
      throw err
    }
  }, [])

  const loginSucceeded = useCallback(() => {
    setAuth((prev) => (prev ? { ...prev, authenticated: true } : prev))
  }, [])

  if (checking && !auth) {
    return (
      <div className="auth-screen" role="status" aria-live="polite">
        <div className="auth-box">
          <img src="/favicon.svg" width={52} height={52} alt="" />
          <p>Cargando ThreatPanel…</p>
        </div>
      </div>
    )
  }

  if (!auth) {
    return (
      <div className="auth-screen">
        <div className="auth-box">
          <img src="/favicon.svg" width={52} height={52} alt="" />
          <p className="auth-error">{checkError ?? 'No se pudo conectar con el servidor'}</p>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => setReloadKey((n) => n + 1)}>
            Reintentar
          </button>
        </div>
      </div>
    )
  }

  if (auth.authRequired && !auth.authenticated) {
    return <LoginPage version={auth.version} onSuccess={loginSucceeded} />
  }

  return <AuthenticatedApp auth={auth} onLogout={logout} />
}
