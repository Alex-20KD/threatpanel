import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type AnchorHTMLAttributes,
  type MouseEvent,
  type ReactNode,
} from 'react'

interface Location {
  pathname: string
  search: string
}

interface RouterValue extends Location {
  navigate: (to: string, opts?: { replace?: boolean }) => void
}

const RouterContext = createContext<RouterValue | null>(null)

function currentLocation(): Location {
  return { pathname: window.location.pathname, search: window.location.search }
}

// Router mínimo basado en History API. La SPA se sirve con fallback a
// index.html para cualquier ruta sin extensión, así que las URLs profundas
// (/items/..., /stream?...) funcionan al recargar.
export function RouterProvider({ children }: { children: ReactNode }) {
  const [loc, setLoc] = useState<Location>(currentLocation)

  useEffect(() => {
    const onPop = () => setLoc(currentLocation())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  const navigate = useCallback((to: string, opts?: { replace?: boolean }) => {
    let next: string
    try {
      const url = new URL(to, window.location.origin)
      next = url.pathname + url.search
    } catch {
      next = to
    }
    try {
      if (opts?.replace) window.history.replaceState(null, '', next)
      else window.history.pushState(null, '', next)
    } catch {
      if (opts?.replace) window.location.replace(next)
      else window.location.assign(next)
      return
    }
    setLoc(currentLocation())
    if (!opts?.replace) window.scrollTo(0, 0)
  }, [])

  const value = useMemo<RouterValue>(() => ({ ...loc, navigate }), [loc, navigate])
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>
}

export function useRouter(): RouterValue {
  const value = useContext(RouterContext)
  if (!value) throw new Error('useRouter debe usarse dentro de RouterProvider')
  return value
}

interface LinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> {
  to: string
}

// Link navega en el cliente sin recargar la página; respeta clics con
// modificadores para abrir en pestaña nueva.
export function Link({ to, onClick, children, ...rest }: LinkProps) {
  const { navigate } = useRouter()
  const handleClick = (event: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(event)
    if (event.defaultPrevented) return
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    if (rest.target && rest.target !== '_self') return
    event.preventDefault()
    navigate(to)
  }
  return (
    <a href={to} onClick={handleClick} {...rest}>
      {children}
    </a>
  )
}
