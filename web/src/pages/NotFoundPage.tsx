import { EmptyState } from '../components/ui'
import { Link } from '../router'

export function NotFoundPage() {
  return (
    <div className="page-stack">
      <EmptyState title="Página no encontrada">
        <p>La ruta solicitada no existe en ThreatPanel.</p>
        <Link className="btn btn-primary btn-sm" to="/">
          Volver al panel
        </Link>
      </EmptyState>
    </div>
  )
}
