import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.css'

const container = document.getElementById('root')
if (!container) {
  throw new Error('ThreatPanel: no se encontró el contenedor #root')
}

// Sin StrictMode a propósito: evita abrir dos conexiones SSE en desarrollo
// (el doble montaje de efectos de React reconstruye LiveProvider).
createRoot(container).render(<App />)
