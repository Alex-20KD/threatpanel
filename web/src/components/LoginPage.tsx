import { useEffect, type FormEvent, useState } from 'react'
import { api, errorMessage } from '../api'

export function LoginPage({ version, onSuccess }: { version: string; onSuccess: () => void }) {
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    document.title = 'Acceso · ThreatPanel'
  }, [])

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (!password || busy) return
    setBusy(true)
    setError(null)
    try {
      const res = await api.login(password)
      if (res.ok) {
        setPassword('')
        onSuccess()
      } else {
        setError('No se pudo iniciar sesión')
      }
    } catch (err) {
      setError(errorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-screen">
      <form className="login-card" onSubmit={submit}>
        <div className="login-brand">
          <img src="/favicon.svg" width={46} height={46} alt="" />
          <div>
            <h1>ThreatPanel</h1>
            <p>Inteligencia de amenazas autoalojada</p>
          </div>
        </div>
        <p className="login-note">
          Este panel requiere contraseña. La sesión se guarda en una cookie <code>HttpOnly</code> durante 24 horas y
          los intentos fallidos se limitan por IP.
        </p>
        <label className="field">
          <span>Contraseña</span>
          <input
            className="input"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoFocus
            autoComplete="current-password"
            required
            disabled={busy}
          />
        </label>
        {error && (
          <div className="banner banner-error" role="alert">
            {error}
          </div>
        )}
        <button className="btn btn-primary login-submit" type="submit" disabled={busy || !password}>
          {busy ? 'Comprobando…' : 'Entrar'}
        </button>
        <p className="login-foot">Versión {version}</p>
      </form>
    </div>
  )
}
