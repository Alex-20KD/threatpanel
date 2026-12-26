import { useMemo, useState, type FormEvent } from 'react'
import { api, errorMessage } from '../api'
import { Badge, EmptyState, ErrorBanner, Loading, Panel } from '../components/ui'
import { TYPE_LABELS, formatDateTime, label } from '../format'
import { useFetch } from '../hooks'
import { useSources } from '../sources'
import { TYPE_OPTIONS } from '../types'
import type { RulePayload, SourceState, WatchRule } from '../types'

interface Feedback {
  tone: 'ok' | 'err'
  text: string
}

function RuleForm({
  rule,
  sources,
  onSaved,
  onCancel,
}: {
  rule: WatchRule | null
  sources: SourceState[]
  onSaved: (saved: WatchRule, created: boolean) => void
  onCancel: () => void
}) {
  const [name, setName] = useState(rule?.name ?? '')
  const [keyword, setKeyword] = useState(rule?.keyword ?? '')
  const [type, setType] = useState(rule?.type ?? '')
  const [sourceId, setSourceId] = useState(rule?.source_id ?? '')
  const [minPriority, setMinPriority] = useState(String(rule?.min_priority ?? 0))
  const [enabled, setEnabled] = useState(rule?.enabled ?? true)
  const [saving, setSaving] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const sourceOptions = useMemo(
    () => [...sources].sort((a, b) => a.sort_order - b.sort_order),
    [sources],
  )
  const missingSource = sourceId !== '' && !sourceOptions.some((src) => src.source_id === sourceId)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (saving) return
    const trimmedName = name.trim()
    if (!trimmedName) {
      setErr('El nombre es obligatorio')
      return
    }
    const parsedMin = Number(minPriority.trim() === '' ? '0' : minPriority)
    if (!Number.isInteger(parsedMin) || parsedMin < 0 || parsedMin > 100) {
      setErr('La prioridad mínima debe ser un entero entre 0 y 100')
      return
    }
    const payload: RulePayload = {
      name: trimmedName,
      keyword: keyword.trim(),
      type,
      source_id: sourceId.trim(),
      min_priority: parsedMin,
      enabled,
    }
    setSaving(true)
    setErr(null)
    try {
      const saved = rule ? await api.updateRule(rule.id, payload) : await api.createRule(payload)
      onSaved(saved, rule === null)
    } catch (error) {
      setErr(errorMessage(error))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form className="rule-form" onSubmit={submit}>
      <div className="form-grid">
        <label className="field field-wide">
          <span>Nombre *</span>
          <input
            className="input"
            value={name}
            onChange={(event) => setName(event.target.value)}
            maxLength={120}
            required
            placeholder="Ransomware crítico"
          />
        </label>
        <label className="field field-wide">
          <span>Palabra clave</span>
          <input
            className="input"
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
            maxLength={200}
            placeholder="lockbit, CVE-2024-3400, dominio…"
          />
          <small className="hint">
            Busca sin distinguir mayúsculas en título, resumen, etiquetas, CVEs, IOCs y metadatos de malware, firma,
            grupo o víctima. Déjalo vacío para no filtrar por texto.
          </small>
        </label>
        <label className="field">
          <span>Tipo de elemento</span>
          <select className="select" value={type} onChange={(event) => setType(event.target.value)}>
            <option value="">Cualquier tipo</option>
            {TYPE_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {label(TYPE_LABELS, option)}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Fuente</span>
          <select className="select" value={sourceId} onChange={(event) => setSourceId(event.target.value)}>
            <option value="">Cualquier fuente</option>
            {missingSource && <option value={sourceId}>{sourceId} (actual)</option>}
            {sourceOptions.map((src) => (
              <option key={src.source_id} value={src.source_id}>
                {src.name} ({src.source_id})
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Prioridad mínima (0–100)</span>
          <input
            className="input"
            type="number"
            min={0}
            max={100}
            step={5}
            value={minPriority}
            onChange={(event) => setMinPriority(event.target.value)}
          />
        </label>
        <div className="field">
          <span>Estado</span>
          <label className="check">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(event) => setEnabled(event.target.checked)}
            />
            <span>Regla activa</span>
          </label>
        </div>
      </div>
      {err && (
        <div className="banner banner-error" role="alert">
          {err}
        </div>
      )}
      <div className="form-actions">
        <button type="submit" className="btn btn-primary btn-sm" disabled={saving}>
          {saving ? 'Guardando…' : rule ? 'Guardar cambios' : 'Crear regla'}
        </button>
        <button type="button" className="btn btn-ghost btn-sm" onClick={onCancel} disabled={saving}>
          Cancelar
        </button>
      </div>
    </form>
  )
}

function criteriaFor(rule: WatchRule, sourceName: string): string[] {
  const parts: string[] = []
  if (rule.keyword) parts.push(`Palabra clave: «${rule.keyword}»`)
  if (rule.type) parts.push(`Tipo: ${label(TYPE_LABELS, rule.type)}`)
  if (rule.source_id) parts.push(`Fuente: ${sourceName} (${rule.source_id})`)
  if (rule.min_priority > 0) parts.push(`Prioridad ≥ ${rule.min_priority}`)
  return parts
}

export function RulesPage() {
  const { data, loading, error, reload } = useFetch('rules', (signal) => api.rules(signal))
  const { sources } = useSources()

  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<WatchRule | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [feedback, setFeedback] = useState<Feedback | null>(null)

  const sourceNameOf = (sourceId: string) =>
    sources.find((src) => src.source_id === sourceId)?.name ?? sourceId

  const openCreate = () => {
    setEditing(null)
    setFormOpen(true)
    setFeedback(null)
  }

  const openEdit = (rule: WatchRule) => {
    setEditing(rule)
    setFormOpen(true)
    setFeedback(null)
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const closeForm = () => {
    setFormOpen(false)
    setEditing(null)
  }

  const handleSaved = (saved: WatchRule, created: boolean) => {
    closeForm()
    setFeedback({
      tone: 'ok',
      text: created ? `Regla «${saved.name}» creada.` : `Regla «${saved.name}» actualizada.`,
    })
    reload(true)
  }

  const toggle = async (rule: WatchRule) => {
    if (busyId) return
    setBusyId(rule.id)
    setFeedback(null)
    try {
      const payload: RulePayload = {
        name: rule.name,
        keyword: rule.keyword,
        type: rule.type,
        source_id: rule.source_id,
        min_priority: rule.min_priority,
        enabled: !rule.enabled,
      }
      const saved = await api.updateRule(rule.id, payload)
      if (editing?.id === rule.id) closeForm()
      setFeedback({
        tone: 'ok',
        text: `Regla «${saved.name}» ${saved.enabled ? 'activada' : 'pausada'}.`,
      })
      reload(true)
    } catch (err) {
      setFeedback({ tone: 'err', text: errorMessage(err) })
    } finally {
      setBusyId(null)
    }
  }

  const remove = async (rule: WatchRule) => {
    if (busyId) return
    if (!window.confirm(`¿Eliminar la regla «${rule.name}»? También se eliminarán sus alertas asociadas.`)) return
    setBusyId(rule.id)
    setFeedback(null)
    try {
      await api.deleteRule(rule.id)
      if (editing?.id === rule.id) closeForm()
      setFeedback({ tone: 'ok', text: `Regla «${rule.name}» eliminada.` })
      reload(true)
    } catch (err) {
      setFeedback({ tone: 'err', text: errorMessage(err) })
    } finally {
      setBusyId(null)
    }
  }

  const creating = formOpen && editing === null

  return (
    <div className="page-stack">
      <div className="page-head">
        <div>
          <h2 className="page-title">Reglas de vigilancia</h2>
          <p className="page-desc">
            Una regla genera una alerta interna cuando llega un elemento nuevo que cumple todos sus filtros. Sin
            filtros, coincide con cualquier elemento nuevo.
          </p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={openCreate}
            disabled={creating}
          >
            {creating ? 'Creando regla…' : 'Nueva regla'}
          </button>
        </div>
      </div>

      <div className="banner banner-info">
        Las reglas solo se evalúan con elementos nuevos llegados después de crearlas: el backfill inicial y las
        actualizaciones de elementos existentes no generan alertas. Las alertas viven únicamente en este panel.
      </div>

      {formOpen && (
        <Panel title={editing ? `Editar regla «${editing.name}»` : 'Nueva regla de vigilancia'}>
          <RuleForm
            key={editing?.id ?? 'new'}
            rule={editing}
            sources={sources}
            onSaved={handleSaved}
            onCancel={closeForm}
          />
        </Panel>
      )}

      {feedback && (
        <div
          className={`banner ${feedback.tone === 'ok' ? 'banner-ok' : 'banner-error'}`}
          role={feedback.tone === 'ok' ? 'status' : 'alert'}
        >
          {feedback.text}
        </div>
      )}

      {error && <ErrorBanner message={error} onRetry={() => reload(false)} />}
      {loading && !data && <Loading label="Cargando reglas…" />}

      {data && data.items.length === 0 && (
        <EmptyState title="Todavía no hay reglas de vigilancia">
          <p>
            Crea una regla con <em>Nueva regla</em> para recibir alertas internas cuando lleguen elementos nuevos que
            te interesen.
          </p>
        </EmptyState>
      )}

      {data && data.items.length > 0 && (
        <div className="stack">
          {data.items.map((rule) => {
            const criteria = criteriaFor(rule, sourceNameOf(rule.source_id))
            const busy = busyId === rule.id
            return (
              <article key={rule.id} className={`rule-card${rule.enabled ? '' : ' is-paused'}`}>
                <div className="rule-head">
                  <div className="rule-title">
                    <h3>{rule.name}</h3>
                    <Badge tone={rule.enabled ? 'ok' : 'neutral'}>{rule.enabled ? 'Activa' : 'Pausada'}</Badge>
                  </div>
                  <span className="muted small">Creada {formatDateTime(rule.created_at)}</span>
                </div>
                <div className="chip-row">
                  {criteria.length === 0 ? (
                    <span className="muted">Sin filtros: coincide con cualquier elemento nuevo.</span>
                  ) : (
                    criteria.map((part) => (
                      <span key={part} className="chip">
                        {part}
                      </span>
                    ))
                  )}
                </div>
                <div className="rule-actions">
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => openEdit(rule)}
                    disabled={busy}
                  >
                    Editar
                  </button>
                  <button
                    type="button"
                    className="btn btn-ghost btn-xs"
                    onClick={() => void toggle(rule)}
                    disabled={busyId !== null}
                  >
                    {busy ? 'Guardando…' : rule.enabled ? 'Pausar' : 'Activar'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger btn-xs"
                    onClick={() => void remove(rule)}
                    disabled={busyId !== null}
                  >
                    Eliminar
                  </button>
                </div>
              </article>
            )
          })}
        </div>
      )}
    </div>
  )
}
