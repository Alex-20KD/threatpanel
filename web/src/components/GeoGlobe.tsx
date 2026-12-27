import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react'
import { geoCentroid, geoGraticule10, geoOrthographic, geoPath } from 'd3-geo'
import type { FeatureCollection, Geometry } from 'geojson'
import type { GeometryCollection, Topology } from 'topojson-specification'
import { feature } from 'topojson-client'
import worldTopology from 'world-atlas/countries-110m.json'
import { COUNTRY_GEO } from '../countryGeo'
import { formatNumber } from '../format'
import type { GeoCountry } from '../types'

const WIDTH = 520
const HEIGHT = 520
const CENTER_X = WIDTH / 2
const CENTER_Y = HEIGHT / 2
const RADIUS = 218
const INITIAL_ROTATION: [number, number] = [28, -16]
const MAX_LAT = 72
const TAU = Math.PI * 2

// Rotación automática: una vuelta completa tarda unos 100 segundos. El bucle
// va a ~60 fps y nunca se pausa al pasar el ratón, arrastrar o seleccionar.
const AUTO_ROTATE_DEG_PER_SEC = 3.6
const FRAME_INTERVAL_MS = 16
const INERTIA_TAU_SECONDS = 0.85
const MAX_INERTIA_DEG_PER_SEC = 300

// Trazas de ataque ilustrativas: llegan desde el borde del globo al país
// reportado (las fuentes no publican el país de origen del atacante).
const MAX_ATTACKS = 8
const ATTACK_ACTIVE_FRACTION = 0.62
const ATTACK_MIN_PERIOD = 3.9
const ATTACK_PERIOD_SPREAD = 1.7
const ATTACK_TAIL_LENGTH = 0.34
const ATTACK_HEAD_LENGTH = 0.16

type AttackKind = 'ransomware' | 'phishing' | 'mixed'

const ARC_COLORS: Record<AttackKind, string> = {
  ransomware: '#ff5ca8',
  phishing: '#ffd166',
  mixed: '#f0abfc',
}

const topology = worldTopology as unknown as Topology
const countriesObject = topology.objects.countries as GeometryCollection
const world = feature(topology, countriesObject) as FeatureCollection<Geometry, { name?: string }>
const GRATICULE = geoGraticule10()

// El atlas world-atlas identifica los países con su código numérico ISO 3166-1.
// Construimos el índice inverso para relacionarlo con los códigos alpha-2 de la API.
const NUMERIC_TO_ALPHA2: Record<string, string> = {}
for (const [code, info] of Object.entries(COUNTRY_GEO)) {
  NUMERIC_TO_ALPHA2[info.n] = code
}

interface CountryShape {
  id: string
  name: string
  feature: (typeof world.features)[number]
  centroid: [number, number]
}

const SHAPES: CountryShape[] = world.features.map((f, index) => ({
  id: typeof f.id === 'string' ? f.id : `feat-${index}`,
  name: f.properties?.name ?? '',
  feature: f,
  centroid: geoCentroid(f) as [number, number],
}))

interface Point {
  x: number
  y: number
}

interface AttackArc {
  code: string
  kind: AttackKind
  color: string
  p0: Point
  p1: Point
  p2: Point
  radius: number
  period: number
  offset: number
  fullPath: string
}

interface ArcSpark {
  x: number
  y: number
  r: number
  opacity: number
}

interface ArcView {
  baseOpacity: number
  headTrailPath: string | null
  tailTrailPath: string | null
  arrow: string | null
  head: Point | null
  sparks: ArcSpark[]
  launch: { radius: number; opacity: number } | null
  impactRings: Array<{ radius: number; opacity: number }>
  impactFlash: { radius: number; opacity: number } | null
}

// isVisible usa la distancia angular entre el centro visible del globo y un
// punto para descartar la cara oculta del planeta (d3 proyecta ambos lados).
function isVisible(lon: number, lat: number, centerLon: number, centerLat: number): boolean {
  const toRad = Math.PI / 180
  const phi1 = centerLat * toRad
  const phi2 = lat * toRad
  const deltaLon = (lon - centerLon) * toRad
  const cos =
    Math.sin(phi1) * Math.sin(phi2) + Math.cos(phi1) * Math.cos(phi2) * Math.cos(deltaLon)
  return cos > 0.06
}

function markerKind(country: GeoCountry): AttackKind {
  if (country.ransomware > 0 && country.phishing > 0) return 'mixed'
  if (country.phishing > 0) return 'phishing'
  return 'ransomware'
}

function markerLabel(country: GeoCountry): string {
  const parts: string[] = []
  if (country.ransomware > 0) {
    parts.push(
      `${formatNumber(country.ransomware)} víctima${country.ransomware === 1 ? '' : 's'} de ransomware`,
    )
  }
  if (country.phishing > 0) {
    parts.push(
      `${formatNumber(country.phishing)} registro${country.phishing === 1 ? '' : 's'} de phishing`,
    )
  }
  return `${country.name} (${country.code}): ${parts.join(' · ')}. País informado por la fuente, no origen del atacante.`
}

function clampLatitude(value: number): number {
  return Math.max(-MAX_LAT, Math.min(MAX_LAT, value))
}

function wrapLongitude(value: number): number {
  return ((((value + 180) % 360) + 360) % 360) - 180
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value))
}

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(
    () => typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches,
  )
  useEffect(() => {
    const query = window.matchMedia('(prefers-reduced-motion: reduce)')
    const onChange = () => setReduced(query.matches)
    query.addEventListener('change', onChange)
    onChange()
    return () => query.removeEventListener('change', onChange)
  }, [])
  return reduced
}

// La base del globo (océano, retícula, países y sombreado) se dibuja en un
// canvas: regenerar 177 trazados SVG por fotograma limitaba el giro a ~18 fps.
// Los marcadores y las trazas siguen en una capa SVG interactiva encima.
function drawGlobeBase(
  ctx: CanvasRenderingContext2D,
  projection: ReturnType<typeof geoOrthographic>,
  byCode: Map<string, GeoCountry>,
  selected: string | null,
  maxTotal: number,
) {
  ctx.clearRect(0, 0, WIDTH, HEIGHT)

  const ocean = ctx.createRadialGradient(198, 164, 0, 198, 164, RADIUS * 1.45)
  ocean.addColorStop(0, 'rgba(109, 40, 217, 0.85)')
  ocean.addColorStop(0.46, 'rgba(59, 20, 133, 0.92)')
  ocean.addColorStop(1, '#120621')
  ctx.beginPath()
  ctx.arc(CENTER_X, CENTER_Y, RADIUS, 0, TAU)
  ctx.fillStyle = ocean
  ctx.fill()

  const path = geoPath(projection, ctx)

  ctx.beginPath()
  path(GRATICULE)
  ctx.strokeStyle = 'rgba(233, 213, 255, 0.12)'
  ctx.lineWidth = 0.55
  ctx.stroke()

  // Los países sin datos se agrupan en un único trazado (un fill y un stroke);
  // los que tienen datos o están seleccionados se pintan aparte con su color.
  ctx.lineJoin = 'round'
  ctx.beginPath()
  for (const shape of SHAPES) {
    const code = NUMERIC_TO_ALPHA2[shape.id]
    if ((code && byCode.has(code)) || (code && code === selected)) continue
    path(shape.feature)
  }
  ctx.fillStyle = 'rgba(88, 28, 135, 0.5)'
  ctx.fill()
  ctx.strokeStyle = 'rgba(233, 213, 255, 0.42)'
  ctx.lineWidth = 0.45
  ctx.stroke()

  for (const shape of SHAPES) {
    const code = NUMERIC_TO_ALPHA2[shape.id]
    const data = code ? byCode.get(code) : undefined
    const active = !!code && code === selected
    if (!data && !active) continue
    ctx.beginPath()
    path(shape.feature)
    if (active) {
      ctx.fillStyle = 'rgba(251, 191, 36, 0.5)'
      ctx.fill()
      ctx.strokeStyle = '#fde68a'
      ctx.lineWidth = 0.9
    } else if (data) {
      const alpha = 0.16 + 0.42 * Math.sqrt(Math.max(1, data.total) / maxTotal)
      ctx.fillStyle = `rgba(244, 63, 142, ${alpha.toFixed(3)})`
      ctx.fill()
      ctx.strokeStyle = 'rgba(253, 224, 255, 0.6)'
      ctx.lineWidth = 0.45
    }
    ctx.stroke()
  }

  const shade = ctx.createRadialGradient(182, 155, 0, 182, 155, RADIUS * 1.4)
  shade.addColorStop(0, 'rgba(255, 255, 255, 0.14)')
  shade.addColorStop(0.34, 'rgba(255, 255, 255, 0)')
  shade.addColorStop(0.72, 'rgba(9, 3, 18, 0.18)')
  shade.addColorStop(1, 'rgba(6, 2, 13, 0.58)')
  ctx.beginPath()
  ctx.arc(CENTER_X, CENTER_Y, RADIUS, 0, TAU)
  ctx.fillStyle = shade
  ctx.fill()

  ctx.beginPath()
  ctx.arc(CENTER_X, CENTER_Y, RADIUS, 0, TAU)
  ctx.strokeStyle = 'rgba(221, 214, 254, 0.4)'
  ctx.lineWidth = 0.8
  ctx.stroke()
}

// arcSeed da una fase estable por país para que las trazas no salgan todas a
// la vez y no cambien de ritmo entre fotogramas.
function arcSeed(code: string): number {
  let hash = 0
  for (let i = 0; i < code.length; i += 1) {
    hash = (hash * 31 + code.charCodeAt(i)) % 997
  }
  return hash / 997
}

function quadPoint(arc: Pick<AttackArc, 'p0' | 'p1' | 'p2'>, t: number): Point {
  const u = 1 - t
  return {
    x: u * u * arc.p0.x + 2 * u * t * arc.p1.x + t * t * arc.p2.x,
    y: u * u * arc.p0.y + 2 * u * t * arc.p1.y + t * t * arc.p2.y,
  }
}

function quadAngle(arc: Pick<AttackArc, 'p0' | 'p1' | 'p2'>, t: number): number {
  const dx = 2 * (1 - t) * (arc.p1.x - arc.p0.x) + 2 * t * (arc.p2.x - arc.p1.x)
  const dy = 2 * (1 - t) * (arc.p1.y - arc.p0.y) + 2 * t * (arc.p2.y - arc.p1.y)
  return Math.atan2(dy, dx)
}

function trailPolyline(arc: AttackArc, from: number, to: number): string {
  const steps = Math.max(2, Math.ceil((to - from) * 20))
  const parts: string[] = []
  for (let i = 0; i <= steps; i += 1) {
    const t = from + ((to - from) * i) / steps
    const point = quadPoint(arc, t)
    parts.push(`${i === 0 ? 'M' : 'L'}${point.x.toFixed(2)} ${point.y.toFixed(2)}`)
  }
  return parts.join(' ')
}

function arrowPolygon(point: Point, angle: number, size: number): string {
  const back = angle + Math.PI
  const spread = 0.5
  const left = {
    x: point.x + Math.cos(back - spread) * size,
    y: point.y + Math.sin(back - spread) * size,
  }
  const right = {
    x: point.x + Math.cos(back + spread) * size,
    y: point.y + Math.sin(back + spread) * size,
  }
  return `${point.x.toFixed(2)},${point.y.toFixed(2)} ${left.x.toFixed(2)},${left.y.toFixed(2)} ${right.x.toFixed(2)},${right.y.toFixed(2)}`
}

function buildArc(
  code: string,
  kind: AttackKind,
  x: number,
  y: number,
  radius: number,
): AttackArc {
  const seed = arcSeed(code)
  const dx = x - CENTER_X
  const dy = y - CENTER_Y
  const destAngle = Math.hypot(dx, dy) > 2 ? Math.atan2(dy, dx) : -0.55
  // El origen se sitúa en el borde visible del globo, separado del destino,
  // para que la trayectoria cruce el hemisferio con una dirección clara.
  const originAngle = destAngle + 2.05 + seed * 0.55
  const p0: Point = {
    x: CENTER_X + Math.cos(originAngle) * (RADIUS - 1),
    y: CENTER_Y + Math.sin(originAngle) * (RADIUS - 1),
  }
  const p2: Point = { x, y }
  const midX = (p0.x + p2.x) / 2
  const midY = (p0.y + p2.y) / 2
  const chordX = p2.x - p0.x
  const chordY = p2.y - p0.y
  const chord = Math.hypot(chordX, chordY) || 1
  let nx = -chordY / chord
  let ny = chordX / chord
  if ((midX - CENTER_X) * nx + (midY - CENTER_Y) * ny < 0) {
    nx = -nx
    ny = -ny
  }
  const bow = Math.min(52, Math.max(18, chord * (0.2 + seed * 0.08)))
  let p1: Point = { x: midX + nx * bow, y: midY + ny * bow }
  const limit = RADIUS + 34
  const controlDist = Math.hypot(p1.x - CENTER_X, p1.y - CENTER_Y)
  if (controlDist > limit) {
    p1 = {
      x: CENTER_X + ((p1.x - CENTER_X) / controlDist) * limit,
      y: CENTER_Y + ((p1.y - CENTER_Y) / controlDist) * limit,
    }
  }
  const period = ATTACK_MIN_PERIOD + seed * ATTACK_PERIOD_SPREAD
  return {
    code,
    kind,
    color: ARC_COLORS[kind],
    p0,
    p1,
    p2,
    radius,
    period,
    offset: seed * period,
    fullPath: `M ${p0.x.toFixed(2)} ${p0.y.toFixed(2)} Q ${p1.x.toFixed(2)} ${p1.y.toFixed(2)} ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`,
  }
}

function computeArcView(arc: AttackArc, time: number, reducedMotion: boolean): ArcView {
  if (reducedMotion) {
    // Movimiento reducido: trayectoria completa estática con la punta en el destino.
    return {
      baseOpacity: 0.55,
      headTrailPath: null,
      tailTrailPath: null,
      arrow: arrowPolygon(arc.p2, quadAngle(arc, 1), 8),
      head: null,
      sparks: [],
      launch: null,
      impactRings: [],
      impactFlash: null,
    }
  }
  const raw = time + arc.offset
  const phase = (((raw % arc.period) + arc.period) % arc.period) / arc.period
  if (phase < ATTACK_ACTIVE_FRACTION) {
    const headT = phase / ATTACK_ACTIVE_FRACTION
    const head = quadPoint(arc, headT)
    const tailStart = Math.max(0, headT - ATTACK_TAIL_LENGTH)
    const headStart = Math.max(0, headT - ATTACK_HEAD_LENGTH)
    const sparks: ArcSpark[] = []
    for (const lag of [0.035, 0.075, 0.12]) {
      const t = headT - lag
      if (t <= 0) continue
      const point = quadPoint(arc, t)
      const fade = 1 - lag / 0.16
      sparks.push({ x: point.x, y: point.y, r: 1.1 + fade * 1.5, opacity: 0.2 + fade * 0.45 })
    }
    const launchWindow = headT < 0.32 ? headT / 0.32 : 1
    const tailEnd = headStart - 0.012
    return {
      baseOpacity: 0.14 + headT * 0.12,
      headTrailPath: headT > 0.012 ? trailPolyline(arc, headStart, headT) : null,
      tailTrailPath:
        headT > ATTACK_HEAD_LENGTH + 0.02 && tailEnd > tailStart
          ? trailPolyline(arc, tailStart, tailEnd)
          : null,
      arrow: arrowPolygon(head, quadAngle(arc, headT), 9.5),
      head,
      sparks,
      launch:
        launchWindow < 1
          ? { radius: 5 + launchWindow * 15, opacity: (1 - launchWindow) * 0.65 }
          : null,
      impactRings: [],
      impactFlash: null,
    }
  }
  const impactT = (phase - ATTACK_ACTIVE_FRACTION) / (1 - ATTACK_ACTIVE_FRACTION)
  const impactRings: Array<{ radius: number; opacity: number }> = [
    { radius: arc.radius + 6 + impactT * 24, opacity: (1 - impactT) * 0.9 },
  ]
  const delayed = (impactT - 0.22) / 0.78
  if (delayed > 0) {
    impactRings.push({ radius: arc.radius + 4 + delayed * 30, opacity: (1 - delayed) * 0.5 })
  }
  return {
    baseOpacity: 0.1,
    headTrailPath: null,
    tailTrailPath: null,
    arrow: null,
    head: null,
    sparks: [],
    launch: null,
    impactRings,
    impactFlash: { radius: arc.radius + 3 + impactT * 9, opacity: (1 - impactT) * 0.24 },
  }
}

export function GeoGlobe({
  countries,
  selected,
  onSelect,
  resetKey = 0,
  paused = false,
}: {
  countries: GeoCountry[]
  selected: string | null
  onSelect: (code: string | null) => void
  resetKey?: number
  paused?: boolean
}) {
  const reducedMotion = usePrefersReducedMotion()
  const [view, setView] = useState<{ rotation: [number, number]; time: number }>({
    rotation: INITIAL_ROTATION,
    time: 0,
  })
  const [dragging, setDragging] = useState(false)
  const dragRef = useRef<{ x: number; y: number; lastAt: number; velocity: number } | null>(null)
  const inertiaRef = useRef(0)
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const rotation = view.rotation

  useEffect(() => {
    inertiaRef.current = 0
    setView((prev) => ({ ...prev, rotation: INITIAL_ROTATION }))
  }, [resetKey])

  // Si el país seleccionado está en la cara oculta, giramos el globo para
  // centrarlo; el giro continúa después con normalidad.
  useEffect(() => {
    if (!selected) return
    const geo = COUNTRY_GEO[selected]
    if (!geo) return
    setView((prev) => {
      const centerLon = -prev.rotation[0]
      const centerLat = -prev.rotation[1]
      if (isVisible(geo.lon, geo.lat, centerLon, centerLat)) return prev
      return {
        ...prev,
        rotation: [wrapLongitude(-geo.lon), clampLatitude(-geo.lat)],
      }
    })
  }, [selected])

  // El giro automático nunca se detiene al pasar el ratón, arrastrar o
  // seleccionar: solo con el botón de pausa o `prefers-reduced-motion`.
  // Al arrastrar se suma la inercia del gesto, que decae suavemente.
  const rotating = !paused && !reducedMotion
  useEffect(() => {
    if (!rotating) {
      inertiaRef.current = 0
      return
    }
    let raf = 0
    let lastPaint = performance.now()
    const step = (timestamp: number) => {
      raf = requestAnimationFrame(step)
      const elapsed = timestamp - lastPaint
      if (elapsed < FRAME_INTERVAL_MS) return
      const dt = Math.min(0.08, elapsed / 1000)
      lastPaint = timestamp
      const inertia = inertiaRef.current
      if (inertia !== 0) {
        const decayed = inertia * Math.exp(-dt / INERTIA_TAU_SECONDS)
        inertiaRef.current = Math.abs(decayed) < 0.8 ? 0 : decayed
      }
      const spin = AUTO_ROTATE_DEG_PER_SEC + inertiaRef.current
      setView((prev) => ({
        rotation: [wrapLongitude(prev.rotation[0] + spin * dt), prev.rotation[1]],
        time: prev.time + dt,
      }))
    }
    raf = requestAnimationFrame(step)
    return () => cancelAnimationFrame(raf)
  }, [rotating])

  const byCode = useMemo(() => new Map(countries.map((c) => [c.code, c])), [countries])
  const maxTotal = useMemo(() => Math.max(1, ...countries.map((c) => c.total)), [countries])

  const projection = useMemo(
    () =>
      geoOrthographic()
        .scale(RADIUS)
        .translate([CENTER_X, CENTER_Y])
        .rotate(rotation)
        .clipAngle(90)
        .precision(1.2),
    [rotation],
  )

  useLayoutEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    const size = Math.round(WIDTH * dpr)
    if (canvas.width !== size || canvas.height !== size) {
      canvas.width = size
      canvas.height = size
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    drawGlobeBase(ctx, projection, byCode, selected, maxTotal)
  }, [projection, byCode, selected, maxTotal])

  const centerLon = -rotation[0]
  const centerLat = -rotation[1]

  const markers = useMemo(() => {
    const result: Array<{
      country: GeoCountry
      x: number
      y: number
      radius: number
      kind: AttackKind
      active: boolean
    }> = []
    for (const country of countries) {
      const geo = COUNTRY_GEO[country.code]
      if (!geo) continue
      if (!isVisible(geo.lon, geo.lat, centerLon, centerLat)) continue
      const point = projection([geo.lon, geo.lat])
      if (!point) continue
      // Tamaño relativo al país con más reportes; todos los marcadores son
      // proporcionales a datos reales, sin valores aleatorios.
      const ratio = Math.sqrt(Math.max(1, country.total) / maxTotal)
      result.push({
        country,
        x: point[0],
        y: point[1],
        radius: 3.6 + 6.2 * ratio,
        kind: markerKind(country),
        active: selected === country.code,
      })
    }
    // Los marcadores seleccionados se dibujan al final para quedar encima.
    result.sort((a, b) => Number(a.active) - Number(b.active))
    return result
  }, [countries, selected, centerLon, centerLat, projection, maxTotal])

  const markerByCode = useMemo(
    () => new Map(markers.map((marker) => [marker.country.code, marker])),
    [markers],
  )

  // Las trazas salen de los países visibles con más reportes reales; el origen
  // en el borde del globo es ilustrativo y no atribuye el ataque a un país.
  const arcs = useMemo(() => {
    const result: AttackArc[] = []
    for (const country of countries) {
      if (result.length >= MAX_ATTACKS) break
      if (country.total <= 0) continue
      const marker = markerByCode.get(country.code)
      if (!marker) continue
      result.push(buildArc(country.code, marker.kind, marker.x, marker.y, marker.radius))
    }
    return result
  }, [countries, markerByCode])

  const handlePointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0) return
    dragRef.current = {
      x: event.clientX,
      y: event.clientY,
      lastAt: performance.now(),
      velocity: 0,
    }
    inertiaRef.current = 0
    setDragging(true)
    event.currentTarget.setPointerCapture(event.pointerId)
  }

  const handlePointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current
    if (!drag) return
    const dx = event.clientX - drag.x
    const dy = event.clientY - drag.y
    if (Math.abs(dx) + Math.abs(dy) < 0.5) return
    const now = performance.now()
    const dt = Math.max(0.008, (now - drag.lastAt) / 1000)
    const deltaLon = dx * 0.35
    const instantVelocity = deltaLon / dt
    drag.x = event.clientX
    drag.y = event.clientY
    drag.lastAt = now
    drag.velocity = clamp(
      drag.velocity * 0.55 + instantVelocity * 0.45,
      -MAX_INERTIA_DEG_PER_SEC,
      MAX_INERTIA_DEG_PER_SEC,
    )
    setView((prev) => ({
      ...prev,
      rotation: [
        wrapLongitude(prev.rotation[0] + deltaLon),
        clampLatitude(prev.rotation[1] - dy * 0.35),
      ],
    }))
  }

  const endDrag = (event: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current
    if (!drag) return
    dragRef.current = null
    setDragging(false)
    if (rotating && Math.abs(drag.velocity) > 12) {
      inertiaRef.current = drag.velocity
    }
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId)
    }
  }

  const totalCountries = countries.length
  const ariaLabel =
    totalCountries > 0
      ? `Globo terráqueo con ${formatNumber(totalCountries)} países con reportes y trazas de ataque ilustrativas hacia ellos. Cada marcador indica el país informado por la fuente, no el origen del atacante.`
      : 'Globo terráqueo sin países con reportes todavía.'

  return (
    <div
      className={`geo-globe${dragging ? ' is-dragging' : ''}${rotating ? ' is-rotating' : ''}`}
      role="img"
      aria-label={ariaLabel}
      data-rotation={rotation[0].toFixed(2)}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={endDrag}
      onPointerCancel={endDrag}
    >
      <svg
        className="geo-globe-layer geo-globe-backdrop"
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        aria-hidden="true"
      >
        <defs>
          <radialGradient id="geo-halo" cx="50%" cy="50%" r="50%">
            <stop offset="56%" stopColor="#a855f7" stopOpacity="0.34" />
            <stop offset="75%" stopColor="#7c3aed" stopOpacity="0.16" />
            <stop offset="100%" stopColor="#7c3aed" stopOpacity="0" />
          </radialGradient>
        </defs>
        <g className="geo-orbits">
          <ellipse
            cx={CENTER_X}
            cy={CENTER_Y}
            rx={RADIUS + 18}
            ry={RADIUS * 0.34}
            className="geo-orbit geo-orbit-a"
          />
          <ellipse
            cx={CENTER_X}
            cy={CENTER_Y}
            rx={RADIUS + 26}
            ry={RADIUS * 0.5}
            className="geo-orbit geo-orbit-b"
          />
        </g>
        <circle
          cx={CENTER_X}
          cy={CENTER_Y}
          r={RADIUS + 38}
          fill="url(#geo-halo)"
          className="geo-halo"
        />
      </svg>

      <canvas
        ref={canvasRef}
        className="geo-globe-canvas"
        width={WIDTH}
        height={HEIGHT}
        aria-hidden="true"
      />

      <svg
        className="geo-globe-layer geo-globe-overlay"
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        aria-hidden="true"
      >
        <defs>
          <linearGradient id="geo-mixed" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#ff5ca8" />
            <stop offset="50%" stopColor="#ff5ca8" />
            <stop offset="50%" stopColor="#ffd166" />
            <stop offset="100%" stopColor="#ffd166" />
          </linearGradient>
          <radialGradient id="geo-glow-selected" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#ffd166" stopOpacity="0.55" />
            <stop offset="100%" stopColor="#ffd166" stopOpacity="0" />
          </radialGradient>
        </defs>

        <circle cx={CENTER_X} cy={CENTER_Y} r={RADIUS + 1} className="geo-atmo-glow" />
        <circle cx={CENTER_X} cy={CENTER_Y} r={RADIUS} className="geo-sphere-outline" />

        <g className="geo-attacks">
          {arcs.map((arc) => {
            const arcView = computeArcView(arc, view.time, reducedMotion)
            return (
              <g key={arc.code} className={`geo-attack is-${arc.kind}`} style={{ color: arc.color }}>
                <path
                  d={arc.fullPath}
                  className="geo-attack-base"
                  stroke={arc.color}
                  strokeOpacity={arcView.baseOpacity}
                />
                {arcView.tailTrailPath && (
                  <path
                    d={arcView.tailTrailPath}
                    className="geo-attack-trail-tail"
                    stroke={arc.color}
                  />
                )}
                {arcView.headTrailPath && (
                  <>
                    <path
                      d={arcView.headTrailPath}
                      className="geo-attack-glow"
                      stroke={arc.color}
                    />
                    <path
                      d={arcView.headTrailPath}
                      className="geo-attack-trail"
                      stroke={arc.color}
                    />
                  </>
                )}
                {arcView.launch && (
                  <circle
                    cx={arc.p0.x}
                    cy={arc.p0.y}
                    r={arcView.launch.radius}
                    className="geo-attack-pulse"
                    stroke={arc.color}
                    strokeOpacity={arcView.launch.opacity}
                  />
                )}
                <circle
                  cx={arc.p0.x}
                  cy={arc.p0.y}
                  r={2.3}
                  className="geo-attack-origin"
                  fill={arc.color}
                />
                {arcView.impactFlash && (
                  <circle
                    cx={arc.p2.x}
                    cy={arc.p2.y}
                    r={arcView.impactFlash.radius}
                    fill={arc.color}
                    opacity={arcView.impactFlash.opacity}
                  />
                )}
                {arcView.impactRings.map((ring, index) => (
                  <circle
                    key={index}
                    cx={arc.p2.x}
                    cy={arc.p2.y}
                    r={ring.radius}
                    className="geo-attack-impact"
                    stroke={arc.color}
                    strokeOpacity={ring.opacity}
                  />
                ))}
                {arcView.sparks.map((spark, index) => (
                  <circle
                    key={index}
                    cx={spark.x}
                    cy={spark.y}
                    r={spark.r}
                    fill={arc.color}
                    opacity={spark.opacity}
                  />
                ))}
                {arcView.head && (
                  <circle
                    cx={arcView.head.x}
                    cy={arcView.head.y}
                    r={5.4}
                    className="geo-attack-halo"
                    fill={arc.color}
                    opacity={0.24}
                  />
                )}
                {arcView.arrow && (
                  <polygon points={arcView.arrow} className="geo-attack-head" fill={arc.color} />
                )}
              </g>
            )
          })}
        </g>

        <g className="geo-markers">
          {markers.map(({ country, x, y, radius, kind, active }) => (
            <g
              key={country.code}
              className={`geo-marker is-${kind}${active ? ' is-selected' : ''}`}
              onPointerDown={(event) => event.stopPropagation()}
              onClick={(event) => {
                event.stopPropagation()
                onSelect(selected === country.code ? null : country.code)
              }}
            >
              <title>{markerLabel(country)}</title>
              <circle cx={x} cy={y} r={radius + 6} className="geo-marker-hit" />
              {active && (
                <>
                  <circle cx={x} cy={y} r={radius + 14} fill="url(#geo-glow-selected)" />
                  <circle cx={x} cy={y} r={radius + 4.5} className="geo-marker-ring" />
                </>
              )}
              <circle cx={x} cy={y} r={radius} className="geo-marker-core" />
            </g>
          ))}
        </g>
      </svg>
    </div>
  )
}
