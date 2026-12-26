import {
  useEffect,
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

// Rotación automática: una vuelta completa tarda algo menos de dos minutos.
const AUTO_ROTATE_DEG_PER_SEC = 3.2
const FRAME_INTERVAL_MS = 33

// Trazas de ataque ilustrativas: llegan desde el borde del globo al país
// reportado (las fuentes no publican el país de origen del atacante).
const MAX_ATTACKS = 6
const ATTACK_ACTIVE_FRACTION = 0.6
const ATTACK_MIN_PERIOD = 4.8
const ATTACK_PERIOD_SPREAD = 1.8
const ATTACK_TRAIL_LENGTH = 0.34

type AttackKind = 'ransomware' | 'phishing' | 'mixed'

const ARC_COLORS: Record<AttackKind, string> = {
  ransomware: '#ff5ca8',
  phishing: '#ffd166',
  mixed: '#f0abfc',
}

const topology = worldTopology as unknown as Topology
const countriesObject = topology.objects.countries as GeometryCollection
const world = feature(topology, countriesObject) as FeatureCollection<Geometry, { name?: string }>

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

interface ArcView {
  trailPath: string | null
  arrow: string | null
  impact: { radius: number; opacity: number } | null
  launch: { radius: number; opacity: number } | null
  baseOpacity: number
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
  const steps = Math.max(2, Math.ceil((to - from) * 18))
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

function buildArc(code: string, kind: AttackKind, x: number, y: number, radius: number): AttackArc {
  const dx = x - CENTER_X
  const dy = y - CENTER_Y
  const destAngle = Math.hypot(dx, dy) > 2 ? Math.atan2(dy, dx) : -0.55
  // El origen se sitúa en el borde visible del globo, separado del destino,
  // para que la trayectoria cruce el hemisferio con una dirección clara.
  const originAngle = destAngle + 2.25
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
  const bow = Math.min(50, Math.max(18, chord * 0.24))
  let p1: Point = { x: midX + nx * bow, y: midY + ny * bow }
  const limit = RADIUS + 32
  const controlDist = Math.hypot(p1.x - CENTER_X, p1.y - CENTER_Y)
  if (controlDist > limit) {
    p1 = {
      x: CENTER_X + ((p1.x - CENTER_X) / controlDist) * limit,
      y: CENTER_Y + ((p1.y - CENTER_Y) / controlDist) * limit,
    }
  }
  const seed = arcSeed(code)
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
      trailPath: null,
      arrow: arrowPolygon(arc.p2, quadAngle(arc, 1), 8),
      impact: null,
      launch: null,
      baseOpacity: 0.55,
    }
  }
  const raw = time + arc.offset
  const phase = (((raw % arc.period) + arc.period) % arc.period) / arc.period
  if (phase < ATTACK_ACTIVE_FRACTION) {
    const headT = phase / ATTACK_ACTIVE_FRACTION
    const trailFrom = Math.max(0, headT - ATTACK_TRAIL_LENGTH)
    const head = quadPoint(arc, headT)
    const launchWindow = headT < 0.35 ? headT / 0.35 : 1
    return {
      trailPath: headT > 0.01 ? trailPolyline(arc, trailFrom, headT) : null,
      arrow: arrowPolygon(head, quadAngle(arc, headT), 9),
      impact: null,
      launch:
        launchWindow < 1
          ? { radius: 5 + launchWindow * 13, opacity: (1 - launchWindow) * 0.65 }
          : null,
      baseOpacity: 0.16,
    }
  }
  const impactT = (phase - ATTACK_ACTIVE_FRACTION) / (1 - ATTACK_ACTIVE_FRACTION)
  return {
    trailPath: null,
    arrow: null,
    impact: {
      radius: arc.radius + 7 + impactT * 20,
      opacity: (1 - impactT) * 0.85,
    },
    launch: null,
    baseOpacity: 0.1,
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
  const [hovered, setHovered] = useState(false)
  const dragRef = useRef<{ x: number; y: number } | null>(null)
  const rotation = view.rotation

  useEffect(() => {
    setView((prev) => ({ ...prev, rotation: INITIAL_ROTATION }))
  }, [resetKey])

  // Si el país seleccionado está en la cara oculta, giramos el globo para
  // centrarlo y que el resaltado y su marcador queden visibles.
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

  // Giro automático: se pausa al pasar el ratón o arrastrar, al mantener un
  // país seleccionado, con el botón de pausa o con movimiento reducido.
  // El tiempo de las trazas avanza a la vez que la rotación.
  const rotating = !paused && !dragging && !hovered && !selected && !reducedMotion
  const rotatingRef = useRef(rotating)
  rotatingRef.current = rotating
  useEffect(() => {
    if (!rotating) return
    let raf = 0
    let lastPaint = performance.now()
    const step = (timestamp: number) => {
      if (!rotatingRef.current) return
      raf = requestAnimationFrame(step)
      const elapsed = timestamp - lastPaint
      if (elapsed < FRAME_INTERVAL_MS) return
      const dt = Math.min(0.12, elapsed / 1000)
      lastPaint = timestamp
      setView((prev) => ({
        rotation: [
          wrapLongitude(prev.rotation[0] + AUTO_ROTATE_DEG_PER_SEC * dt),
          prev.rotation[1],
        ],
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
        .precision(0.5),
    [rotation],
  )
  const path = useMemo(() => geoPath(projection), [projection])
  const spherePath = useMemo(() => path({ type: 'Sphere' }) ?? '', [path])
  const graticulePath = useMemo(() => path(geoGraticule10()) ?? '', [path])
  const centerLon = -rotation[0]
  const centerLat = -rotation[1]

  const shapes = useMemo(
    () =>
      SHAPES.map((shape) => {
        const d = path(shape.feature)
        if (!d) return null
        const code = NUMERIC_TO_ALPHA2[shape.id]
        const data = code ? byCode.get(code) : undefined
        return {
          key: shape.id,
          d,
          code,
          data,
          active: !!code && code === selected,
          visible: isVisible(shape.centroid[0], shape.centroid[1], centerLon, centerLat),
        }
      }).filter((shape): shape is NonNullable<typeof shape> => shape !== null),
    [path, byCode, selected, centerLon, centerLat],
  )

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

  const markerByCode = useMemo(() => new Map(markers.map((marker) => [marker.country.code, marker])), [markers])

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

  const handlePointerDown = (event: ReactPointerEvent<SVGSVGElement>) => {
    if (event.button !== 0) return
    dragRef.current = { x: event.clientX, y: event.clientY }
    setDragging(true)
    event.currentTarget.setPointerCapture(event.pointerId)
  }

  const handlePointerMove = (event: ReactPointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current
    if (!drag) return
    const dx = event.clientX - drag.x
    const dy = event.clientY - drag.y
    if (Math.abs(dx) + Math.abs(dy) < 1) return
    drag.x = event.clientX
    drag.y = event.clientY
    setView((prev) => ({
      ...prev,
      rotation: [
        wrapLongitude(prev.rotation[0] + dx * 0.35),
        clampLatitude(prev.rotation[1] - dy * 0.35),
      ],
    }))
  }

  const endDrag = (event: ReactPointerEvent<SVGSVGElement>) => {
    if (!dragRef.current) return
    dragRef.current = null
    setDragging(false)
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
    <svg
      className={`geo-globe${dragging ? ' is-dragging' : ''}${rotating ? ' is-rotating' : ''}`}
      viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
      role="img"
      aria-label={ariaLabel}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={endDrag}
      onPointerCancel={endDrag}
      onPointerEnter={() => setHovered(true)}
      onPointerLeave={() => setHovered(false)}
    >
      <defs>
        <radialGradient id="geo-ocean" cx="36%" cy="28%" r="78%">
          <stop offset="0%" stopColor="#6d28d9" stopOpacity="0.85" />
          <stop offset="46%" stopColor="#3b1485" stopOpacity="0.92" />
          <stop offset="100%" stopColor="#120621" />
        </radialGradient>
        <radialGradient id="geo-halo" cx="50%" cy="50%" r="50%">
          <stop offset="56%" stopColor="#a855f7" stopOpacity="0.34" />
          <stop offset="75%" stopColor="#7c3aed" stopOpacity="0.16" />
          <stop offset="100%" stopColor="#7c3aed" stopOpacity="0" />
        </radialGradient>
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

      <circle cx={CENTER_X} cy={CENTER_Y} r={RADIUS + 38} fill="url(#geo-halo)" aria-hidden="true" />
      <path d={spherePath} className="geo-sphere" fill="url(#geo-ocean)" />
      <path d={graticulePath} className="geo-graticule" aria-hidden="true" />

      <g className="geo-countries">
        {shapes.map((shape) => {
          const classes = ['geo-country']
          if (shape.data) classes.push('has-data')
          if (shape.active) classes.push('is-selected')
          return (
            <path
              key={shape.key}
              d={shape.d}
              className={classes.join(' ')}
              style={
                shape.data && !shape.active
                  ? {
                      fill: `rgba(244, 63, 142, ${(
                        0.16 +
                        0.42 *
                          Math.sqrt(Math.max(1, shape.data.total) / maxTotal)
                      ).toFixed(3)})`,
                    }
                  : undefined
              }
            />
          )
        })}
      </g>

      <path d={spherePath} className="geo-sphere-outline" aria-hidden="true" />

      <g className="geo-attacks" aria-hidden="true">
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
              {arcView.trailPath && (
                <>
                  <path d={arcView.trailPath} className="geo-attack-glow" stroke={arc.color} />
                  <path d={arcView.trailPath} className="geo-attack-trail" stroke={arc.color} />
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
              <circle cx={arc.p0.x} cy={arc.p0.y} r={2.2} className="geo-attack-origin" fill={arc.color} />
              {arcView.arrow && (
                <polygon points={arcView.arrow} className="geo-attack-head" fill={arc.color} />
              )}
              {arcView.impact && (
                <circle
                  cx={arc.p2.x}
                  cy={arc.p2.y}
                  r={arcView.impact.radius}
                  className="geo-attack-impact"
                  stroke={arc.color}
                  strokeOpacity={arcView.impact.opacity}
                />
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
  )
}
