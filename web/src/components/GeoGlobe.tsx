import { useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react'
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

function markerKind(country: GeoCountry): 'ransomware' | 'phishing' | 'mixed' {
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

export function GeoGlobe({
  countries,
  selected,
  onSelect,
  resetKey = 0,
}: {
  countries: GeoCountry[]
  selected: string | null
  onSelect: (code: string | null) => void
  resetKey?: number
}) {
  const [rotation, setRotation] = useState<[number, number]>(INITIAL_ROTATION)
  const [dragging, setDragging] = useState(false)
  const dragRef = useRef<{ x: number; y: number } | null>(null)

  useEffect(() => {
    setRotation(INITIAL_ROTATION)
  }, [resetKey])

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
      kind: 'ransomware' | 'phishing' | 'mixed'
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
    setRotation(([lambda, phi]) => [
      lambda + dx * 0.35,
      Math.max(-MAX_LAT, Math.min(MAX_LAT, phi - dy * 0.35)),
    ])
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
      ? `Globo terráqueo con ${formatNumber(totalCountries)} países con reportes. Cada marcador indica el país informado por la fuente, no el origen del atacante.`
      : 'Globo terráqueo sin países con reportes todavía.'

  return (
    <svg
      className={`geo-globe${dragging ? ' is-dragging' : ''}`}
      viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
      role="img"
      aria-label={ariaLabel}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={endDrag}
      onPointerCancel={endDrag}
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
