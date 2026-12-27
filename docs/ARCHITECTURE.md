# Arquitectura de ThreatPanel

## Visión general

ThreatPanel es un único proceso Go que contiene todo lo necesario para operar el panel:

```
                 ┌─────────────────────────── binario threatpanel ───────────────────────────┐
                 │                                                                            │
  APIs oficiales │  ┌────────────┐   ┌──────────────┐   ┌────────────┐   ┌────────────────┐  │
  (HTTPS directo)├─▶│ Conectores │──▶│ Normalización│──▶│  Scoring   │──▶│ SQLite (WAL)   │  │
                 │  │ 11 fuentes │   │ + dedupe     │   │ + watchlist│   │ items, catálogos│ │
                 │  └────────────┘   └──────────────┘   └────────────┘   └───────┬────────┘  │
                 │        ▲                                                      │           │
                 │  Planificador en proceso (cursor, backoff, jitter)           │           │
                 │                                                               ▼           │
                 │  ┌────────────────────────── HTTP API + SSE ◀── SPA embebida (React) ───┐  │
                 │  └───────────────────────────────────────────────────────────────────────┘  │
                 └────────────────────────────────────────────────────────────────────────────┘
```

No hay broker de mensajes, cola externa, contenedor de aplicación ni base de datos separada. La cola de trabajo es el estado persistido de cada fuente y la ejecución en memoria del planificador.

## Principios de diseño

1. **La procedencia no se pierde.** Cada elemento conserva fuente, identificador externo, fecha de publicación, fecha de ingesta y una representación del payload original.
2. **La fuente manda en el ritmo.** El intervalo por defecto respeta la caché, cuota y frecuencia real de cada API. No se consulta más rápido para simular tiempo real.
3. **Un fallo está aislado.** Cada conector tiene su propio estado, backoff y timeout. Un error o rate limit en una fuente no detiene las demás.
4. **Tiempo real honesto.** El panel muestra `publicado` e `ingerido`; el indicador de latencia es explícito. La UI se actualiza por SSE.
5. **Contenido externo no confiable.** Todo texto de una fuente se trata como datos: se muestra como texto escapado, nunca como HTML activo. Los enlaces externos se abren con `noopener noreferrer`.
6. **Seguridad por defecto.** Escucha en `127.0.0.1`, requiere contraseña si se expone fuera de localhost, cookies `HttpOnly`/`SameSite=Lax`, cabeceras CSP y límites de tamaño de respuesta y de cuerpo.
7. **Sin acciones ofensivas.** El panel es de lectura, búsqueda, triage y vigilancia. No bloquea, no escanea y no ejecuta muestras.

## Componentes

### `cmd/threatpanel`

Punto de entrada de un único binario con subcomandos `serve`, `doctor`, `version` y `help`.

- `serve [--config archivo.yaml] [--listen host:puerto] [--db ruta.db]`: resuelve la configuración (`--config` → `THREATPANEL_CONFIG` → valores por defecto + entorno), aplica overrides de escucha/base de datos, valida, abre SQLite, crea el motor con los 11 conectores y el servidor HTTP, y arranca el planificador. Registra logs estructurados en `stderr` (sin secretos) con aviso si la autenticación está deshabilitada o si faltan credenciales de fuentes. Ante `SIGINT`/`SIGTERM` realiza un apagado ordenado: cierra primero los streams SSE y el servidor HTTP, espera al planificador y cierra la base de datos (con límite de 10 s para el drenado HTTP).
- `doctor [--config archivo.yaml] [--db ruta.db]`: valida la configuración, abre la base de datos, crea el motor sin iniciar el planificador y muestra escucha, autenticación, sesión, retención, presencia del frontend embebido, una tabla de las 11 fuentes con estado, requisito de clave, credencial configurada/FALTA, variable de entorno e intervalo, y un resumen de estadísticas y catálogos. Nunca imprime contraseñas ni claves.
- `version`: versión, commit y fecha inyectados por `-ldflags` (`-X main.version`, `-X main.commit`, `-X main.date`) y entorno de ejecución (`runtime.Version()`, SO/arquitectura).

Códigos de salida: `0` correcto, `1` error de configuración/base de datos/arranque y `2` uso incorrecto o flags inválidos.

### `internal/config`

Carga YAML + variables de entorno. Las claves de API pueden venir del archivo de configuración o de variables de entorno; las variables tienen prioridad. La configuración efectiva nunca se devuelve completa por la API (solo estado `configured`).

### `internal/connectors`

Un conector por fuente. Interfaz conceptual:

```go
type Connector interface {
    Fetch(ctx context.Context, req Request) (Result, error)
}

type Result struct {
    Items         []intel.Item
    Cursor        string
    NotModified   bool
    Techniques    []intel.Technique
    Tactics       []intel.Tactic
    EPSS          []intel.EPSSScore
    Note          string
    NextInterval  time.Duration // opcional, si la fuente indica esperar más
}
```

Cada conector construye peticiones con `User-Agent` identificable, timeout, tamaño máximo y sin registrar secretos. Los endpoints son fijos en código; no se aceptan URLs arbitrarias desde la API.

### `internal/intel`

Modelo normalizado, utilidades de texto/HTML, canonicalización de IOCs, cálculo de prioridad, evaluación de reglas y generación de alertas.

### `internal/store`

Acceso a SQLite. Esquema embebido con migraciones idempotentes. Tablas principales:

- `sources` / `source_state`: configuración no secreta y estado de sincronización.
- `items`: elementos normalizados con `source_id`, `external_id`, `fingerprint`, tipo, severidad, prioridad, resumen, payloads y triage.
- `item_iocs`, `item_cves`: índices de búsqueda.
- `kev`, `epss`, `techniques`, `tactics`: catálogos y enriquecimiento.
- `watch_rules`, `alerts`: vigilancia interna.
- `settings`: metadatos internos (incluido `schema_version`).
- Agregados de lectura: `Stats` (incluye `BySource` de 24 h para los KPIs) y `GeoSummary`, que resume `ransomware_live` (`details.country`, país de la víctima) y `phishstats` (`details.countrycode`, país del registro) con código ISO alpha-2 normalizado y contadores de registros sin país. No hay tablas ni columnas nuevas para el mapa.

### `internal/engine`

Planificador y orquestador. Mantiene un temporizador por fuente (o un bucle con vencimientos), ejecuta como máximo un poll por fuente a la vez, persiste estado y publica eventos al hub SSE. Un poll manual se encola de forma controlada.

Flujo de un elemento nuevo:

1. El conector obtiene y transforma la respuesta.
2. `UpsertItems` inserta o actualiza por `(source_id, external_id)`; calcula `fingerprint` y contadores de corroboración.
3. Se evalúan reglas de vigilancia solo para elementos nuevos (no para el backfill histórico).
4. Se recalculan prioridades de elementos CVE tras actualizar KEV/EPSS.
5. Se emite `items` (novedades), `source` (estado de la fuente), `alerts` (alertas generadas) y, cuando corresponde, `catalog` o `prune` por SSE.

### `internal/server`

- Sirve la SPA embebida y los endpoints `/api/*` en el mismo origen.
- Autenticación local opcional por contraseña (`/api/auth/*`), sesión firmada con HMAC-SHA256 en cookie `HttpOnly`/`SameSite=Lax` y límite de intentos fallidos por IP.
- SSE en `/api/stream` con `retry: 3000`, evento `ready`, heartbeats y reenvío de los eventos del motor.
- Middleware de seguridad y límites: CSP sin scripts inline ni recursos externos (`script-src 'self'`), cabeceras `nosniff`/`DENY`/`no-referrer`/COOP/CORP, `Cache-Control: no-store` en API, rechazo de mutaciones cross-site, JSON estricto con límites de tamaño y recuperación de panics. Los assets de Vite se sirven inmutables desde `/assets/*` y el resto de rutas del cliente caen a `index.html`; no hay compresión HTTP (el binario sirve ficheros locales pequeños y el SSE usa `X-Accel-Buffering: no`).
- Endpoints documentados en [`API.md`](API.md).

### `internal/web` y `web/`

`internal/web/embed.go` hace `go:embed all:dist` del build de Vite. El frontend fuente vive en `web/` (React 19 + TypeScript + Vite 8) y se compila a `internal/web/dist`, por lo que el binario no necesita Node en producción ni descarga recursos de CDNs.

Estructura de `web/`:

- `vite.config.ts` con `build.outDir: '../internal/web/dist'`, `emptyOutDir: true`, `assetsDir: 'assets'` y proxy de desarrollo `/api` → `http://127.0.0.1:8787`; `tsconfig.json` estricto (`strict`, `noUnusedLocals`, `noUnusedParameters`, `verbatimModuleSyntax`).
- `src/main.tsx` y `src/App.tsx`: montaje sin `StrictMode` (evita duplicar el SSE en desarrollo), comprobación inicial de `/api/auth/status`, pantalla de login si hay autenticación y logout con manejo de errores; providers `RouterProvider → LiveProvider → SourcesProvider → Layout → AppRoutes`.
- `src/router.tsx`: router propio sobre History API con `navigate`, `Link`, query en URL y normalización de barra final.
- `src/api.ts`: cliente `fetch` tipado con `ApiError`, `onUnauthorized` global y `AbortController`.
- `src/hooks.ts`: `useDebouncedValue` y `useFetch`, que etiqueta cada snapshot con su clave para no mostrar datos de búsquedas anteriores, ignora respuestas fuera de secuencia y expone `reload(true)` para refrescar sin vaciar el contenido.
- `src/live.tsx`: una única conexión `EventSource('/api/stream')` compartida; trata `ready`, `source`, `items`, `alerts`, `catalog` y `prune`, reconecta con `retry: 3000` del servidor y avisa a los suscriptores para resincronizar.
- `src/sources.tsx`: contexto con las 11 fuentes y su estado reutilizado por el panel, el flujo, las fuentes y las reglas.
- `src/components/`: `Layout` (navegación, badge de alertas sin leer, estado SSE, logout), `LoginPage`, `ui.tsx` (panel, badges, banners, paginación, estados vacíos, `CopyButton`, `ItemCard`), `kev.tsx` y `GeoGlobe.tsx` (globo ortotrófico offline con `d3-geo`, `topojson-client` y `world-atlas` empaquetado en el bundle; base del planeta en `<canvas>` y capa SVG interactiva para órbitas, trazas y marcadores; giro continuo con inercia que no se pausa al pasar el ratón, arrastrar ni seleccionar, solo con el botón de pausa o `prefers-reduced-motion`; trazas de ataque ilustrativas hacia los países reportados, selección por marcador o ranking, centrado automático del país oculto, etiqueta accesible y leyenda honesta).
- `src/pages/`: `DashboardPage` (centro de mando «01 · Monitor global»), `StreamPage`, `ItemDetailPage`, `LookupPage`, `SourcesPage`, `KEVPage`, `AttackPage`, `AlertsPage`, `RulesPage` y `NotFoundPage`.
- `src/countryGeo.ts`: tabla alpha-2 → ISO numérico, latitud y longitud para relacionar la API con el atlas mundial, generada a partir de `world-countries`; los nombres de país en español viven en `internal/store/countries.go`.
- `src/format.ts` y `src/types.ts`: etiquetas en español, formateo `Intl` (`es-ES`), validación de URLs externas (`safeExternalUrl`, solo `http`/`https`), tipos de la API.
- `src/styles.css`: tema oscuro violeta/magenta con fondo estrellado CSS, paneles glass, layout con sidebar fija en escritorio y barra superior, estilos del centro de mando (globo, ranking de países, 8 KPIs), rejillas adaptativas, foco visible, `prefers-reduced-motion` y sin recursos externos (fuentes del sistema, iconos SVG inline).

La SPA se sirve en el mismo origen que la API. El servidor aplica CSP (`script-src 'self'`, `style-src 'self' 'unsafe-inline'` solo para estilos de barras y colores de trazas generados por React), cabeceras `nosniff`/`DENY`/`no-referrer`/COOP/CORP, `Cache-Control: public, max-age=31536000, immutable` para `/assets/*`, `no-cache` para `index.html`, fallback a `index.html` solo en rutas sin extensión (deep links) y 404 JSON para assets inexistentes. Todo texto de fuentes se renderiza escapado por React; los enlaces externos pasan por `safeExternalUrl`. Las pruebas de navegador se ejecutaron con Playwright/Chromium contra el binario real; el script vive fuera del repositorio como utilidad local.

#### Monitor global y mapa de países

El panel de inicio es un centro de mando que combina:

- **8 KPIs reales** a partir de `/api/stats`: eventos en 24 h, CVE de NVD, víctimas de ransomware y registros de phishing (usando `by_source`), catálogo KEV, EPSS, alertas sin leer y salud de las fuentes. Si una fuente de las tres primeras no tiene datos en 24 h y está deshabilitada, pendiente o sin credencial, la tarjeta muestra «—» y el motivo en lugar de un 0 engañoso.
- **Relojes por zona horaria** (`Intl.DateTimeFormat`, aislados en un componente para no re-renderizar el panel cada segundo) y estado LIVE del SSE.
- **Globo mundial offline** construido con `world-atlas` (`countries-110m.json`), `topojson-client` y `d3-geo`; no descarga teselas, fuentes ni scripts. Los marcadores y el sombreado de países solo usan `/api/geo`: países de víctimas reportadas por Ransomware.live y países de registros de PhishStats. La leyenda, el aviso del panel, la etiqueta ARIA y los títulos de marcador dejan claro que es el país informado por la fuente y **no el origen del atacante**. Los registros sin código de país válido se muestran aparte como «sin país» y no se colocan en el mapa.
- **Giro continuo, inercia y trazas de ataque ilustrativas**: el globo gira solo (~3,6°/s con `requestAnimationFrame`, objetivo ~60 fps) y nunca se pausa al pasar el ratón, arrastrar, seleccionar un país ni centrar la vista; solo lo detienen el botón «Pausar giro»/«Reanudar giro» o `prefers-reduced-motion` (en ese caso las trazas quedan estáticas). Al arrastrar se aplica inercia con decaimiento exponencial (`0,85 s`, tope de 300°/s) que convive con el giro automático. Al seleccionar un país de la cara oculta el globo se centra en él y sigue girando; «Centrar globo» restablece la orientación inicial sin cambiar el estado de pausa. La base del planeta (océano, retícula, países con datos y sombreado esférico) se dibuja en `<canvas>` para evitar regenerar 177 trazados SVG por fotograma; encima, una capa SVG contiene órbitas decorativas, hasta 8 trazas animadas (arco discontinuo de fondo, cola en dos tramos, chispas, halo, punta direccional, pulso de lanzamiento, doble anillo de impacto y destello) y los marcadores con área de clic ampliada. Las trazas salen del borde visible del globo hacia los países visibles con más reportes reales; su origen es ilustrativo porque las fuentes no publican el país del atacante, y así se indica en la leyenda, el aviso del panel y la etiqueta ARIA.
- **Ranking de países** como alternativa textual y accesible al globo, con selección sincronizada (fila ↔ marcador ↔ país resaltado) y controles «Pausar giro»/«Reanudar giro» y «Centrar globo».
- **Radar priorizado**, salud de las fuentes, distribución de severidad en 24 h y triage.

## Flujo de datos y normalización

Tipos de elemento del flujo:

| Tipo | Origen principal |
|---|---|
| `exploited_vulnerability` | CISA KEV |
| `vulnerability` | NVD |
| `campaign` | OTX |
| `c2` / `malware` | ThreatFox |
| `malicious_url` | URLhaus |
| `malware` | MalwareBazaar |
| `phishing` | PhishStats |
| `ransomware` | Ransomware.live |
| `advisory` | CISA Advisories |

ATT&CK se guarda como catálogo de tácticas/técnicas (no inunda el flujo) y EPSS como tabla de enriquecimiento. Sus tarjetas de fuente muestran estado y recuento.

### Canonicalización de IOCs

- Dominios: minúsculas, sin punto final, sin esquema.
- URLs: minúsculas en esquema y host, sin fragmento, conservando ruta y consulta normalizadas.
- IPs: forma canónica (`net/netip`).
- Hashes: minúsculas.
- CVEs: mayúsculas (`CVE-AAAA-NNNN`).
- La clave de deduplicación (`fingerprint`) es un hash estable de `(tipo base, identidad canónica)`, p. ej. `cve:CVE-...`, `url:...`, `domain:...`, `hash:...`. Elementos de distinta fuente con la misma identidad se muestran como corroborados.

### Prioridad de revisión (0–100)

No es una probabilidad de compromiso ni un riesgo calculado contra activos propios. Es una puntuación explicable de relevancia para revisar:

- NVD: CVSS × 6 + bonus KEV (+25) + bonus ransomware conocido (+8) + bonus EPSS por percentil (hasta +12).
- KEV: misma fórmula unificada sobre base 62 (+25 KEV, +8 si ransomware conocido, +EPSS), con severidad mínima `high`.
- ThreatFox: 35 + 0,4 × confianza (+8 si es C2).
- URLhaus: URL activa pesa más que URL caída.
- PhishStats: score de la fuente.
- Ransomware.live y CISA Advisories: relevancia alta por naturaleza, con etiquetas de verificación.
- OTX, MalwareBazaar: prioridad media ajustada por metadatos.

El detalle del elemento muestra los factores que explican su puntuación.

## Persistencia y retención

- WAL, `busy_timeout`, `foreign_keys=ON`, `synchronous=NORMAL`.
- Retención por defecto: elementos normalizados 90 días; payloads originales 14 días; alertas y reglas permanecen; catálogos KEV/EPSS/ATT&CK se mantienen actualizados.
- Los payloads originales se limitan en tamaño (se guarda un resumen truncado si exceden el límite) para evitar que feeds como PhishStats con HTML enorme inflen la base.
- Copias de seguridad: `sqlite3 .backup`/`VACUUM INTO` en caliente o copia en frío con el servicio parado; procedimiento y restauración en [`DEPLOYMENT.md`](DEPLOYMENT.md).

## Empaquetado, despliegue y CI

- **`Makefile`**: `build` compila el frontend y el binario estático (`CGO_ENABLED=0`, `-trimpath`, `-ldflags` con `main.version` desde `git describe`, `main.commit` y `main.date`); `test` ejecuta `go vet`, `go test` y el build del frontend; `deps`, `frontend`, `dev-backend`, `dev-frontend`, `doctor` y `clean` cubren desarrollo y operación. El binario resultante es `bin/threatpanel`.
- **`config.example.yaml`**: plantilla comentada de todas las claves YAML con los valores por defecto y las variables de entorno equivalentes; se valida con `threatpanel doctor`.
- **`deploy/threatpanel.service`**: unidad systemd con usuario dedicado `threatpanel`, `WorkingDirectory=/var/lib/threatpanel`, `EnvironmentFile=-/etc/threatpanel/threatpanel.env`, `UMask=0077`, parada ordenada (`TimeoutStopSec=30s`) y endurecimiento (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`/`PrivateDevices`, `MemoryDenyWriteExecute`, `CapabilityBoundingSet=`, `RestrictAddressFamilies`, `ReadWritePaths=/var/lib/threatpanel`, etc.).
- **`Dockerfile`** (multi-etapa): `node:26-alpine` compila la SPA, `golang:1.27-alpine` compila el binario estático con la SPA embebida y `alpine:3.23` aporta el runtime mínimo con `ca-certificates`/`tzdata`, usuario sin privilegios `app:app`, volumen `/data`, `HEALTHCHECK` contra `/api/health` y variables `THREATPANEL_LISTEN=0.0.0.0:8787`/`THREATPANEL_DB_PATH=/data/threatpanel.db` (exige `THREATPANEL_ADMIN_PASSWORD`). `.dockerignore` excluye artefactos locales, secretos y la base de datos. Admite `--read-only --tmpfs /tmp --cap-drop ALL`.
- **`.github/workflows/ci.yml`**: en push a `main` y pull requests, con permisos de solo lectura, instala Node 26 y Go según `go.mod`, ejecuta `npm ci`, build del frontend, comprobación de `gofmt`, `go vet`, `go test`, `go test -race` y `make build`.
- **Postura de red**: el binario escucha en `127.0.0.1` por defecto; para acceso remoto se coloca detrás de un proxy inverso TLS con `Host` original, `X-Forwarded-Proto` propio, SSE sin buffering y HSTS en el proxy. El binario no implementa TLS. Detalles y verificación en [`DEPLOYMENT.md`](DEPLOYMENT.md) y [`SECURITY.md`](SECURITY.md).

## Decisiones aplazadas

- **Vercel para el backend:** no apto para la v1 (proceso continuo, SQLite persistente, SSE de larga duración). Un frontend estático en Vercel requeriría separar la API y revisar licencias de datos.
- **Entornos aislados:** la ingesta en vivo requiere salida HTTPS. Se podrá añadir importación offline de paquetes JSONL en una versión posterior.
- **Alta disponibilidad:** SQLite y un planificador en proceso son suficientes para un equipo pequeño; HA requeriría PostgreSQL y un coordinador de polls.
