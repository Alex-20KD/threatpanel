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

Punto de entrada. Subcomandos previstos: `serve`, `doctor` y `version`. Flag `--config` y overrides de escucha/base de datos.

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

### `internal/engine`

Planificador y orquestador. Mantiene un temporizador por fuente (o un bucle con vencimientos), ejecuta como máximo un poll por fuente a la vez, persiste estado y publica eventos al hub SSE. Un poll manual se encola de forma controlada.

Flujo de un elemento nuevo:

1. El conector obtiene y transforma la respuesta.
2. `UpsertItems` inserta o actualiza por `(source_id, external_id)`; calcula `fingerprint` y contadores de corroboración.
3. Se evalúan reglas de vigilancia solo para elementos nuevos (no para el backfill histórico).
4. Se recalculan prioridades de elementos CVE tras actualizar KEV/EPSS.
5. Se emite `item`/`source`/`alert` por SSE.

### `internal/server`

- Sirve la SPA embebida y los endpoints `/api/*`.
- Autenticación local opcional por contraseña (`/api/auth/*`), sesión firmada con HMAC.
- SSE en `/api/stream`.
- Middleware de seguridad, compresión y límites.
- Endpoints documentados en [`API.md`](API.md).

### `internal/web`

`go:embed` del build de `web/dist`. El frontend no necesita servidor Node en producción.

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
- Copias de seguridad: parada breve + copia del archivo SQLite (o `VACUUM INTO` desde un comando futuro). Documentado en despliegue.

## Decisiones aplazadas

- **Vercel para el backend:** no apto para la v1 (proceso continuo, SQLite persistente, SSE de larga duración). Un frontend estático en Vercel requeriría separar la API y revisar licencias de datos.
- **Entornos aislados:** la ingesta en vivo requiere salida HTTPS. Se podrá añadir importación offline de paquetes JSONL en una versión posterior.
- **Alta disponibilidad:** SQLite y un planificador en proceso son suficientes para un equipo pequeño; HA requeriría PostgreSQL y un coordinador de polls.
