# API de ThreatPanel

La API REST y el flujo SSE los sirve el mismo proceso Go que sirve la SPA embebida, en el mismo origen (`http://127.0.0.1:8787` por defecto). No hay CORS: el panel está pensado para usarse desde su propia interfaz o desde scripts locales.

- Todas las respuestas de `/api/*` son JSON UTF-8 con `Cache-Control: no-store`.
- Los errores tienen la forma `{"error":"mensaje en español"}`.
- Los cuerpos JSON de entrada se decodifican de forma estricta: campos desconocidos, tipos incorrectos, cuerpos vacíos o más de un objeto JSON devuelven `400`. El límite es de 4 KiB en el login y 16 KiB en el resto de cuerpos.
- Las fechas se expresan en RFC 3339 UTC (`2026-12-25T12:00:00Z`).
- Los parámetros numéricos negativos o no enteros devuelven `400`.
- Las peticiones mutantes (`POST`, `PUT`, `PATCH`, `DELETE`) a `/api/*` se rechazan con `403` si el navegador envía `Sec-Fetch-Site: cross-site` o un `Origin` cuyo host no coincide con el de la petición. Esta comprobación es adicional a la cookie `SameSite=Lax`.

Cabeceras de seguridad presentes en todas las respuestas (API, SSE y estáticos):

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
  img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none';
  base-uri 'self'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

## Autenticación

La autenticación es opcional cuando se escucha solo en loopback (`127.0.0.1`/`::1`). Si se configura `auth.password` (obligatoria para escuchar fuera de loopback), todos los endpoints marcados como protegidos exigen una sesión válida.

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| `GET` | `/api/health` | Público | Estado del proceso, versión y hora del servidor. |
| `GET` | `/api/auth/status` | Público | Indica si se requiere contraseña y si la petición está autenticada. |
| `POST` | `/api/auth/login` | Público | Inicia sesión con contraseña y emite la cookie de sesión. |
| `POST` | `/api/auth/logout` | Público | Limpia la cookie de sesión. |
| Resto | `/api/*` | Protegido | `401 {"error":"no autenticado"}` sin sesión válida. |

### `GET /api/health`

```json
{"status":"ok","version":"1.0.0","time":"2026-12-25T12:00:00Z"}
```

### `GET /api/auth/status`

```json
{"auth_required":true,"authenticated":false,"version":"1.0.0"}
```

Sin contraseña configurada devuelve `auth_required:false` y `authenticated:true`.

### `POST /api/auth/login`

Cuerpo: `{"password":"..."}` (máximo 4 KiB).

- `200`:

```json
{"ok":true,"authenticated":true,"expires_at":"2026-12-26T12:00:00Z"}
```

  Además envía `Set-Cookie: tp_session=<token>; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax` (y `Secure` si la petición llega por TLS o con `X-Forwarded-Proto: https`).

- `400` `"la autenticación no está configurada"` si no hay contraseña; `400` si el JSON no es válido o faltan campos.
- `401` `"contraseña incorrecta"`.
- `429` `"demasiados intentos de acceso; inténtalo más tarde"` con `Retry-After: 300`.

El token es una sesión HMAC-SHA256 sin estado en servidor con caducidad de 24 horas. La clave se deriva de `auth.session_secret`; si no se configura, cada proceso genera una clave aleatoria y las sesiones dejan de ser válidas al reiniciar. Los intentos fallidos se limitan por IP de la conexión (`RemoteAddr`; no se confía en `X-Forwarded-For`): 5 fallos en 5 minutos bloquean esa IP durante 5 minutos. Un login correcto reinicia el contador.

### `POST /api/auth/logout`

Sin cuerpo. Devuelve `200 {"ok":true}` y caduca la cookie (`Max-Age=0`). El token sigue siendo válido criptográficamente hasta su caducidad si alguien lo conservó; para invalidar sesiones inmediatamente hay que rotar el secreto de sesión (`auth.session_secret`/`THREATPANEL_SESSION_SECRET`) y reiniciar. Cambiar solo la contraseña no invalida los tokens ya emitidos si el secreto de sesión no cambia; sin secreto configurado, reiniciar ya genera una clave nueva y los invalida.

## Modelo de elementos

Los elementos del flujo (`items`) comparten esta forma:

| Campo | Tipo | Notas |
|---|---|---|
| `id` | string | Identificador estable derivado de fuente + id externo. |
| `source_id` | string | Una de las 11 fuentes (`cisa_kev`, `nvd`, `mitre_attack`, `epss`, `otx`, `threatfox`, `urlhaus`, `malwarebazaar`, `phishstats`, `ransomware_live`, `cisa_advisories`). |
| `external_id` | string | Identificador en la fuente. |
| `fingerprint` | string | Clave de correlación entre fuentes (`cve:...`, `url:...`, `domain:...`, `hash:...`). |
| `type` | string | `exploited_vulnerability`, `vulnerability`, `campaign`, `c2`, `malware`, `malicious_url`, `phishing`, `ransomware`, `advisory`. |
| `title`, `summary` | string | Texto saneado, nunca HTML activo. |
| `url` | string | Enlace al origen; puede ser vacío. |
| `published_at`, `ingested_at` | RFC 3339 | Fecha de publicación en la fuente y de ingesta en el panel. |
| `severity` | string | `info`, `low`, `medium`, `high`, `critical`. |
| `base_score`, `priority` | int 0–100 | Puntuación base y prioridad de revisión explicable. |
| `confidence` | int 0–100 | Confianza declarada por la fuente (0 si no aplica). |
| `is_kev`, `kev_ransomware` | bool | Enriquecimiento con el catálogo CISA KEV. |
| `epss_score`, `epss_percentile` | número 0–1 | Opcionales; se omiten si no hay puntuación. |
| `tags` | string[] | Etiquetas normalizadas. |
| `cves` | string[] | CVEs normalizados en mayúsculas. |
| `iocs` | `{value, normalized, kind}[]` | Indicadores normalizados (`kind`: `url`, `domain`, `ip`, `ip:port`, `md5`, `sha1`, `sha256`, `sha512`, `email`, `other`). |
| `details` | objeto | Metadatos específicos de la fuente. |
| `triage_status` | string | `new`, `reviewing`, `relevant`, `dismissed`. |
| `triage_note` | string | Nota libre (máximo 1000 caracteres; se trunca). |
| `triaged_at` | RFC 3339 | Se omite si nunca se ha hecho triage. |

El payload crudo (`raw`) no aparece en los listados; solo en el detalle del elemento y solo mientras no haya caducado por retención.

## Estadísticas y fuentes

### `GET /api/stats`

Resumen para el panel:

```json
{
  "generated_at": "2026-12-25T12:00:00Z",
  "items_total": 1200,
  "items_24h": 85,
  "items_7d": 420,
  "by_severity": {"critical": 3, "high": 20, "medium": 40, "low": 22},
  "by_type": {"vulnerability": 50, "phishing": 35},
  "by_source": {"nvd": 22, "phishstats": 18, "ransomware_live": 12},
  "triage": {"new": 1100, "reviewing": 10, "relevant": 60, "dismissed": 30},
  "alerts_total": 12,
  "alerts_unread": 4,
  "rules_total": 3,
  "kev_count": 1500,
  "epss_count": 300000,
  "techniques_count": 700,
  "tactics_count": 14,
  "sources_total": 11,
  "sources_ok": 7,
  "sources_error": 1,
  "sources_needs_credentials": 2,
  "sources_disabled": 0,
  "sources_pending": 1,
  "last_item_at": "2026-12-25T11:58:00Z"
}
```

`by_severity`, `by_type` y `by_source` cubren los elementos publicados en las últimas 24 horas; `triage` cubre todos los elementos retenidos. `by_source` agrupa los elementos de 24 h por `source_id` (solo aparecen las fuentes con algún elemento en esa ventana). Los mapas siempre existen (pueden estar vacíos). `last_item_at` se omite si no hay elementos.

### `GET /api/geo`

Resumen geográfico para el monitor global. Solo consulta los elementos retenidos de las dos fuentes que aportan país:

- `ransomware_live`: `details.country` es el **país de la víctima** reportada.
- `phishstats`: `details.countrycode` es el país asociado al registro de phishing.

El código se normaliza a ISO 3166-1 alpha-2 en mayúsculas (dos letras); los registros sin país válido no se descartan, se contabilizan en `records_without_country`. **No representa el origen del atacante** ni se infiere geolocalización por IP.

```json
{
  "generated_at": "2026-12-25T12:00:00Z",
  "countries": [
    {
      "code": "US",
      "name": "Estados Unidos",
      "ransomware": 2,
      "phishing": 1,
      "total": 3,
      "items_24h": 3,
      "last_at": "2026-12-25T09:10:00Z"
    }
  ],
  "records_total": 19,
  "records_with_country": 17,
  "records_without_country": 2,
  "ransomware": 9,
  "phishing": 8
}
```

- `countries`: países con al menos un registro con código válido, ordenados por `total` descendente, luego `ransomware` descendente y luego `code`; `name` es el nombre en español y `last_at` se omite si no hay fecha de publicación.
- `ransomware` y `phishing` de cada país cuentan registros con país válido; `items_24h` cuenta los publicados en las últimas 24 h.
- `records_total`, `records_with_country` y `records_without_country` cubren todos los elementos retenidos de `ransomware_live` y `phishstats`. `ransomware` y `phishing` de la raíz son totales retenidos con país válido.

### `GET /api/sources`

```json
{
  "items": [
    {
      "source_id": "cisa_kev",
      "name": "CISA KEV",
      "category": "vulnerabilities",
      "description": "...",
      "requires_key": false,
      "credential_env": "",
      "docs_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
      "enabled": true,
      "interval_seconds": 300,
      "feed_kind": "catalog",
      "sort_order": 1,
      "status": "pending",
      "next_poll_at": "2026-12-25T12:00:00Z",
      "last_error": "",
      "error_code": "",
      "consecutive_failures": 0,
      "items_last_run": 0,
      "total_items": 0,
      "items_24h": 0,
      "note": "",
      "duration_ms": 0,
      "credentials_configured": true
    }
  ],
  "total": 11
}
```

Nunca se devuelven secretos: solo `requires_key`, `credential_env` (nombre de la variable de entorno) y `credentials_configured`. Estados posibles: `pending`, `ok`, `error`, `backoff`, `rate_limited`, `auth_error`, `needs_credentials`, `disabled`.

`POST /api/sources/{id}/poll` dispara una sincronización manual de una fuente:

- `202 {"status":"queued","source_id":"phishstats"}`
- `404 {"error":"fuente desconocida"}`
- `409` si la fuente está deshabilitada, le faltan credenciales o ya se está sincronizando.
- `503 {"error":"el motor de sincronización no está disponible"}` si el motor no está iniciado.

## Elementos

### `GET /api/items`

Listado paginado y filtrable del flujo. Respuesta:

```json
{"items": [ /* modelo de elemento con iocs */ ], "total": 120, "limit": 50, "offset": 0}
```

| Parámetro | Descripción |
|---|---|
| `q` | Búsqueda libre multitérmino (título, resumen, etiquetas, IOCs, CVEs). Los términos se combinan con AND; cada uno se trunca a 100 runas. |
| `type` | Filtra por tipo exacto. |
| `source_id` | Filtra por fuente. |
| `severity` | `info`, `low`, `medium`, `high` o `critical` (insensible a mayúsculas). |
| `triage` | `new`, `reviewing`, `relevant` o `dismissed`. |
| `tag` | Etiqueta exacta (insensible a mayúsculas). |
| `cve` | CVE normalizado (`CVE-AAAA-NNNN`); `400` si no es válido. |
| `ioc` | IOC normalizado (URL, dominio, IP, hash o email); `400` si no es reconocible. |
| `since` | RFC 3339; elementos con `published_at >= since`. `400` si es inválido. |
| `min_priority` | Entero ≥ 0; elementos con `priority >= min_priority`. |
| `sort` | `priority` (por defecto: prioridad, luego publicación), `published` (publicación, luego prioridad) o `ingested` (ingesta, luego prioridad). |
| `limit` | Por defecto 50; se limita a 200. `0` usa el valor por defecto. |
| `offset` | Por defecto 0. |

Los parámetros fuera de rango o no enteros devuelven `400`. Los elementos se devuelven con IOCs y CVEs, sin payload crudo. `items` siempre es una lista (`[]` si no hay resultados).

### `GET /api/items/{id}`

Devuelve el elemento con su enriquecimiento:

```json
{
  "item": { /* modelo de elemento completo, incluidos CVEs e IOCs */ },
  "raw": { /* payload original, solo si sigue retenido */ },
  "kev": [ /* registros KEV para los CVEs del elemento */ ],
  "epss": [ /* puntuaciones EPSS para los CVEs del elemento */ ],
  "corroboration": 2
}
```

- `raw`, `kev` y `epss` se omiten si están vacíos.
- `corroboration` es el número de fuentes distintas que comparten el `fingerprint` (1 si solo la propia).
- `404 {"error":"elemento no encontrado"}`.

### `PATCH /api/items/{id}/triage`

Cuerpo: `{"status":"reviewing","note":"revisando con SOC"}`.

- `status` debe ser `new`, `reviewing`, `relevant` o `dismissed`; cualquier otro valor devuelve `400`.
- `note` es opcional y se trunca a 1000 runas (se sanea como texto).
- `200` devuelve el elemento actualizado (`triaged_at` = ahora).
- `404 {"error":"elemento no encontrado"}`.

### `GET /api/lookup?q=<ioc|cve>&limit=50`

Resuelve un IOC o CVE, lo normaliza y devuelve los elementos que lo contienen ordenados por prioridad:

```json
{
  "input": "HTTPS://Evil.Example:443/login",
  "kind": "url",
  "normalized": "https://evil.example/login",
  "items": [ /* elementos */ ],
  "total": 1
}
```

- `kind`: `cve`, `url`, `domain`, `ip`, `ip:port`, `md5`, `sha1`, `sha256`, `sha512`, `email`.
- `limit` por defecto 50; máximo 200.
- `400` sin `q` o si el valor no es un IOC/CVE reconocible.

## Catálogos

### `GET /api/kev?q=&limit=100`

Catálogo CISA KEV ordenado por `date_added` descendente. `q` busca en CVE, fabricante, producto, nombre, descripción, acción requerida, ransomware conocido y CWEs. `limit` por defecto 100 (máximo 500). Respuesta: `{"items":[{...}],"total":1500}`. Cada registro: `cve_id`, `vendor`, `product`, `name`, `date_added`, `due_date`, `known_ransomware`, `ransomware`, `short_description`, `required_action`, `notes`, `cwes`, `catalog_version`.

### `GET /api/attack/tactics`

Lista las tácticas ATT&CK: `{"items":[{"shortname":"initial-access","external_id":"TA0001","name":"Initial Access","description":"...","sort_order":1}]}`.

### `GET /api/attack/techniques?q=&tactic=&limit=100`

Técnicas y subtécnicas ordenadas por `external_id` (las técnicas antes que sus subtécnicas). `q` busca en nombre, id externo, STIX id y descripción; `tactic` filtra por `shortname` de táctica. `limit` por defecto 100 (máximo 500). Respuesta: `{"items":[{"external_id":"T1566.001","stix_id":"...","name":"...","description":"...","tactics":["initial-access"],"platforms":["Windows"],"is_subtechnique":true,"deprecated":false,"url":"...","modified":"..."}],"total":2}`.

## Alertas internas

Las alertas las generan las reglas de vigilancia al ingerir elementos nuevos. No hay notificaciones externas.

### `GET /api/alerts?unread=&limit=50&offset=0`

| Parámetro | Descripción |
|---|---|
| `unread` | `true` o `false` (insensible a mayúsculas); cualquier otro valor devuelve `400`. Si se omite, devuelve todas. |
| `limit` | Por defecto 50; máximo 200. |
| `offset` | Por defecto 0. |

```json
{
  "items": [
    {
      "id": "alert-...",
      "rule_id": "rule-...",
      "rule_name": "Phishing bancario",
      "item_id": "phishstats-...",
      "item_title": "Login falso de banco",
      "item_type": "phishing",
      "source_id": "phishstats",
      "source_name": "PhishStats",
      "severity": "high",
      "priority": 72,
      "created_at": "2026-12-25T12:00:00Z"
    }
  ],
  "total": 1,
  "unread": 1
}
```

`read_at` solo aparece en alertas ya leídas. `unread` es el total global de alertas sin leer (no depende de `limit`/`offset`). Orden: más recientes primero, luego prioridad.

### `POST /api/alerts/{id}/read`

Marca una alerta como leída (idempotente). `200 {"ok":true}` o `404 {"error":"alerta no encontrada"}`.

### `POST /api/alerts/read-all`

Marca todas las alertas pendientes como leídas. `200 {"ok":true,"updated":N}` (N puede ser 0).

## Reglas de vigilancia

Una regla vacía coincide con cualquier elemento nuevo; los filtros se combinan con AND. Las reglas nunca generan alertas para elementos del backfill inicial ni para elementos existentes que solo se actualizan.

### `GET /api/rules`

Devuelve `{"items":[ /* reglas */ ],"total":N}`. Regla:

```json
{
  "id": "rule-...",
  "name": "Ransomware crítico",
  "keyword": "lockbit",
  "type": "ransomware",
  "source_id": "ransomware_live",
  "min_priority": 70,
  "enabled": true,
  "created_at": "2026-12-25T12:00:00Z"
}
```

### `POST /api/rules`

Cuerpo (todos los campos salvo `name` son opcionales):

```json
{
  "name": "Ransomware crítico",
  "keyword": "lockbit",
  "type": "ransomware",
  "source_id": "ransomware_live",
  "min_priority": 70,
  "enabled": true
}
```

- `name`: obligatorio, no vacío tras sanear; máximo 120 caracteres.
- `keyword`: máximo 200 caracteres; busca sin distinguir mayúsculas en título, resumen, etiquetas, CVEs, IOCs (valor y forma normalizada) y los detalles `malware`, `signature`, `group` y `victim`.
- `type`: vacío o uno de los tipos válidos de elemento.
- `source_id`: máximo 64 caracteres; sin validar contra el catálogo.
- `min_priority`: 0–100.
- `enabled`: por defecto `true` si se omite.

Devuelve `201` con la regla creada. Entrada inválida → `400`.

### `PUT /api/rules/{id}`

Reemplaza la regla con el mismo cuerpo que `POST`; los campos omitidos toman sus valores por defecto (`enabled:true`, resto vacío/0). Es decir, `PUT` no hace merge parcial. Devuelve `200` con la regla actualizada, `400` si es inválida o `404 {"error":"regla no encontrada"}`.

### `DELETE /api/rules/{id}`

Elimina la regla y, en cascada, sus alertas. Devuelve `200 {"ok":true}` o `404 {"error":"regla no encontrada"}`.

## Mantenimiento

### `POST /api/prune`

Ejecuta la poda de retención de inmediato (sin cuerpo) y devuelve:

```json
{"deleted_items": 12, "cleared_raw": 4}
```

- `deleted_items`: elementos cuyo `last_seen_at` (o `ingested_at`) es anterior a la retención configurada (`storage.retention_days`, 90 días por defecto).
- `cleared_raw`: payloads crudos caducados (`storage.raw_retention_days`, 14 días por defecto).

Los catálogos, reglas y alertas no se podan. Es una operación síncrona sobre SQLite; el planificador ya ejecuta la poda cada hora.

## Flujo SSE: `GET /api/stream`

Conexión de larga duración (`text/event-stream`) autenticada con la misma sesión que el resto de la API. Cabeceras de respuesta:

```
Content-Type: text/event-stream
Cache-Control: no-cache, no-transform
Connection: keep-alive
X-Accel-Buffering: no
```

Al conectar, el servidor envía:

```
retry: 3000

event: ready
data: {"time":"2026-12-25T12:00:00Z","version":"1.0.0"}

```

Después reenvía los eventos publicados por el motor. Cada evento tiene `event: <nombre>` y `data: <json>` y termina en una línea en blanco. Cada 25 segundos sin tráfico envía el comentario `: ping` para mantener viva la conexión. Los nombres de evento se validan (solo letras, dígitos, `_` y `-`, máximo 64 caracteres); los eventos con nombre inválido o payload no serializable se descartan y se registran en el log.

| Evento | Datos |
|---|---|
| `source` | `SourceState` de la fuente que acaba de terminar un poll o cambiar de estado. |
| `items` | `{"source_id","new_count","updated_count","unchanged_count","backfill","items":[...]}` con hasta 10 elementos (los nuevos primero, sin raw). Se emite cuando hay elementos nuevos o actualizados; `backfill:true` indica que proceden de la ventana inicial y no evaluaron reglas. |
| `alerts` | `{"new":[Alert...],"count":N,"unread":N}` con las alertas generadas por una ingesta. |
| `catalog` | `{"source_id","catalog":"kev"\|"epss"\|"attack","version","count","tactics_count","changed_items"}` tras actualizar un catálogo. |
| `prune` | `{"deleted_items":N,"cleared_raw":N}` tras una poda con cambios. |

Detalles de comportamiento:

- La suscripción al hub se registra antes de escribir las cabeceras, de modo que no se pierde ningún evento entre el inicio de la petición y el primer `flush`.
- Cada suscriptor tiene un búfer de 64 eventos. Si se atrasa, el hub descarta sus eventos más antiguos pendientes en lugar de bloquear al motor.
- El servidor reenvía `ready` en cada conexión; no hay reanudación por `Last-Event-ID`. Tras una desconexión, reconecta y recarga los datos por REST si necesitas reconciliar.
- `EventSource` del navegador reconecta automáticamente respetando `retry: 3000`.
- La conexión termina cuando el cliente se desconecta, cuando se llama a `Server.Close()` (apagado ordenado) o cuando se cierra el hub del motor.
- Sin sesión válida devuelve `401` JSON antes de abrir el stream.

## Recursos estáticos y SPA

Fuera de `/api/*` el servidor sirve la SPA embebida:

| Ruta | Comportamiento |
|---|---|
| `/assets/*` | Assets con hash de Vite: `Cache-Control: public, max-age=31536000, immutable`. Si faltan → `404` JSON. |
| `/`, `/index.html` | `index.html` con `Cache-Control: no-cache`. |
| Fichero existente con extensión | Se sirve con su `Content-Type` y `no-cache`. |
| Fichero existente sin extensión | Se sirve con `Content-Type` detectado y `no-cache`. |
| Ruta sin extensión que no es fichero | Fallback a `index.html` con `no-cache` (rutas del cliente como `/stream`, `/items/abc`). |
| Ruta con extensión inexistente | `404` JSON; nunca cae a `index.html`. |
| Cualquier método distinto de `GET`/`HEAD` | `405` JSON con `Allow: GET, HEAD`. |

Los ficheros se sirven con `http.ServeContent`, por lo que se soportan `HEAD`, `Range`, `If-Modified-Since` y `Last-Modified`. La API desconocida (`/api/...`) siempre devuelve `404 {"error":"endpoint no encontrado"}` y no cae al fallback de la SPA.
