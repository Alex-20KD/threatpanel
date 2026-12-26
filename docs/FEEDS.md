# Fuentes de inteligencia

Este documento registra las 11 fuentes de la v1, cómo se accede a ellas, sus límites conocidos y las condiciones de uso que afectan al despliegue. La validación se realizó el **25 de diciembre de 2026**.

## Resumen

| # | ID interno | Fuente | Aportación | Credencial | Intervalo por defecto | Cadencia real / notas |
|---|---|---|---|---|---|---|
| 1 | `cisa_kev` | CISA Known Exploited Vulnerabilities | CVE explotadas, ransomware conocido, fecha límite | Ninguna | 5 min | Catálogo JSON pequeño; cambia pocas veces por semana |
| 2 | `nvd` | NVD CVE API 2.0 | CVE, CVSS, CWE, productos afectados | API key opcional | 5 min | Sin clave: 5 req/30 s; con clave: 50 req/30 s |
| 3 | `mitre_attack` | MITRE ATT&CK TAXII 2.1 | Tácticas y técnicas (Enterprise) | Ninguna | 24 h | 50 req/10 min por IP; catálogo por release |
| 4 | `epss` | FIRST EPSS API | Probabilidad y percentil de explotación | Ninguna | 24 h | Actualización diaria |
| 5 | `otx` | AlienVault OTX | Pulsos comunitarios e IOCs | `X-OTX-API-KEY` gratuita | 2 min | Requiere suscribir pulsos en la cuenta OTX |
| 6 | `threatfox` | abuse.ch ThreatFox | IOCs de malware y C2 | Auth-Key de abuse.ch | 5 min | API `get_iocs`, días recientes |
| 7 | `urlhaus` | abuse.ch URLhaus | URLs de distribución de malware | Auth-Key de abuse.ch | 5 min | API de URLs recientes; uso justo |
| 8 | `malwarebazaar` | abuse.ch MalwareBazaar | Muestras recientes (metadatos) | Auth-Key de abuse.ch | 5 min | No descarga binarios |
| 9 | `phishstats` | PhishStats | URLs de phishing y metadatos | API key opcional | 90 min | 50 req/día anónimas; 150/día gratis con clave; refresco ~90 min |
| 10 | `ransomware_live` | Ransomware.live API-PRO | Víctimas y grupos de ransomware | `X-API-KEY` gratuita | 30 min | Caché de 30 min; no comercial; atribución obligatoria |
| 11 | `cisa_advisories` | CISA Cybersecurity Advisories (RSS) | Alertas, campañas, mitigaciones, ICS | Ninguna | 15 min | RSS oficial; texto narrativo |

## Detalle por fuente

### 1. CISA KEV
- Endpoint: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
- Campos usados: `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`, `notes`.
- Estado del catálogo en la validación: 1.867 entradas, versión 2026.12.23.
- La carga inicial guarda el catálogo para enriquecimiento; no genera una avalancha de alertas porque solo los elementos recientes disparan reglas.

### 2. NVD CVE API 2.0
- Endpoint: `https://services.nvd.nist.gov/rest/json/cves/2.0`.
- Incremental por `lastModStartDate`/`lastModEndDate` y paginación `startIndex`/`resultsPerPage`.
- Carga inicial por defecto: últimos 30 días.
- Clave gratuita recomendada: cabecera `apiKey`. El planificador espacia las peticiones para respetar el límite sin clave.
- `published_at` del flujo es `lastModified`; la fecha original se conserva en el detalle.

### 3. MITRE ATT&CK
- Descubrimiento TAXII 2.1: `https://attack-taxii.mitre.org/taxii2/` con cabecera `Accept: application/taxii+json;version=2.1`.
- El descubrimiento devuelve los API roots (`/api/v21/attack-20.2`, ...). El conector elige la última release estable (ignora los roots con `beta`); en la validación del 25 de diciembre de 2026 la última era `attack-20.2`.
- Se consulta la colección Enterprise (`x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019`) con `match[type]=attack-pattern,x-mitre-tactic`: 882 objetos (867 técnicas/subtécnicas y 15 tácticas) en 2,9 MB.
- El release se guarda como cursor: si no cambia, no se vuelve a descargar el catálogo. La API admite paginación (`more`/`next` cuando se usa `limit`), pero la petición sin `limit` devuelve el catálogo completo; el conector exige tácticas y técnicas no vacías para reemplazarlo.
- Límite: 50 peticiones cada 10 minutos por IP. Se comprueba una vez al día; solo se descarga cuando cambia el release.
- No se usa para alertas del flujo: alimenta el explorador de TTPs.

### 4. FIRST EPSS
- Endpoint actual: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (redirige a `epss_scores-AAAA-MM-DD.csv.gz`; el cliente sigue la redirección).
- Snapshot diario completo en CSV gzip (el conector acepta también CSV plano): comentario inicial `#model_version:...,score_date:...`, cabecera `cve,epss,percentile` y una fila por CVE.
- Estado en la validación del 25 de diciembre de 2026: 434.330 puntuaciones, 3,0 MB comprimidos / 13,3 MB descomprimidos, `score_date:2026-12-25T12:00:20Z`.
- Se descarga el conjunto vigente completo (límites: 128 MiB comprimido, 256 MiB descomprimido, mínimo 1.000 puntuaciones para aceptarlo) y se reemplaza de forma atómica. El `score_date` se guarda como fecha de puntuación y cursor.
- Enriquecimiento de CVE; no es un flujo de eventos.

### 5. AlienVault OTX
- Endpoint: `https://otx.alienvault.com/api/v1/pulses/subscribed`.
- Cabecera `X-OTX-API-KEY`. Sin clave devuelve 403 `Authentication required`.
- Solo devuelve pulsos suscritos por la cuenta: es necesario suscribirse a autores/pulsos relevantes en OTX para que haya contenido.
- `attack_ids` puede venir como string (`"T1566"`) o como objeto (`{"id":"T1566","name":"..."}`); el conector acepta ambos formatos y deduplica los identificadores.
- Se limita la paginación y el número de indicadores por pulso para controlar volumen.

### 6. abuse.ch ThreatFox
- Endpoint: `POST https://threatfox-api.abuse.ch/api/v1/`.
- Cabecera `Auth-Key`; cuerpo `{"query":"get_iocs","days":1}` (validado en documentación oficial).
- Respuesta con `query_status` y `data[]`; `botnet_cc` se clasifica como `c2`, el resto como `malware`/`c2` según tipo.
- La misma Auth-Key de abuse.ch sirve para ThreatFox, URLhaus y MalwareBazaar.

### 7. abuse.ch URLhaus
- Endpoint: `GET https://urlhaus-api.abuse.ch/v1/urls/recent/` con cabecera `Auth-Key`.
- Devuelve las URLs añadidas recientemente (hasta 3 días); se acota el número procesado por poll.
- Una URL `online` tiene más prioridad que una `offline`.

### 8. abuse.ch MalwareBazaar
- Endpoint: `POST https://mb-api.abuse.ch/api/v1/` con cabecera `Auth-Key` y cuerpo `query=recent_detections` o `query=get_recent&selector=time`.
- Solo metadatos: hashes, nombre de fichero, tipo, firma, tags, primeros/últimos vistos. Nunca se descargan muestras.

### 9. PhishStats
- Endpoint: `GET https://api.phishstats.info/api/phishing?_sort=-date&_size=100`.
- Cabecera opcional `X-API-Key` (`psk_...`). Anónimo: 50 peticiones/día y 20/min por IP. Registrado gratis: 150/día.
- El refresco de datos de la fuente es aproximadamente de 90 minutos; no se consulta más a menudo.
- Los campos `page_text` y `screenshot` se descartan antes de guardar el payload para reducir tamaño.

### 10. Ransomware.live API-PRO
- Endpoint: `GET https://api-pro.ransomware.live/victims/recent?order=discovered`.
- Cabecera `X-API-KEY`; token gratuito en `https://www.ransomware.live/my`.
- Devuelve hasta 100 víctimas activas recientes con `victim`, `group`, `attackdate`, `discovered`, `country`, `activity`, `website`, `id`, `permalink`.
- Caché de 30 minutos: no se consulta con más frecuencia.
- **Condiciones:** uso no comercial sin autorización expresa, atribución a Ransomware.live, sin republicar datos crudos ni ofrecer una API que los revenda. Un panel público en Vercel requeriría revisión/permiso.

### 11. CISA Cybersecurity Advisories
- Feed RSS: `https://www.cisa.gov/cybersecurity-advisories/all.xml`.
- Campos: `title`, `link`, `description` (HTML saneado a texto), `pubDate`, `guid`.
- Aporta narrativa y mitigaciones; se etiqueta como aviso, no como IOC.

## Fuentes descartadas en la validación

- **Feodo Tracker (abuse.ch):** la propia web indica que el dataset está vacío desde Operation Endgame.
- **SSLBL (abuse.ch):** retirada anunciada para el 2 de febrero de 2027.
- **OpenPhish Community:** actualización cada 12 horas y solo uso no comercial; el plan de 5 minutos es de pago.
- **SANS ISC / DShield API:** resúmenes diarios; útil para un módulo futuro de ruido/escaneo, no para tiempo real.

## Claves y variables de entorno

| Fuente | Variable | Obligatoria |
|---|---|---|
| abuse.ch (ThreatFox, URLhaus, MalwareBazaar) | `THREATPANEL_ABUSECH_AUTH_KEY` | Sí para activarlas |
| AlienVault OTX | `THREATPANEL_OTX_API_KEY` | Sí para activarla |
| PhishStats | `THREATPANEL_PHISHSTATS_API_KEY` | No (anónimo limitado) |
| Ransomware.live | `THREATPANEL_RANSOMWARE_LIVE_API_KEY` | Sí para activarla |
| NVD | `THREATPANEL_NVD_API_KEY` | No (recomendada) |
| Panel | `THREATPANEL_ADMIN_PASSWORD` | Obligatoria si se escucha fuera de localhost |

Las fuentes sin credencial se muestran en el panel como **Sin credencial**, no como error, y el resto sigue funcionando.
