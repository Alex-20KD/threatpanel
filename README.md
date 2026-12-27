# ThreatPanel

Panel web autoalojado de inteligencia de amenazas que reúne **11 fuentes directas** en un único ejecutable. Sin intermediarios de mensajería, sin brokers externos y sin servicios SaaS obligatorios: el binario consulta las fuentes, normaliza los datos, los guarda en SQLite y sirve su propio panel en tiempo casi real.

> Estado: **v1 operativa** lista para autoalojar en local o equipo pequeño. Incluye backend, conectores, planificador, API REST/SSE, autenticación, panel React embebido, CLI, `Makefile`, unidad systemd, `Dockerfile`, CI y documentación. El historial de cambios está en [`CHANGELOG.md`](CHANGELOG.md).

## Qué problema resuelve

Las fuentes públicas de inteligencia están dispersas, tienen formatos distintos, ritmos de actualización diferentes y límites de uso. ThreatPanel las convierte en un único flujo priorizado: qué está pasando, cuándo se publicó, de dónde viene, qué indicadores contiene y si merece revisión.

El panel está pensado para uso local o de equipo pequeño. No bloquea tráfico, no escanea objetivos y no envía alertas a servicios externos: las alertas viven dentro del panel.

## Fuentes v1

| # | Fuente | Aportación | Credencial | Ritmo por defecto |
|---|---|---|---|---|
| 1 | CISA KEV | Vulnerabilidades explotadas | No | 5 min |
| 2 | NVD CVE API 2.0 | Metadatos CVE/CVSS/CPE | Recomendada | 5 min (2–5 min) |
| 3 | MITRE ATT&CK TAXII 2.1 | Técnicas y tácticas | No | 24 h / por release |
| 4 | FIRST EPSS | Probabilidad de explotación | No | 24 h (snapshot diario) |
| 5 | AlienVault OTX | Pulsos comunitarios e IOCs | Sí | 2 min |
| 6 | abuse.ch ThreatFox | IOCs de malware y C2 | Sí (Auth-Key) | 5 min |
| 7 | abuse.ch URLhaus | URLs de distribución de malware | Sí (Auth-Key) | 5 min |
| 8 | abuse.ch MalwareBazaar | Muestras recientes (solo metadatos) | Sí (Auth-Key) | 5 min |
| 9 | PhishStats | URLs de phishing | Opcional | 90 min |
| 10 | Ransomware.live API-PRO | Víctimas de ransomware | Sí (token) | 30 min |
| 11 | CISA Cybersecurity Advisories | Alertas y mitigaciones | No | 15 min |

Los ritmos reflejan la cadencia real de cada fuente, su caché o sus cuotas. El panel muestra siempre la fecha de publicación original y la de ingesta. Endpoints, límites y condiciones de uso en [`docs/FEEDS.md`](docs/FEEDS.md).

## Arquitectura

- **Go 1.27** y un único binario estático con la interfaz web embebida (`go:embed`).
- **SQLite en modo WAL** con driver Go puro; sin CGO y sin servidor de base de datos.
- **Planificador en proceso** con cursor, ETag/Last-Modified, backoff y `Retry-After` por fuente.
- **SSE** para actualizaciones en vivo del panel.
- **React 19 + TypeScript + Vite** compilado dentro del binario; sin CDNs ni recursos externos (CSP `script-src 'self'`).
- Autenticación local por contraseña con cookie de sesión firmada; obligatoria si se escucha fuera de `127.0.0.1`.
- Vigilancia interna con reglas y alertas dentro del panel; sin email, Telegram, Slack ni webhooks.

Más detalle en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/API.md`](docs/API.md) y [`docs/SECURITY.md`](docs/SECURITY.md).

## Panel

La interfaz sigue un tema oscuro violeta/magenta tipo centro de mando, responsive y sin recursos externos:

- **Monitor global (`/`)**: 8 indicadores reales (eventos, CVE NVD, ransomware, phishing, KEV, EPSS, alertas sin leer y salud de fuentes), relojes por zona horaria, estado LIVE del SSE, globo mundial offline con giro continuo (también al pasar el ratón, arrastrar o seleccionar, con inercia) y trazas de ataque ilustrativas hacia los países reportados, y ranking de países, además del radar priorizado, la salud de las fuentes, la severidad en 24 h y el triage.
- **Mapa honesto**: el globo usa `world-atlas`/`d3-geo`/`topojson-client` empaquetados en el bundle y solo representa el país informado por la fuente: víctima en Ransomware.live y país del registro en PhishStats. No es el origen del atacante ni una geolocalización por IP; los registros sin país válido se contabilizan aparte. Las trazas animadas salen del borde del globo hacia el país reportado y su origen es ilustrativo (las fuentes no publican país de origen del atacante), y así se indica en la leyenda, el aviso y la etiqueta ARIA. El giro solo se detiene con el botón «Pausar giro» o con `prefers-reduced-motion` (en ese caso las trazas quedan estáticas).
- **Resto de vistas**: flujo con filtros y paginación, detalle con procedencia/corroboración/triage, búsqueda IOC/CVE, catálogo KEV, explorador ATT&CK, alertas internas, reglas de vigilancia y estado de fuentes.

Detalles técnicos y criterios del rediseño en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) y [`docs/API.md`](docs/API.md).

## Inicio rápido

Requisitos: Go 1.27+, Node.js 22+ y npm.

```bash
make build                                   # frontend + binario en bin/threatpanel
./bin/threatpanel doctor                     # valida configuración, base de datos, fuentes y SPA
THREATPANEL_ADMIN_PASSWORD='contraseña-larga-y-única' \
  ./bin/threatpanel serve                    # http://127.0.0.1:8787
```

- Por defecto escucha en `127.0.0.1:8787` y crea `./data/threatpanel.db`. Sin contraseña, la autenticación está deshabilitada (solo permitido en loopback).
- Para configurar fuentes, retención o claves, copia [`config.example.yaml`](config.example.yaml) a `config.local.yaml` (ignorado por git) y pásalo con `--config config.local.yaml`.
- Para que las sesiones sobrevivan a reinicios, define `THREATPANEL_SESSION_SECRET` (mínimo 16 caracteres; recomendado ≥32 aleatorios).
- Las fuentes con credencial obligatoria (OTX, abuse.ch, Ransomware.live) permanecen inactivas hasta configurar sus claves; el resto funciona sin ellas. Los nombres exactos de variables están en [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) y [`docs/FEEDS.md`](docs/FEEDS.md).

## Despliegue

- **systemd (recomendado en Linux):** usuario dedicado `threatpanel`, unidad endurecida en [`deploy/threatpanel.service`](deploy/threatpanel.service), secretos en `/etc/threatpanel/threatpanel.env`, datos en `/var/lib/threatpanel` y proxy inverso TLS delante. Procedimiento completo, copias de seguridad y actualización en [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).
- **Docker:** imagen multi-etapa con usuario sin privilegios y volumen `/data`:

```bash
docker build --build-arg VERSION=1.0.0 -t threatpanel:1.0.0 .
docker run -d --name threatpanel -p 127.0.0.1:8787:8787 \
  -e THREATPANEL_ADMIN_PASSWORD='contraseña-larga-y-única' \
  -e THREATPANEL_SESSION_SECRET='secreto-aleatorio-de-32-o-mas' \
  -v threatpanel-data:/data threatpanel:1.0.0
curl -fsS http://127.0.0.1:8787/api/health
```

- **Vercel no es apto para el backend** (proceso continuo, SQLite persistente y SSE de larga duración). Los entornos aislados sin salida HTTPS no tienen ingesta en vivo; la importación offline está prevista para versiones futuras.
- Expón el panel solo detrás de TLS (proxy inverso o VPN). El binario sirve HTTP en claro y no implementa TLS; consulta [`docs/SECURITY.md`](docs/SECURITY.md) antes de abrirlo a la red.

## Documentación

| Documento | Contenido |
|---|---|
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | Compilación, configuración y variables, `doctor`/`serve`, systemd, Docker, proxy TLS, backups, verificación y solución de problemas. |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Modelo de amenazas, autenticación y sesiones, CSRF, CSP y cabeceras, secretos, hardening, cadena de suministro, limitaciones y checklist. |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Componentes, flujo de datos, normalización, prioridad, persistencia y decisiones aplazadas. |
| [`docs/FEEDS.md`](docs/FEEDS.md) | Las 11 fuentes: endpoints, formato, credenciales, límites y condiciones de uso. |
| [`docs/API.md`](docs/API.md) | Endpoints REST, SSE, autenticación, modelos y códigos de error. |
| [`CHANGELOG.md`](CHANGELOG.md) | Registro cronológico de cambios. |

## Desarrollo

```bash
make deps              # npm ci en web/
make dev-backend       # API + SPA embebida en :8787
make dev-frontend      # Vite en :5173 con proxy /api -> :8787
make frontend          # compila la SPA a internal/web/dist
make test              # go vet, go test y build del frontend
make help              # lista los objetivos del Makefile
```

Para probar el frontend en caliente, arranca `make dev-backend` en una terminal y `make dev-frontend` en otra y abre `http://127.0.0.1:5173`. El frontend compilado se sirve siempre desde el binario; no hay dependencias de CDNs.

## Licencia

MIT. Los datos de cada fuente mantienen sus propias condiciones de uso; consulta [`docs/FEEDS.md`](docs/FEEDS.md).
