# ThreatPanel

Panel web autoalojado de inteligencia de amenazas que reúne **11 fuentes directas** en un único ejecutable. Sin intermediarios de mensajería, sin brokers externos y sin servicios SaaS obligatorios: el binario consulta las fuentes, normaliza los datos, los guarda en SQLite y sirve su propio panel en tiempo casi real.

> Estado: proyecto en construcción activa. La especificación y el registro de cambios están en [`docs/`](docs/) y [`CHANGELOG.md`](CHANGELOG.md).

## Qué problema resuelve

Las fuentes públicas de inteligencia están dispersas, tienen formatos distintos, ritmos de actualización diferentes y límites de uso. ThreatPanel las convierte en un único flujo priorizado: qué está pasando, cuándo se publicó, de dónde viene, qué indicadores contiene y si merece revisión.

El panel está pensado para uso local o de equipo pequeño. No bloquea tráfico, no escanea objetivos y no envía alertas a servicios externos: las alertas viven dentro del panel.

## Fuentes previstas para la v1

| # | Fuente | Aportación | Credencial | Ritmo |
|---|---|---|---|---|
| 1 | CISA KEV | Vulnerabilidades explotadas | No | 5 min |
| 2 | NVD CVE API 2.0 | Metadatos CVE/CVSS/CPE | Recomendada | 2–5 min |
| 3 | MITRE ATT&CK TAXII 2.1 | Técnicas y tácticas | No | Diario / por release |
| 4 | FIRST EPSS | Probabilidad de explotación | No | Diario |
| 5 | AlienVault OTX | Pulsos comunitarios e IOCs | Sí | 2 min |
| 6 | abuse.ch ThreatFox | IOCs de malware y C2 | Sí (Auth-Key) | 5 min |
| 7 | abuse.ch URLhaus | URLs de distribución de malware | Sí (Auth-Key) | 5 min |
| 8 | abuse.ch MalwareBazaar | Muestras recientes (solo metadatos) | Sí (Auth-Key) | 5 min |
| 9 | PhishStats | URLs de phishing | Opcional | 90 min |
| 10 | Ransomware.live API-PRO | Víctimas de ransomware | Sí (token) | 30 min |
| 11 | CISA Cybersecurity Advisories | Alertas y mitigaciones | No | 15 min |

Los ritmos reflejan la cadencia real de cada fuente, su caché o sus cuotas. El panel muestra siempre la fecha de publicación original y la de ingesta.

## Arquitectura

- **Go 1.27** y un único binario estático con la interfaz web embebida.
- **SQLite en modo WAL** con driver Go puro; sin CGO y sin servidor de base de datos.
- **Planificador en proceso** con cursor, ETag/Last-Modified, backoff y `Retry-After` por fuente.
- **SSE** para actualizaciones en vivo del panel.
- **React + TypeScript + Vite** compilado dentro del binario.
- Autenticación local opcional por contraseña; obligatoria si se escucha fuera de `127.0.0.1`.

Más detalle en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) y [`docs/FEEDS.md`](docs/FEEDS.md).

## Desarrollo

Requisitos: Go 1.27+, Node.js 22+ y npm.

```bash
make dev-backend       # API en :8787 (requiere build previo del frontend o proxy)
make dev-frontend      # Vite en :5173 con proxy a :8787
make test              # pruebas Go y build del frontend
make build             # binario en bin/threatpanel
```

La guía completa de instalación, configuración y despliegue estará en [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) a medida que avance la implementación.

## Licencia

MIT. Los datos de cada fuente mantienen sus propias condiciones de uso; consulta [`docs/FEEDS.md`](docs/FEEDS.md).
