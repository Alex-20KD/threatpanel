# Despliegue de ThreatPanel (v1)

ThreatPanel es un único binario Go con el frontend embebido y SQLite como única dependencia de datos. Esta guía cubre la compilación, la configuración, el despliegue local con systemd, el despliegue con Docker, el proxy inverso TLS, las copias de seguridad y la verificación posterior.

Para el modelo de amenazas y las medidas de seguridad, consulta [`SECURITY.md`](SECURITY.md). Para la descripción interna, [`ARCHITECTURE.md`](ARCHITECTURE.md). Para los endpoints y condiciones de uso de cada fuente, [`FEEDS.md`](FEEDS.md).

## Requisitos

### Para compilar

- **Go 1.27+** (el proyecto no usa CGO; `CGO_ENABLED=0` produce un binario estático).
- **Node.js 22+ y npm** (probado con Node 26) para compilar el frontend React/TypeScript/Vite a `internal/web/dist`, que se embebe en el binario.
- `make` y `git` (opcionales pero recomendados; el `Makefile` automatiza build, test y metadatos de versión).
- Para la imagen Docker: Docker 24+ con `docker build`. El `Dockerfile` multi-etapa usa `node:26-alpine`, `golang:1.27-alpine` y `alpine:3.23`.

### Para ejecutar

- Linux (amd64/arm64; el binario es estático). También puede ejecutarse en macOS compilando para esa plataforma, aunque el despliegue documentado es Linux.
- Un usuario sin privilegios con permiso de escritura sobre el directorio de la base de datos (y sobre el propio archivo SQLite y sus `-wal`/`-shm`).
- **Salida HTTPS (443)** hacia los endpoints de las fuentes que se activen. Los hosts están en [`FEEDS.md`](FEEDS.md); si la red es restringida, permite esos destinos.
- **Entrada** en `127.0.0.1:8787` (valor por defecto). Para acceso remoto se recomienda un proxy inverso con TLS delante; no se recomienda publicar el puerto del binario directamente.
- Disco para SQLite. Los payloads crudos se truncan a 16 KiB como vista previa y se purgan según `raw_retention_days` (14 días por defecto); los elementos se purgan según `retention_days` (90 días por defecto). El tamaño real depende del volumen de fuentes activas y de la retención.

## Compilación y pruebas

```bash
make build        # compila el frontend y genera bin/threatpanel con versión/commit/fecha
make test         # go vet, go test y build del frontend
make doctor       # ejecuta 'threatpanel doctor' con la configuración por defecto/entorno
make help         # lista todos los objetivos
```

Objetivos disponibles:

| Objetivo | Descripción |
|---|---|
| `make build` | Compila el frontend (`make frontend`) y el binario en `bin/threatpanel` con `CGO_ENABLED=0`, `-trimpath` y `-ldflags` que inyectan `main.version`, `main.commit` y `main.date`. |
| `make test` | Ejecuta `go vet ./...`, `go test ./...` y `npm run build` en `web/`. |
| `make frontend` | Ejecuta `npm run build` (typecheck + Vite) y deja el resultado en `internal/web/dist`. |
| `make deps` | Instala las dependencias del frontend con `npm ci`. |
| `make dev-backend` | Arranca `go run ./cmd/threatpanel serve` (usa el frontend ya compilado/embebido). |
| `make dev-frontend` | Arranca Vite en `:5173` con proxy de `/api` a `http://127.0.0.1:8787`. |
| `make doctor` | Ejecuta `go run ./cmd/threatpanel doctor`. |
| `make clean` | Elimina `bin/`. |

Funcionamiento del `Makefile`:

- `VERSION` se obtiene de `git describe --tags --abbrev=0 --dirty`; si no hay etiquetas usa `1.0.0-dev`. Se puede sobrescribir: `make build VERSION=1.0.0 COMMIT=$(git rev-parse --short HEAD)`.
- La compilación manual equivalente es:

```bash
cd web && npm ci --no-audit --no-fund && npm run build && cd ..
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=1.0.0 -X main.commit=$(git rev-parse --short HEAD) -X main.date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o bin/threatpanel ./cmd/threatpanel
```

- El frontend debe compilarse **antes** que el binario: `internal/web/embed.go` usa `go:embed all:dist` y el binario sirve lo que haya en `internal/web/dist`.
- La integración continua (`.github/workflows/ci.yml`) repite en cada push/PR a `main`: `npm ci`, `npm run build`, comprobación de `gofmt -l`, `go vet ./...`, `go test -count=1 ./...`, `go test -race -count=1 ./...` y `make build`, con permisos de solo lectura.

Verificación del binario:

```bash
./bin/threatpanel version
# threatpanel 1.0.0-dev (commit 8d18140, built 2026-12-26T00:15:46Z)
# go1.27.5 linux/amd64
```

## Configuración

### Orden de resolución

1. Archivo YAML indicado con `--config`. Si se omite, se usa la ruta de la variable `THREATPANEL_CONFIG`. Si tampoco existe, se parte de los valores por defecto.
2. Los valores del YAML sobrescriben los valores por defecto. Los **campos desconocidos se rechazan** (no se ignoran silenciosamente).
3. Las variables de entorno no vacías sobrescriben el archivo. Una variable definida como cadena vacía o solo espacios se ignora.
4. En `serve`, los flags `--listen` y `--db` sobrescriben la configuración resultante. `doctor` acepta `--config` y `--db` (no `--listen`).

Toma [`config.example.yaml`](../config.example.yaml) como plantilla. No guardes contraseñas ni claves reales en el repositorio; los archivos locales `config.local.yaml`, `.env` y `*.db*` están ignorados por git.

### Claves YAML

| Clave | Por defecto | Notas |
|---|---|---|
| `server.listen` | `127.0.0.1:8787` | Si no es loopback (`127.0.0.0/8`, `::1`, `localhost`), `auth.password` es obligatoria. Un host vacío (`:8787`) o `0.0.0.0` no son loopback. |
| `auth.password` | vacío | Contraseña local del panel. Vacía = sin autenticación (solo permitido en loopback). |
| `auth.session_secret` | vacío | Secreto para firmar la cookie de sesión; si se define, mínimo 16 caracteres. Vacío = clave aleatoria por proceso (las sesiones caducan al reiniciar). |
| `storage.path` | `./data/threatpanel.db` | Ruta del archivo SQLite (relativa al directorio de trabajo si no es absoluta). Se crean `-wal` y `-shm` junto a él. |
| `storage.retention_days` | `90` | Retención de elementos, alertas y catálogos: 1–3650 días. |
| `storage.raw_retention_days` | `14` | Retención de payloads crudos: 0–`retention_days` (0 = no se conservan). |
| `sources.<fuente>.enabled` | `true` | Activa o desactiva cada fuente. |
| `sources.<fuente>.interval` | ver tabla | Intervalo de sondeo; no puede ser inferior al mínimo de la fuente. |
| `sources.nvd.api_key` | vacío | Clave de NVD (recomendada). Sin clave, el intervalo mínimo de NVD es 5 min. |
| `sources.nvd.initial_window_days` | `30` | Ventana de la carga inicial de NVD: 1–120 días. |
| `sources.otx.api_key` | vacío | Clave de AlienVault OTX (necesaria para activar la fuente). |
| `sources.phishstats.api_key` | vacío | Clave opcional de PhishStats. |
| `sources.ransomware_live.api_key` | vacío | Token de API-PRO de Ransomware.live (necesario para activar la fuente). |
| `sources.abusech.auth_key` | vacío | Auth-Key compartida por ThreatFox, URLhaus y MalwareBazaar. |

Ritmos por defecto y mínimos validados:

| Fuente | ID | Por defecto | Mínimo | Credencial |
|---|---|---|---|---|
| CISA KEV | `cisa_kev` | 5m | 1m | No |
| NVD | `nvd` | 5m | 2m (5m sin `api_key`) | Opcional |
| MITRE ATT&CK | `mitre_attack` | 24h | 6h | No |
| FIRST EPSS | `epss` | 24h | 6h | No |
| AlienVault OTX | `otx` | 2m | 2m | Sí (`THREATPANEL_OTX_API_KEY`) |
| ThreatFox | `threatfox` | 5m | 5m | Sí (`THREATPANEL_ABUSECH_AUTH_KEY`) |
| URLhaus | `urlhaus` | 5m | 5m | Sí (`THREATPANEL_ABUSECH_AUTH_KEY`) |
| MalwareBazaar | `malwarebazaar` | 5m | 5m | Sí (`THREATPANEL_ABUSECH_AUTH_KEY`) |
| PhishStats | `phishstats` | 90m | 90m | Opcional |
| Ransomware.live | `ransomware_live` | 30m | 30m | Sí (`THREATPANEL_RANSOMWARE_LIVE_API_KEY`) |
| CISA Advisories | `cisa_advisories` | 15m | 5m | No |

Las fuentes con credencial obligatoria sin configurar aparecen como `needs_credentials` y permanecen inactivas sin afectar al resto. Sus condiciones de uso y límites están en [`FEEDS.md`](FEEDS.md).

### Variables de entorno

| Variable | Equivale a | Notas |
|---|---|---|
| `THREATPANEL_CONFIG` | `--config` | Ruta del YAML; el flag tiene prioridad. |
| `THREATPANEL_LISTEN` | `server.listen` | `--listen` tiene prioridad. |
| `THREATPANEL_DB_PATH` | `storage.path` | `--db` tiene prioridad. |
| `THREATPANEL_ADMIN_PASSWORD` | `auth.password` | Obligatoria si se escucha fuera de loopback. |
| `THREATPANEL_SESSION_SECRET` | `auth.session_secret` | Recomendada en producción; mínimo 16 caracteres. |
| `THREATPANEL_NVD_API_KEY` | `sources.nvd.api_key` | |
| `THREATPANEL_ABUSECH_AUTH_KEY` | `sources.abusech.auth_key` | Compartida por ThreatFox, URLhaus y MalwareBazaar. |
| `THREATPANEL_OTX_API_KEY` | `sources.otx.api_key` | |
| `THREATPANEL_PHISHSTATS_API_KEY` | `sources.phishstats.api_key` | |
| `THREATPANEL_RANSOMWARE_LIVE_API_KEY` | `sources.ransomware_live.api_key` | |

Las variables de entorno son la forma recomendada de pasar secretos en producción (archivo `EnvironmentFile` de systemd, `--env-file` de Docker o secretos del orquestador), con permisos restrictivos.

## `doctor` y `serve`

```bash
threatpanel doctor [--config archivo.yaml] [--db ruta.db]
threatpanel serve  [--config archivo.yaml] [--listen host:puerto] [--db ruta.db]
```

- **`doctor`** valida la configuración, abre la base de datos (creando el esquema si no existe), construye el motor sin arrancar el planificador y muestra: escucha, autenticación (habilitada o no), estado del secreto de sesión, retención, presencia del frontend embebido, tabla de las 11 fuentes (estado, si requiere clave, credencial configurada/FALTA, variable de entorno e intervalo) y resumen de elementos, alertas, reglas y catálogos. **Nunca imprime contraseñas ni claves**. Ejecútalo antes de habilitar el servicio y después de cada cambio de configuración.
- **`serve`** abre la base de datos, arranca el planificador, sirve la API/SSE y la SPA embebida, y escribe logs estructurados (`slog` en texto) a `stderr` sin secretos. Avisa si la autenticación está deshabilitada o si faltan credenciales de fuentes. Ante `SIGINT` o `SIGTERM` realiza un apagado ordenado: cierra streams SSE → para el planificador → drena las peticiones HTTP restantes (hasta 10 s) → cierra SQLite → sale con `0`.

Códigos de salida: `0` correcto, `1` error de configuración/base de datos/arranque, `2` uso incorrecto o flags inválidos.

Consejo: ejecuta `doctor` como el mismo usuario que ejecutará el servicio (no como root) para no crear archivos SQLite propiedad de root en el directorio de datos.

## Despliegue local con systemd

La unidad de referencia está en [`deploy/threatpanel.service`](../deploy/threatpanel.service): usuario `threatpanel`, `WorkingDirectory=/var/lib/threatpanel`, `EnvironmentFile=-/etc/threatpanel/threatpanel.env`, `ExecStart=/usr/local/bin/threatpanel serve --config /etc/threatpanel/config.yaml`, `TimeoutStopSec=30s`, `UMask=0077` y endurecimiento (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `MemoryDenyWriteExecute`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `ReadWritePaths=/var/lib/threatpanel`, etc.).

### 1. Usuario y directorios

```bash
sudo useradd --system --user-group --home-dir /var/lib/threatpanel --shell /usr/sbin/nologin threatpanel
sudo install -d -o threatpanel -g threatpanel -m 0700 /var/lib/threatpanel
sudo install -d -o root -g threatpanel -m 0750 /etc/threatpanel
```

### 2. Binario

```bash
make build
sudo install -o root -g root -m 0755 bin/threatpanel /usr/local/bin/threatpanel
/usr/local/bin/threatpanel version
```

### 3. Configuración

```bash
sudo install -o root -g threatpanel -m 0640 config.example.yaml /etc/threatpanel/config.yaml
```

Edita `/etc/threatpanel/config.yaml` y, como mínimo:

- `server.listen: 127.0.0.1:8787` (loopback; el acceso externo va por el proxy inverso).
- `storage.path: /var/lib/threatpanel/threatpanel.db` (debe estar dentro de `ReadWritePaths` de la unidad).
- Ajusta `retention_days` y `raw_retention_days` si lo necesitas.

Crea `/etc/threatpanel/threatpanel.env` con permisos `0640 root:threatpanel` y las variables sensibles (systemd lo carga como entorno del proceso; no uses `export`):

```bash
sudo install -o root -g threatpanel -m 0640 /dev/null /etc/threatpanel/threatpanel.env
sudoedit /etc/threatpanel/threatpanel.env
```

Contenido de ejemplo (sustituye los valores):

```ini
THREATPANEL_ADMIN_PASSWORD=<contraseña larga y única>
THREATPANEL_SESSION_SECRET=<secreto aleatorio de al menos 32 caracteres, p. ej. openssl rand -base64 48>
THREATPANEL_NVD_API_KEY=<opcional>
THREATPANEL_ABUSECH_AUTH_KEY=<opcional; ThreatFox, URLhaus y MalwareBazaar>
THREATPANEL_OTX_API_KEY=<opcional>
THREATPANEL_PHISHSTATS_API_KEY=<opcional>
THREATPANEL_RANSOMWARE_LIVE_API_KEY=<opcional>
```

Sin `THREATPANEL_SESSION_SECRET`, el servidor genera una clave aleatoria en cada arranque y las sesiones dejan de ser válidas al reiniciar.

Valida la configuración efectiva como el usuario del servicio:

```bash
sudo -u threatpanel sh -c 'set -a; . /etc/threatpanel/threatpanel.env; set +a; exec /usr/local/bin/threatpanel doctor --config /etc/threatpanel/config.yaml'
```

Debe terminar con código `0`, mostrar `Frontend embebido: OK (index.html)` y las fuentes con credencial configurada o `FALTA` según corresponda. Si tu `threatpanel.env` contiene caracteres especiales que no son válidos en shell, ejecuta `doctor` sin cargarlo y verifica las credenciales luego desde el panel o con el entorno pasado puntualmente.

### 4. Servicio

```bash
sudo install -o root -g root -m 0644 deploy/threatpanel.service /etc/systemd/system/threatpanel.service
sudo systemctl daemon-reload
sudo systemctl enable --now threatpanel
systemctl status threatpanel --no-pager
journalctl -u threatpanel -f
```

Log esperado al arrancar:

```
time=... level=INFO msg="ThreatPanel iniciado" version=... listen=127.0.0.1:8787 db=/var/lib/threatpanel/threatpanel.db auth_required=true
```

Notas sobre el endurecimiento de la unidad:

- `ProtectSystem=strict` deja todo el sistema de archivos en solo lectura salvo `ReadWritePaths`. Si cambias `storage.path` fuera de `/var/lib/threatpanel`, añade esa ruta a `ReadWritePaths` o el servicio fallará al abrir SQLite.
- `ProtectHome=true` impide leer `/home`; no sitúes la base de datos ni la configuración allí.
- `ProtectSystem=strict` y `UMask=0077` hacen que el proceso solo escriba donde debe y con permisos restrictivos. Si usas un directorio de datos distinto, sus permisos deben permitir la escritura al usuario `threatpanel`.
- `Restart=on-failure` con `RestartSec=5s`; `TimeoutStopSec=30s` da margen al apagado ordenado (drenado HTTP de 10 s).
- Puedes añadir límites de recursos si lo necesitas (por ejemplo `MemoryMax=512M`, `TasksMax=256`).

### 5. Proxy inverso con TLS

Expón únicamente el proxy (443) y mantén ThreatPanel escuchando en loopback. Ejemplo de bloque nginx:

```nginx
server {
    listen 443 ssl;
    server_name threatpanel.example.com;

    ssl_certificate     /etc/letsencrypt/live/threatpanel.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/threatpanel.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # SSE: sin búfer y timeout largo para /api/stream
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 1h;
    }
}
```

Puntos importantes:

- **`Host`**: debe ser el host original (incluido el puerto si no es el estándar). El servidor comprueba que el `Origin` de las peticiones mutantes coincide con `Host`; un `Host` mal reenviado provoca `403 origen no permitido`.
- **`X-Forwarded-Proto`**: el proxy debe fijarlo (`$scheme`) y no confiar en el valor que envíe el cliente. El servidor lo usa para marcar la cookie como `Secure` cuando hay TLS delante. Sin esta cabecera, la cookie funciona pero no lleva `Secure`.
- **SSE**: `proxy_buffering off` y `proxy_read_timeout` amplio para `/api/stream`. El servidor ya envía `X-Accel-Buffering: no`, `Cache-Control: no-cache, no-transform` y heartbeats cada 25 s.
- **Límite de intentos**: el limitador de login usa la IP de la conexión (`RemoteAddr`), no `X-Forwarded-For`. Detrás del proxy, todos los clientes comparten la IP del proxy (`127.0.0.1`): los intentos fallidos de varios clientes suman y, tras 5 fallos en 5 min, el bloqueo de 5 min afecta a todos y devuelve `429`. Para un equipo pequeño suele ser aceptable; si necesitas granularidad por cliente, restringe el acceso al proxy o añade autenticación/limitación en el propio proxy. No confíes en `X-Forwarded-For` para seguridad.
- Con TLS en el proxy, añade HSTS en el proxy (por ejemplo `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`), no en ThreatPanel.

### 6. Cortafuegos y red

- Permite entrada solo al puerto del proxy (443/80 para el desafío ACME).
- Bloquea `8787` en la interfaz externa; si el proxy es remoto, usa SSH/VPN o malla privada en lugar de exponer el backend sin TLS.
- Salida: permite HTTPS a los hosts de las fuentes activas (ver [`FEEDS.md`](FEEDS.md)).

### 7. Actualización

```bash
git pull --ff-only
make test
make build
sudo systemctl stop threatpanel
sudo install -o root -g root -m 0755 bin/threatpanel /usr/local/bin/threatpanel
sudo systemctl start threatpanel
systemctl status threatpanel --no-pager
```

- Haz una copia de seguridad antes de actualizar (ver abajo).
- El esquema se migra de forma idempotente al abrir la base de datos; no hay paso manual de migraciones.
- Comprueba `/api/health` y el panel tras reiniciar. Si el frontend cambia, el binario nuevo ya lleva los assets nuevos embebidos.
- Alternativa sin parada perceptible: sustituir el binario con `install` y luego `systemctl restart threatpanel`; el apagado ordenado deja el servicio disponible en segundos.

## Copias de seguridad y restauración

SQLite está en modo **WAL** (`journal_mode=WAL`, `busy_timeout=5000`, `foreign_keys=ON`, `synchronous=NORMAL`). En este modo, los datos confirmados más recientes pueden estar en `threatpanel.db-wal`; **no copies solo el `.db` mientras el servicio está en marcha**.

Opciones (requieren el cliente `sqlite3` o hacerlo en frío):

```bash
sudo install -d -o threatpanel -g threatpanel -m 0700 /var/backups/threatpanel
```

1. **Copia online con `sqlite3`** (consistente sin parar el servicio):

```bash
sudo -u threatpanel sqlite3 /var/lib/threatpanel/threatpanel.db \
  ".backup '/var/backups/threatpanel/threatpanel-$(date +%F-%H%M).db'"
# alternativa:
sudo -u threatpanel sqlite3 /var/lib/threatpanel/threatpanel.db \
  "VACUUM INTO '/var/backups/threatpanel/threatpanel-$(date +%F-%H%M).db'"
```

2. **Copia en frío**: `sudo systemctl stop threatpanel`, copia `threatpanel.db` (y, si existen, `-wal`/`-shm`) y vuelve a arrancar. Con el proceso detenido no hay escrituras en curso.

Restauración:

```bash
sudo systemctl stop threatpanel
sudo -u threatpanel install -m 0600 /var/backups/threatpanel/threatpanel-<fecha>.db /var/lib/threatpanel/threatpanel.db
sudo rm -f /var/lib/threatpanel/threatpanel.db-wal /var/lib/threatpanel/threatpanel.db-shm
sudo systemctl start threatpanel
```

Buenas prácticas:

- Guarda las copias fuera del servidor y con permisos `0600`; contienen elementos de inteligencia, notas de triage y reglas de vigilancia, aunque **no** las contraseñas ni claves de API (esas viven en `/etc/threatpanel/config.yaml` y `threatpanel.env`).
- Copia también `/etc/threatpanel/` si quieres poder reconstruir el despliegue, y protege esa copia por separado (contiene secretos).
- Prueba periódicamente la restauración en un entorno de staging.

## Despliegue con Docker

El [`Dockerfile`](../Dockerfile) es multi-etapa:

1. `node:26-alpine` instala dependencias y compila el frontend en `internal/web/dist`.
2. `golang:1.27-alpine` descarga módulos y compila el binario estático con la SPA embebida, inyectando `VERSION`, `COMMIT` y `BUILD_DATE`.
3. `alpine:3.23` (runtime mínimo con `ca-certificates` y `tzdata`) copia el binario, crea el usuario sin privilegios `app:app` y el volumen `/data`.

La imagen define `THREATPANEL_LISTEN=0.0.0.0:8787` y `THREATPANEL_DB_PATH=/data/threatpanel.db`. Al escuchar en `0.0.0.0` **es obligatorio** definir `THREATPANEL_ADMIN_PASSWORD`; si no, el contenedor sale con error de configuración. El `HEALTHCHECK` consulta `http://127.0.0.1:8787/api/health`.

### Construir

```bash
docker build \
  --build-arg VERSION=1.0.0 \
  --build-arg COMMIT=$(git rev-parse --short HEAD) \
  --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
  -t threatpanel:1.0.0 .
```

### Ejecutar

Crea un archivo de entorno fuera del repositorio, por ejemplo `/etc/threatpanel/threatpanel.env` (modo `0600`), con:

```ini
THREATPANEL_ADMIN_PASSWORD=<contraseña>
THREATPANEL_SESSION_SECRET=<secreto de al menos 16 caracteres>
# Credenciales opcionales de fuentes:
# THREATPANEL_NVD_API_KEY=...
# THREATPANEL_ABUSECH_AUTH_KEY=...
# THREATPANEL_OTX_API_KEY=...
# THREATPANEL_RANSOMWARE_LIVE_API_KEY=...
# THREATPANEL_PHISHSTATS_API_KEY=...
```

Y arranca el contenedor publicando solo en loopback:

```bash
docker run -d --name threatpanel --restart unless-stopped \
  -p 127.0.0.1:8787:8787 \
  --env-file /etc/threatpanel/threatpanel.env \
  -v threatpanel-data:/data \
  threatpanel:1.0.0

docker ps --filter name=threatpanel
docker logs -f threatpanel
curl -fsS http://127.0.0.1:8787/api/health
```

Notas:

- La contraseña y el `session_secret` deben ir por entorno; no los hornees en la imagen ni los subas al repositorio.
- Para usar un YAML dentro del contenedor, móntalo en solo lectura y apunta `THREATPANEL_CONFIG`:

```bash
docker run -d --name threatpanel --restart unless-stopped \
  -p 127.0.0.1:8787:8787 \
  -v /etc/threatpanel/config.yaml:/etc/threatpanel/config.yaml:ro \
  -v /etc/threatpanel/threatpanel.env:/etc/threatpanel/threatpanel.env:ro \
  -e THREATPANEL_CONFIG=/etc/threatpanel/config.yaml \
  -v threatpanel-data:/data \
  threatpanel:1.0.0
```

  Si el YAML define `storage.path` o `server.listen` distintos, ten en cuenta que el contenedor debe escuchar en `0.0.0.0` (no en `127.0.0.1` interno) para ser alcanzable desde el host y que la base debe estar en `/data` para persistir en el volumen. El `HEALTHCHECK` usa `127.0.0.1:8787`, así que si cambias el puerto interno, ajusta o desactiva el healthcheck.

- No publiques el puerto en `0.0.0.0` sin TLS delante. Para acceso remoto, coloca un proxy inverso con TLS en el host (con `proxy_buffering off` y `Host`/`X-Forwarded-Proto` como en la sección de systemd) o en un contenedor proxy en la misma red.
- Endurecimiento opcional: `--security-opt no-new-privileges:true --cap-drop ALL`. También funciona con el sistema de archivos raíz de solo lectura: `--read-only --tmpfs /tmp` manteniendo el volumen `/data` (verificado en la imagen de la v1).
- Copia de seguridad del volumen: puedes usar el mismo procedimiento SQLite montando el volumen (`docker run --rm -v threatpanel-data:/data ...` con una imagen que incluya `sqlite3`) o en frío:

```bash
docker stop threatpanel
docker run --rm --volumes-from threatpanel -v /var/backups:/backup alpine \
  tar czf /backup/threatpanel-$(date +%F-%H%M).tar.gz -C /data .
docker start threatpanel
```

- La imagen usa etiquetas de versión (`node:26-alpine`, `golang:1.27-alpine`, `alpine:3.23`). Para producción de alta seguridad, fija las imágenes base por digest en tu fork/registro y reconstruye periódicamente por parches de seguridad.

## Verificación posterior al despliegue

```bash
# 1. Salud y versión
curl -fsS http://127.0.0.1:8787/api/health

# 2. Con autenticación, la API protegida debe responder 401 sin sesión
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8787/api/stats   # 401

# 3. Cabeceras de seguridad en la SPA
curl -sSI http://127.0.0.1:8787/ | grep -Ei 'content-security-policy|x-content-type|x-frame|referrer-policy'

# 4. Logs sin secretos
journalctl -u threatpanel --no-pager -n 30
# o: docker logs --tail 30 threatpanel
```

En el navegador:

1. Abre la URL del panel (o `http://127.0.0.1:8787` en local), inicia sesión con la contraseña configurada y verifica que el indicador SSE pasa a conectado.
2. Revisa **Fuentes**: las que tengan credencial deben empezar a sincronizar; las que no la tengan aparecerán como «Sin credencial» en vez de como error. La primera sincronización y el backfill pueden tardar varios minutos según la fuente.
3. Comprueba el flujo, la búsqueda, el detalle, los catálogos y las alertas.
4. Si hay proxy inverso, verifica que la cookie `tp_session` incluye `Secure` (con TLS), que las mutaciones (triage, reglas) no devuelven `403` y que el stream SSE se mantiene abierto sin buffering.
5. Cierra sesión y confirma que vuelves a la pantalla de acceso.

## Solución de problemas

| Síntoma | Causa probable | Solución |
|---|---|---|
| `escuchar en "..." no es localhost: define auth.password...` | `server.listen` no es loopback y no hay contraseña. | Define `auth.password` o `THREATPANEL_ADMIN_PASSWORD`, o escucha en `127.0.0.1`. |
| `parsear configuración ...: field ... not found` | Campo YAML desconocido o errata. | Compara con `config.example.yaml`; los campos desconocidos se rechazan a propósito. |
| `sources.X.interval=... es inferior al mínimo permitido` | Intervalo por debajo del mínimo de la fuente. | Ajusta al mínimo de la tabla de ritmos. |
| `sources.nvd.interval inferior a 5m requiere sources.nvd.api_key` | NVD configurado a menos de 5 min sin clave. | Usa `interval: 5m` o define `THREATPANEL_NVD_API_KEY`. |
| Una fuente queda en `needs_credentials` / «Sin credencial» | Falta su variable de entorno o está vacía. | Configúrala (`doctor` muestra la variable esperada) y reinicia; o desactiva la fuente con `enabled: false`. |
| `401` inmediato tras reiniciar el servicio | No hay `auth.session_secret` y la clave aleatoria cambia en cada arranque. | Define `THREATPANEL_SESSION_SECRET` (≥16 caracteres) en `threatpanel.env`. |
| `403 origen no permitido` en triage/reglas tras un proxy | El proxy no reenvía el `Host` original (incluido puerto no estándar) o un proxy intermedio añade otro `Origin`. | Usa `proxy_set_header Host $http_host;` y evita reescrituras que cambien el host. |
| `403` en el login desde el navegador con un proxy que cambia de dominio | El `Origin` del navegador no coincide con el `Host` que ve el backend. | Mantén el mismo host público de extremo a extremo; no mezcles dominios en el login. |
| Cookie sin `Secure` tras TLS | El proxy no envía `X-Forwarded-Proto: https`. | Añade `proxy_set_header X-Forwarded-Proto $scheme;` y comprueba que el proxy sobrescribe la cabecera del cliente. |
| SSE desconectado o «Actualizando» constante tras proxy | Buffering del proxy o timeout de lectura corto. | `proxy_buffering off`, `proxy_cache off`, `proxy_read_timeout` amplio y HTTP/1.1. |
| `429` en login para todos los usuarios | Limitador por IP de conexión: detrás de un proxy todos comparten IP y 5 fallos en 5 min bloquean 5 min. | Espera el bloqueo, reinicia el servicio o evita compartir proxy entre usuarios no confiables; no uses `X-Forwarded-For` como solución. |
| `database is locked` o `permission denied` | Otro proceso usa la misma base o el usuario del servicio no puede escribir el `.db`/directorio. | Un solo proceso por base; revisa propietario/permisos de `/var/lib/threatpanel` (`threatpanel:threatpanel`, `0700`) y `ReadWritePaths`. |
| El contenedor sale al arrancar con error de contraseña | Dentro del contenedor se escucha en `0.0.0.0` y no se definió contraseña. | Pasa `--env-file` con `THREATPANEL_ADMIN_PASSWORD` o `-e THREATPANEL_ADMIN_PASSWORD=...`. |
| El contenedor está `unhealthy` | Cambiaste el puerto interno o la app no arranca. | Revisa `docker logs threatpanel`; mantén el puerto 8787 interno o ajusta el healthcheck. |
| `doctor` muestra `FALTA` aunque definiste la variable | La variable no llega al proceso del servicio (no está en `EnvironmentFile`) o está vacía. | Añádela a `/etc/threatpanel/threatpanel.env`, `daemon-reload` y reinicia. |
| No hay elementos nuevos en el flujo | Todas las fuentes deshabilitadas, sin credenciales o sin salida HTTPS; primera sincronización aún en curso. | Revisa la página Fuentes, `journalctl`/`docker logs` y la conectividad HTTPS a los hosts de `FEEDS.md`. |

## Plataformas no soportadas para el backend

- **Vercel / serverless**: no es un entorno válido para el backend de la v1. El planificador es un proceso continuo con estado persistido, SQLite requiere un sistema de archivos persistente y el SSE son conexiones largas; las funciones serverless son efímeras y con límites de tiempo. No se incluye configuración para Vercel. Un frontend estático alojado aparte obligaría a separar la API, habilitar CORS y revisar las condiciones de uso de las fuentes (por ejemplo, Ransomware.live).
- **Entornos aislados sin salida a Internet**: sin HTTPS saliente no hay ingesta en vivo. El panel en sí no carga recursos externos (sin CDN, fuentes del sistema, iconos SVG inline), por lo que la interfaz puede verse en una red interna, pero las fuentes no se actualizarán. La importación offline de paquetes está prevista como evolución posterior, no forma parte de la v1.

## Condiciones de uso de las fuentes

ThreatPanel consulta APIs públicas y gratuitas con sus límites y condiciones. Antes de exponer el panel fuera de un uso personal o de equipo pequeño, revisa [`FEEDS.md`](FEEDS.md), en especial:

- **Ransomware.live API-PRO**: uso no comercial sin autorización expresa, atribución obligatoria y sin republicar datos crudos ni ofrecer una API que los revenda.
- **PhishStats**: límites diarios distintos con y sin clave.
- **resto de fuentes**: límites por IP documentados por cada proveedor.

ThreatPanel no envía correos, mensajes ni webhooks, no bloquea tráfico y no ejecuta acciones ofensivas: las alertas son internas del panel.
