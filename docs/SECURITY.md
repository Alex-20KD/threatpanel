# Seguridad de ThreatPanel

Este documento describe el modelo de amenazas, los controles implementados en la v1, las limitaciones conocidas y las recomendaciones de despliegue. Para instalación y operación, consulta [`DEPLOYMENT.md`](DEPLOYMENT.md); para el análisis de la API, [`API.md`](API.md).

## Alcance y modelo de amenazas

ThreatPanel está pensado para **uso local o de un equipo pequeño** detrás de una red de confianza o de un proxy con TLS. No es un servicio multi-tenant ni está diseñado para exponerse directamente a Internet.

Activos a proteger:

- **Acceso al panel**: contraseña de administración, cookie de sesión y secreto de firma.
- **Credenciales de fuentes**: claves de API de NVD, abuse.ch, OTX, PhishStats y Ransomware.live.
- **Integridad y disponibilidad de los datos**: base SQLite (elementos, catálogos, reglas, alertas, notas de triage y payloads crudos).
- **Integridad de la interfaz**: evitar que contenido de terceros se ejecute como HTML/JavaScript o que un sitio ajeno fuerce acciones autenticadas.

Supuestos y adversarios considerados:

1. **Contenido externo no confiable.** Cualquier título, descripción, URL, etiqueta o payload de una fuente puede ser malicioso o engañoso. Nunca se interpreta como HTML activo en el panel.
2. **Atacante en la red sin credenciales** cuando el panel está expuesto detrás del proxy: intentará fuerza bruta de contraseña, CSRF, XSS, lectura de assets y abuso de endpoints.
3. **Atacante con acceso local al host** (fuera del proceso): puede leer archivos de configuración, base de datos y secretos si los permisos no son restrictivos; se recomienda usuario dedicado, permisos mínimos y cifrado de disco.
4. **Fuentes comprometidas o suplantadas**: la ingesta confía en la autenticidad TLS de los endpoints fijos, pero no en el contenido. No se ejecuta nada de ese contenido.
5. **No se asume un WAF ni un IdP**: la autenticación es local con una única contraseña compartida.

Fuera de alcance en la v1: MFA/SSO, usuarios y roles, auditoría inmutable centralizada, cifrado en reposo propio, firmas de packages, alta disponibilidad.

## Autenticación y sesiones

### Contraseña

- Se configura con `auth.password` o `THREATPANEL_ADMIN_PASSWORD`. Si se escucha fuera de loopback, la validación de configuración **obliga** a definirla; si no se define, solo se permite escuchar en una dirección loopback (`127.0.0.0/8`, `::1`, `localhost`).
- En memoria se guarda `SHA-256(contraseña)` y la comparación se realiza en tiempo constante (`subtle.ConstantTimeCompare`). La contraseña nunca se guarda en SQLite ni se devuelve por la API.
- No hay política de contraseña ni mínimo de longitud integrado: usa una contraseña larga, única y generada aleatoriamente (gestor de contraseñas), ya que un solo factor protege todo el panel.
- Si no hay contraseña configurada (solo posible en loopback), **la API y las mutaciones quedan abiertas a cualquier proceso local** que alcance la dirección de escucha. Para un equipo compartido, define siempre contraseña.

### Cookie de sesión

- Cookie `tp_session`, `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age=86400` (24 h); `Secure` se añade si la petición llega por TLS o con `X-Forwarded-Proto: https`.
- Es una sesión **sin estado en servidor** firmada con HMAC-SHA256: token `base64url("v1:<unix_exp>").base64url(HMAC-SHA256(clave, payload))`. La clave se obtiene como `SHA-256("threatpanel-session-key\x00" + auth.session_secret)`.
- Si `auth.session_secret` está vacío, se generan 32 bytes aleatorios con `crypto/rand` en cada arranque: las sesiones se invalidan al reiniciar. Si se define, debe tener al menos 16 caracteres; en producción usa al menos 32 caracteres aleatorios (por ejemplo `openssl rand -base64 48`) por `THREATPANEL_SESSION_SECRET`.
- Caducidad fija de 24 h desde el login; no hay renovación deslizante.
- El logout borra la cookie (`Max-Age=0`), pero **los tokens son estateless y no se revocan individualmente en servidor**. Un token copiado sigue siendo válido hasta su caducidad. Para revocar todas las sesiones inmediatamente, rota `auth.session_secret`/`THREATPANEL_SESSION_SECRET` y reinicia; cambiar solo la contraseña no invalida los tokens ya emitidos si el secreto de sesión no cambia. Si no configuras secreto, reiniciar ya invalida todas las sesiones.
- No hay sesiones múltiples gestionadas, ni listado/revocación por dispositivo, ni MFA.

### Límite de intentos de acceso

- Se cuentan intentos fallidos por IP de la conexión (`RemoteAddr`; **no** se confía en `X-Forwarded-For`): 5 fallos dentro de una ventana de 5 min bloquean esa IP durante 5 min. Durante el bloqueo, `POST /api/auth/login` responde `429` con `Retry-After: 300`.
- Un login correcto reinicia el contador. Los JSON inválidos responden `400` y no cuentan como intento de contraseña; una contraseña incorrecta responde `401` y sí cuenta.
- El limitador vive en memoria (se reinicia al reiniciar el proceso) y se acota a 4096 entradas podando las caducadas.
- Detrás de un proxy inverso local, todas las peticiones llegan con `RemoteAddr = 127.0.0.1`: el límite se convierte en un cupo compartido y 5 fallos de cualquier cliente bloquean el login para todos durante 5 min. Para un equipo pequeño es aceptable; si expones el panel a usuarios no confiables, restringe el acceso en el proxy (VPN, allowlist o autenticación adicional) en lugar de confiar en cabeceras reenviadas.
- No existe límite general de peticiones para sesiones autenticadas; pon límites de red en el proxy.

## Autorización y superficie de la API

- Público: `GET /api/health` (estado, versión y hora), `GET /api/auth/status` (si se requiere contraseña, si la petición está autenticada y versión), `POST /api/auth/login` y `POST /api/auth/logout`.
- Todo el resto de `/api/*` exige cookie válida cuando hay contraseña; sin ella responde `401 {"error":"no autenticado"}` con `Cache-Control: no-store`.
- Cualquier ruta desconocida bajo `/api/` devuelve `404` JSON desde un catch-all, sin revelar si la ruta existiría autenticada. Los métodos no definidos sobre rutas conocidas caen en ese mismo catch-all (`404`); los métodos no permitidos sobre estáticos responden `405` JSON con `Allow: GET, HEAD`.
- Todos los usuarios autenticados tienen los mismos permisos (lectura, triage, reglas, alertas, poll manual y poda). No hay roles ni separación de funciones.
- La API no acepta URLs ni destinos desde el usuario: los conectores solo consultan endpoints fijos en código, por lo que no hay superficie de SSRF a través de la API. La búsqueda y los filtros solo consultan SQLite.

## Protección frente a CSRF y peticiones entre orígenes

- Sin CORS: el navegador solo puede leer respuestas del mismo origen que sirve la SPA. No se emiten cabeceras `Access-Control-Allow-*`.
- Cookie `SameSite=Lax`: no se envía en peticiones mutantes iniciadas desde otro sitio.
- Middleware adicional para **toda** petición no `GET`/`HEAD`/`OPTIONS` bajo `/api/` (incluido el login):
  - rechaza con `403` si `Sec-Fetch-Site: cross-site`;
  - si hay cabecera `Origin`, exige que sea una URL con host y que coincida (sin distinguir mayúsculas) con el host de la petición (`Host`); si no, `403 "origen no permitido"`.
- Los clientes que no envían `Origin` ni `Sec-Fetch-Site` (por ejemplo `curl`) pueden alcanzar las rutas mutantes, pero siguen necesitando la cookie de sesión para las protegidas. Esto no es un problema de CSRF porque un navegador siempre envía `Origin` en peticiones `POST`/`PUT`/`PATCH`/`DELETE` entre orígenes.
- El proxy inverso debe preservar el `Host` original (`proxy_set_header Host $http_host`); si lo reescribe, las mutaciones legítimas del navegador fallarán con `403`.
- Endurecimiento adicional: los cuerpos JSON se decodifican de forma estricta y las mutaciones usan métodos no simples (`POST`, `PATCH`, `PUT`, `DELETE`).

## Validación de entrada y límites

- `decodeJSON` rechaza campos desconocidos (`DisallowUnknownFields`), tipos incorrectos, cuerpos vacíos, JSON truncado y más de un objeto JSON; devuelve `400`. Un cuerpo que excede el límite devuelve `413`.
- Límites de cuerpo: **4 KiB** en `POST /api/auth/login` y **16 KiB** en el resto de cuerpos JSON.
- Parámetros de query numéricos inválidos o negativos → `400`; los `limit` se acotan en el almacén (200 elementos en el flujo, 500 en catálogos) y la paginación se valida.
- Respuestas de fuentes externas: cliente HTTP con timeouts (conexión/TLS, cabeceras, cliente) y límite de tamaño por respuesta; los payloads crudos se guardan como máximo con una vista previa de **16 KiB** (si exceden, se envuelve `{truncated, original_bytes, preview}`), se purgan según `raw_retention_days` y nunca se ejecutan.
- Fechas, números y campos se parsean y normalizan antes de almacenar; los errores de una fuente quedan aislados en su estado y backoff.
- El servidor HTTP fija `ReadHeaderTimeout=10s`, `IdleTimeout=60s` y no fija `WriteTimeout` porque el stream SSE es de larga duración. Las cabeceras se leen con límites; los cuerpos están acotados por `MaxBytesReader`.
- Un middleware de recuperación convierte cualquier panic de un handler en `500 {"error":"error interno"}` y registra la traza en el log del servidor.

## Cabeceras de seguridad y CSP

Todas las respuestas (API, SSE y estáticos) incluyen:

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

- **Sin scripts inline**: los bundles de Vite se sirven como archivos externos bajo `/assets/`; `script-src 'self'` no incluye `'unsafe-inline'` ni `'unsafe-eval'`. La build no genera source maps ni referencias a CDNs.
- **`style-src`**: incluye `'unsafe-inline'` porque React aplica atributos `style` en línea para las barras dinámicas de severidad/triage. No se permite CSS externo ni etiquetas `<style>` de contenido de terceros; el riesgo de estilos inline es acotado y no hay ejecución de scripts.
- **`connect-src 'self'`**: el navegador solo puede abrir conexiones al mismo origen; no hay balizas, analítica, fuentes ni telemetría externos. `img-src 'self' data:` permite iconos/`data:` propios y bloquea imágenes remotas.
- `frame-ancestors 'none'` + `X-Frame-Options: DENY` impiden clickjacking; `base-uri`/`form-action 'self'` limitan inyección de bases y envíos de formularios; `object-src 'none'` bloquea plugins.
- `Cache-Control: no-store` en todas las respuestas `/api/*`. Estáticos: `/assets/*` (nombres con hash) son `public, max-age=31536000, immutable`; `index.html` y ficheros raíz usan `no-cache`; solo las rutas sin extensión caen a `index.html` (deep links de la SPA); un asset o ruta con extensión inexistente devuelve `404` JSON, no el `index.html`.
- El servidor sirve archivos desde el `embed.FS` con `Content-Type` explícito, sin compresión y sin listar directorios.
- **HSTS no lo emite la aplicación**: al terminar TLS en un proxy, configura `Strict-Transport-Security` allí (por ejemplo `max-age=31536000; includeSubDomains`).

## Tratamiento de contenido externo no confiable

- **Servidor**: los textos de fuentes se limpian con utilidades propias (eliminación de etiquetas `<script>`/`<style>` y HTML en avisos, desescape de entidades, eliminación de caracteres de control y colapso de espacios) y se truncan (título 280 caracteres, resumen 1400, etiquetas 48). PhishStats descarta `page_text` y `screenshot` antes de guardar el payload crudo. Los payloads crudos se truncan a 16 KiB y se purgan.
- **Frontend**: React escapa todo el texto por defecto. No se usa `dangerouslySetInnerHTML`, `innerHTML`, `eval` ni `document.write`. El payload crudo se muestra con `JSON.stringify` dentro de `<pre>` (texto, no HTML).
- **Enlaces externos**: `safeExternalUrl` solo acepta URLs absolutas `http:` o `https:` (rechaza `javascript:`, `data:`, etc.); los enlaces se renderizan con `target="_blank"` y `rel="noopener noreferrer"`. El panel nunca carga recursos de la URL de un elemento.
- **API**: el detalle de un elemento incluye el payload crudo de la fuente como dato JSON. Los consumidores de la API deben tratarlo como texto no confiable y no insertarlo como HTML. El payload puede contener descripciones redactadas o datos de víctimas de ransomware (información sensible); limita quién accede a la API y a las copias de seguridad.
- **Puntuaciones**: la prioridad (0–100) es una heurística de revisión, no una medida de compromiso de tus activos. No debe usarse para automatizar bloqueos ni decisiones críticas sin revisión humana.

## Secretos y registro de eventos

- La contraseña y las claves de API pueden venir de YAML o de variables de entorno; las variables tienen prioridad. En producción se recomienda pasarlas solo por `EnvironmentFile` de systemd, `--env-file` de Docker o secretos del orquestador, con permisos `0640`/`0600`.
- `doctor` muestra únicamente si una credencial está configurada o `FALTA`, nunca su valor. La API expone `credentials_configured` como booleano, no las claves.
- Los logs del servidor (`slog` a `stderr`) son estructurados y no incluyen contraseñas ni claves; `doctor` tampoco. Los logs sí pueden incluir IDs de fuente, rutas, mensajes de error de las fuentes y trazas de panics: no los publiques sin revisarlos.
- El frontend no contiene secretos: el bundle es público y solo incluye código de la SPA.
- Los archivos ignorados por git incluyen `config.local.yaml`, `.env*`, `data/` y `*.db*`. El repositorio no debe contener secretos reales; la configuración de ejemplo usa valores vacíos.
- Las variables de entorno del proceso son visibles para el mismo usuario y root a través de `/proc/<pid>/environ`; es una exposición estándar de Linux. Restringe el acceso al host.
- Rota las claves de API si sospechas que se han filtrado; rota `session_secret` para expulsar sesiones.

## Transporte

- El binario **no implementa TLS**: sirve HTTP en claro. Por defecto escucha en `127.0.0.1:8787`; para acceso remoto, termina TLS en un proxy inverso (nginx, Caddy, Traefik) o usa VPN/red privada. Nunca publiques el puerto HTTP directamente en Internet: contraseña y cookie viajarían sin cifrar.
- La cookie se marca `Secure` si la conexión es TLS o si `X-Forwarded-Proto: https`. El servidor **confía** en esa cabecera; el proxy debe sobrescribirla (`proxy_set_header X-Forwarded-Proto $scheme`) y el backend no debe ser accesible saltándose el proxy. No activar `Secure` a la fuerza en un proxy no fiable no aporta protección real sin TLS.
- El cliente HTTP saliente usa TLS con la verificación de certificados y las raíces del sistema (imagen Docker con `ca-certificates`). Los endpoints están fijados en código. Si tu red tiene un proxy de salida o CA corporativa, configúralo a nivel de sistema; el binario no permite desactivar la verificación TLS.
- Restringe la salida a los hosts de [`FEEDS.md`](FEEDS.md) si tu política de red lo permite; nunca se envían datos del panel a las fuentes, solo consultas GET/POST documentadas con la clave correspondiente.

## Endurecimiento del sistema operativo y del contenedor

La unidad [`deploy/threatpanel.service`](../deploy/threatpanel.service) ejecuta como usuario `threatpanel` y aplica:

- `NoNewPrivileges=true`, `CapabilityBoundingSet=`/`AmbientCapabilities=` (sin capacidades), `PrivateTmp=true`, `PrivateDevices=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectKernelLogs=true`, `ProtectControlGroups=true`, `ProtectClock=true`, `ProtectHostname=true`, `RestrictNamespaces=true`, `RestrictRealtime=true`, `RestrictSUIDSGID=true`, `LockPersonality=true`, `MemoryDenyWriteExecute=true`, `SystemCallArchitectures=native`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`.
- `UMask=0077`: la base SQLite y sus `-wal`/`-shm` se crean con permisos de solo propietario. El único directorio escribible es `/var/lib/threatpanel` (`ReadWritePaths`); el binario y la configuración son de solo lectura.
- Si mueves la base de datos fuera de `/var/lib/threatpanel`, actualiza `ReadWritePaths` y los permisos; no deshabilites el endurecimiento global.
- Protege `/etc/threatpanel/` (`0750 root:threatpanel`), `config.yaml` y `threatpanel.env` (`0640 root:threatpanel`) y `/var/lib/threatpanel` (`0700 threatpanel:threatpanel`).
- Limita quién puede leer copias de seguridad (contienen todos los datos del panel, incluidas notas de triage y payloads crudos) y guárdalas cifradas o en un destino con control de acceso. No incluyen contraseñas ni claves si estas solo viven en el entorno.

Docker:

- La imagen final es Alpine mínima con usuario sin privilegios `app` (uid 100), sin herramientas de compilación, y el único volumen persistente es `/data`.
- No ejecutes el contenedor con `--privileged`, no montes el socket de Docker y no publiques el puerto en `0.0.0.0` sin proxy TLS.
- Endurecimiento adicional recomendado: `--read-only --tmpfs /tmp --security-opt no-new-privileges:true --cap-drop ALL` (verificado con el volumen `/data`).
- Para producción, fija las imágenes base (`node:26-alpine`, `golang:1.27-alpine`, `alpine:3.23`) por digest en tu registro y reconstruye periódicamente por parches de seguridad.

## Dependencias y cadena de suministro

- Backend Go 1.27 con módulos fijados en `go.mod`/`go.sum` (`modernc.org/sqlite` puro, `gopkg.in/yaml.v3`); sin CGO ni bibliotecas del sistema.
- Frontend con React 19, TypeScript 7 y Vite 8; versiones fijadas en `web/package-lock.json`; instalación reproducible con `npm ci`; sin dependencias de runtime externas ni CDNs; la CSP bloquea scripts y conexiones externas.
- La CI ejecuta `gofmt`, `go vet`, `go test`, `go test -race` y `make build`. No se ejecutan despliegues automáticos ni se usan secretos en CI.
- Los workflows usan acciones por etiqueta mayor (`actions/checkout@v4`, `actions/setup-go@v5`, `actions/setup-node@v4`). Para un endurecimiento mayor, fíjalas por SHA de commit y activa Dependabot/Renovate para módulos, npm y acciones.
- No hay firma de binarios/imágenes, SBOM ni atestaciones de procedencia en la v1; si lo necesitas, añádelo en tu pipeline.

## Notificación de vulnerabilidades

No abras issues públicos con detalles explotables. Usa el formulario privado de GitHub Security Advisories del repositorio (`https://github.com/Alex-20KD/threatpanel/security/advisories/new`) o contacta al mantenedor por un canal privado. Incluye versión/commit, configuración relevante sin secretos, pasos de reproducción y impacto. La v1 (`main`) es la única versión soportada; se recomienda actualizar y revisar `CHANGELOG.md`.

## Limitaciones conocidas

1. **Un solo factor y un solo rol**: contraseña compartida, sin usuarios, roles, MFA ni SSO.
2. **Sesiones no revocables individualmente**: token HMAC sin estado; logout solo borra la cookie. Rotar `session_secret` invalida todas; cambiar solo la contraseña no invalida tokens existentes.
3. **Sin TLS nativo**: requiere proxy inverso/VPN y confiar en `X-Forwarded-Proto` para `Secure`; HSTS en el proxy.
4. **Limitador de login en memoria y por IP de conexión**: se reinicia al reiniciar, se comparte detrás de un proxy y no protege de fuerza bruta distribuida; no hay límite general de peticiones autenticadas ni bloqueo de cuenta.
5. **CSRF sin tokens**: la defensa se basa en `SameSite=Lax`, comprobación de `Origin`/`Sec-Fetch-Site` y JSON estricto; navegadores antiguos sin Fetch Metadata siguen cubiertos por `Origin`/`SameSite`, y un token robado permite llamar a la API hasta caducar.
6. **`style-src` con `'unsafe-inline'`**: necesario para estilos inline de React; `script-src` sí es estricto.
7. **Sin cifrado en reposo propio**: la base SQLite y los payloads crudos dependen del cifrado del disco y de permisos; las copias contienen datos sensibles.
8. **Datos de fuentes no verificados**: la procedencia y puntuación son ayudas de revisión; información de terceros puede ser errónea, sesgada o maliciosa. El panel no sanea la veracidad, solo el formato.
9. **Payload crudo accesible vía API**: cualquier sesión autenticada puede leer los payloads retenidos; limita el acceso y la retención (`raw_retention_days=0` desactiva su almacenamiento).
10. **Sin auditoría de acciones**: no hay registro persistente de quién hizo login, cambió reglas o aplicó triage; solo logs de proceso.
11. **Sin HA ni multi-instancia**: un proceso y una base SQLite; no escales horizontalmente sobre el mismo archivo.
12. **Secretos en entorno/archivos**: no hay integración con Vault/KMS; el cifrado de secretos en reposo depende del host.
13. **Validación de credenciales de fuentes diferida**: `doctor` comprueba presencia, no validez; un 401/403 de la fuente aparece como error de esa fuente y backoff, sin afectar al panel.

## Lista de comprobación antes de exponer el panel

- [ ] `server.listen` en loopback (`127.0.0.1:8787`) y proxy inverso con TLS delante; puerto del backend no accesible desde la red.
- [ ] Contraseña larga y única y `THREATPANEL_SESSION_SECRET` aleatorio de al menos 32 caracteres en `threatpanel.env` (`0640 root:threatpanel`); secretos fuera de git.
- [ ] Usuario `threatpanel` sin shell, `/var/lib/threatpanel` en `0700`, configuración y base de datos con propietario y permisos correctos.
- [ ] Unidad systemd endurecida o contenedor no root con `--cap-drop ALL` y sin `--privileged`.
- [ ] Proxy con `Host` original, `X-Forwarded-Proto` sobrescrito, `proxy_buffering off` para SSE y HSTS.
- [ ] Verificado que `/api/health` responde, que `/api/stats` devuelve `401` sin sesión y que la cookie `tp_session` lleva `HttpOnly`, `SameSite=Lax` y `Secure` tras TLS.
- [ ] Verificado `403` en una mutación con `Origin` ajeno y que el login bloquea con `429` tras 5 fallos.
- [ ] Revisadas las cabeceras CSP/seguridad con `curl -sI` y que el navegador no hace peticiones externas ni muestra errores de consola.
- [ ] Copias de seguridad programadas y **restauración probada**; copias cifradas y con acceso restringido.
- [ ] Salida HTTPS permitida solo a los hosts de fuentes necesarios; credenciales de fuentes configuradas solo para las fuentes activas.
- [ ] `threatpanel doctor` en verde y logs sin secretos.
- [ ] Licencias y condiciones de uso de fuentes revisadas (especialmente Ransomware.live y PhishStats) antes de compartir el panel fuera del uso personal/equipo pequeño.
- [ ] Plan de actualización: seguir `main`/tags, revisar `CHANGELOG.md`, reconstruir y aplicar parches; fijar imágenes base por digest si se usa Docker.
