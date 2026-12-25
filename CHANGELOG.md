# Changelog

Todos los cambios relevantes de ThreatPanel se documentan en este archivo. El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa versionado semántico.

## [Unreleased]

### Añadido

- **2026-12-25 — Bootstrap del repositorio.** Se crean la estructura inicial del proyecto, la licencia MIT, el `.gitignore`, el `.editorconfig`, la arquitectura de referencia y la lista validada de 11 fuentes con sus ritmos y requisitos de acceso.
- **2026-12-25 — Configuración y motor de normalización/scoring (`internal/config`, `internal/intel`).** Carga YAML con campos desconocidos rechazados + overrides por variables de entorno; validación de escucha loopback/contraseña obligatoria fuera de localhost; intervalos mínimos por fuente (NVD sin clave ≥ 5 min) y ventana inicial; `Default()` local y `Load()`. Modelo normalizado (`Item`, `IOC`, `KEVRecord`, `EPSSRecord`, `Tactic`, `Technique`, `WatchRule`, `Alert`, `SourceState`), canonicalización de URLs/dominios/IPs/hashes/CVE, saneado de HTML y texto no confiable, deduplicación de IOCs y expansión de host desde URLs, fingerprint entre fuentes, expansión y priorización con bonos KEV/ransomware/EPSS, y emparejamiento de reglas de vigilancia. Dependencias: `gopkg.in/yaml.v3` y `modernc.org/sqlite` (driver puro, sin CGO). Tests unitarios de config, normalización, scoring y reglas.
