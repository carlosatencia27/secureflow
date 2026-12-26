# SecureFlow

[![CI](https://github.com/carlosatencia27/secureflow/actions/workflows/ci.yml/badge.svg)](https://github.com/carlosatencia27/secureflow/actions/workflows/ci.yml) [![SecureFlow](https://github.com/carlosatencia27/secureflow/actions/workflows/secureflow.yml/badge.svg)](https://github.com/carlosatencia27/secureflow/actions/workflows/secureflow.yml)

> **In English:** a DevSecOps gate for pull requests. It runs Semgrep, Gitleaks and Trivy, merges their findings into one format, and a policy file decides whether the PR can be merged. Includes a dashboard with trends. Python, PostgreSQL, TypeScript, Docker and GitHub Actions.

**Pipeline DevSecOps para Pull Requests.** Ejecuta Semgrep (código), Gitleaks (secretos) y Trivy
(dependencias y contenedores), une sus resultados en un solo formato y decide si el PR se puede fusionar.
Incluye un panel con la tendencia de hallazgos.

> Parte del ecosistema de seguridad de la empresa ficticia **Acme Andina**: SecureFlow → VulnTrack ← CloudGuard,
> y SentinelSOC con su asistente de IA. Todo con datos sintéticos y probado solo en laboratorios propios.

## El problema

Cada escáner, por separado, produce cientos de líneas con su propio formato. Nadie las lee, y los secretos
y las dependencias vulnerables llegan a producción. SecureFlow no reemplaza a los escáneres: los **integra**,
**normaliza** sus resultados y los convierte en **una decisión explicada**, con excepciones que vencen.

## Demo en 5 minutos

```bash
pip install .
secureflow scan demo/vulnerable-app      # ⛔ exit 2: 13 hallazgos bloquean (clave, SQLi, comandos, CVE, root)
secureflow scan demo/fixed-app           # ✅ exit 0: la misma app corregida
docker compose up --build                # panel en http://localhost:8080 (con datos sintéticos de demo)
```

En GitHub: abre un PR que agregue una clave falsa. El check **SecureFlow** se pone en rojo, aparece un
comentario con la tabla de hallazgos y los resultados salen en *Security › Code scanning*.

![Panel de SecureFlow](docs/panel.png)

## Arquitectura

```mermaid
flowchart LR
  PR[Pull Request] --> A[GitHub Action<br/>action.yml]
  A --> S1[Semgrep]
  A --> S2[Gitleaks<br/>sin red]
  A --> S3[Trivy]
  S1 & S2 & S3 --> N[Normalizador<br/>parsers.py]
  N --> P[Política<br/>secureflow.yml]
  P --> D{¿Bloquea?}
  D --> C[Comentario en el PR]
  D --> SA[SARIF → Security]
  D --> R[report.json<br/>artefacto]
  R -- "/api/sync (pull)" --> API[FastAPI]
  CLI[secureflow upload] -- token --> API
  API --> DB[(PostgreSQL)]
  API --> W[Panel React]
  R -.-> VT[VulnTrack]
```

| Pieza | Qué hace |
|---|---|
| `src/secureflow/parsers.py` | Traduce la salida nativa de cada escáner a un `Finding` común. Si la salida está rota, falla: nunca la cuenta como "0 hallazgos". |
| `src/secureflow/policy.py` | Lee `secureflow.yml` y marca cada hallazgo como *bloquea*, *excepción*, *informativo* o *ignorado*. |
| `src/secureflow/report.py` | Escribe `report.json` (para el panel y VulnTrack), SARIF 2.1.0 y el comentario Markdown. |
| `src/secureflow/runner.py` | Corre los escáneres en Docker con versiones fijadas y el código montado en solo lectura. |
| `action.yml` | La GitHub Action compuesta. |
| `backend/` | API FastAPI + PostgreSQL. |
| `frontend/` | Panel React + TypeScript. |

## La política (`secureflow.yml`)

```yaml
version: 1
block:
  secrets: true                     # cualquier secreto bloquea
  severities: [critical, high]
  dependencies_only_if_fixable: true  # una CVE sin versión que la corrija informa, no bloquea
  code_min_confidence: medium       # reglas de Semgrep con confianza baja solo informan
ignore_paths: ["tests/fixtures/**"]
max_exception_days: 90
exceptions:
  - rule: CVE-2023-30861            # o fingerprint: <huella del hallazgo>
    path: "requirements.txt"
    reason: "No usamos sesiones de Flask; se migra en el ticket 142"
    expires: 2027-02-28
    approved_by: seguridad
```

Decisiones de diseño:
- **Toda excepción tiene motivo y vencimiento.** Si vence, el hallazgo vuelve a bloquear. Si el vencimiento supera
  `max_exception_days`, no se aplica.
- **Una clave mal escrita es un error.** `blok:` en vez de `block:` no debilita la política en silencio.
- **Falla cerrada.** Si un escáner se cae, el check falla (código 1), no pasa.
- **Los valores de los secretos nunca se guardan.** Gitleaks corre con `--redact` y solo se conserva la regla y la ubicación.
- **En un PR, Gitleaks revisa cada commit** (`--git-range base..HEAD`), no solo el estado final.

Códigos de salida: `0` sin bloqueos · `1` error · `2` bloqueado.

## Usarlo en tu repositorio

```yaml
# .github/workflows/secureflow.yml
on: pull_request
permissions: { contents: read, pull-requests: write, security-events: write, actions: read }
jobs:
  secureflow:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: carlosatencia27/secureflow@main
```

Para que **impida** el merge: *Settings › Branches › Branch protection* en `main` → *Require status checks* → `secureflow`.

## El panel

`docker compose up --build` levanta PostgreSQL, la API y el panel en `http://localhost:8080` (solo en `127.0.0.1`).
La primera vez carga un historial **sintético** de 12 ejecuciones (el panel lo avisa) creado a partir de los
escaneos reales de las dos apps de demo. Para usar datos reales, copia `.env.example` a `.env` y:

- **Desde GitHub:** define `GITHUB_TOKEN` (fine-grained, solo *Actions: read*) y `GITHUB_REPOS`, y llama
  `curl -X POST -H "Authorization: Bearer $SECUREFLOW_INGEST_TOKEN" http://localhost:8080/api/sync`.
  GitHub no puede llamar a un panel que corre en tu PC, así que el panel va a buscar los artefactos.
- **Desde tu PC:** `secureflow scan . && secureflow upload` (usa `SECUREFLOW_INGEST_TOKEN`).

API documentada en `http://localhost:8080/api/docs`.

## Calidad: cómo sé que funciona

| Prueba | Resultado |
|---|---|
| Fallas puestas a propósito en `demo/vulnerable-app` (6) | **6/6 detectadas**, 6/6 con la decisión correcta (bloquear o solo informar) |
| Bloqueos falsos en `demo/fixed-app` | **0** |
| SecureFlow escaneándose a sí mismo | 0 bloqueos (encontró 3 problemas reales en el primer intento; se corrigieron, ver historial) |
| Pruebas automáticas | 41 (parsers con salidas reales, política, SARIF, comentario, API, sincronización con GitHub simulada) |
| De punta a punta con escáneres reales | `SECUREFLOW_DOCKER_TESTS=1 pytest -m docker` (también en CI) |

Las salidas de los escáneres en `tests/fixtures/` son **reales**, generadas con las versiones fijadas
(Semgrep 1.189.0, Gitleaks 8.21.2, Trivy 0.77.0).

## Seguridad del propio proyecto

- [Modelo de amenazas STRIDE](docs/threat-model.md) y [SECURITY.md](SECURITY.md).
- El CI se escanea con SecureFlow en cada PR, y las Actions están fijadas por SHA.
- Contenedores sin root, nginx con CSP, y la API y la base de datos sin puertos públicos.

## Limitaciones y qué mejoraría

- **Hallazgos duplicados entre herramientas:** Semgrep y Trivy pueden reportar lo mismo (p. ej. contenedor como root). Se
  muestran ambos; agruparlos por archivo, línea y CWE sería el siguiente paso.
- **Huella por línea:** si un hallazgo de código cambia de línea, cuenta como nuevo. Una huella basada en el
  fragmento normalizado sería más estable.
- **Panel sin usuarios:** la lectura no tiene login porque está pensado para uso local. Para compartirlo haría falta
  SSO y roles.
- **Sin migraciones de base de datos:** las tablas se crean al iniciar. Con un esquema que cambie, usaría Alembic.
- **Semgrep con `p/default`** descarga reglas del registro. En redes cerradas habría que incluir las reglas en el repo.
- **SARIF en repos privados** necesita GitHub Advanced Security. Sin eso, ese paso se omite y el resto funciona.

## Licencia

MIT. Probado solo sobre código propio y apps de demostración; no lo uses para escanear repos de terceros sin permiso.

---

**Created By: Carlos Atencia**
