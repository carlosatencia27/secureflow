# Modelo de amenazas (STRIDE): SecureFlow

**Activos:** la decisión de merge, el código del repo, los tokens (`GITHUB_TOKEN` del runner,
`SECUREFLOW_INGEST_TOKEN`, token de lectura de GitHub del panel) y el historial de hallazgos, que dice
dónde es débil el código.

**Límites de confianza:** (1) código del PR → escáneres; (2) runner de GitHub → API de GitHub;
(3) artefactos/CLI → API del panel; (4) navegador → panel.

| STRIDE | Amenaza | Mitigación | Estado |
|---|---|---|---|
| **S**uplantación | Alguien sube reportes falsos al panel para "limpiar" la tendencia | `POST /api/runs` y `/api/sync` exigen token comparado en tiempo constante. Sin token configurado responden 503 | ✅ probado (`test_api.py`) |
| **S** | Un PR desde un fork usa el token del repo | Los PR de forks reciben `GITHUB_TOKEN` de solo lectura. El comentario falla con un aviso y la decisión igual se toma | ✅ por diseño de GitHub |
| **T**amperado | El PR modifica `secureflow.yml` para ignorarse a sí mismo | El cambio de política queda visible en el diff del PR. Se recomienda `CODEOWNERS` para `secureflow.yml` y revisión obligatoria | ⚠️ depende de la configuración del repo (documentado) |
| **T** | Un PR cambia `action.yml` del propio repo | En otros repos la Action se usa por referencia (`@tag` o SHA), no desde el PR | ✅ |
| **T** | Una Action de terceros comprometida | Todas fijadas por SHA de commit, imágenes de escáneres con versión fija | ✅ |
| **R**epudio | "Nadie aprobó esa excepción" | Cada excepción vive en git con `reason`, `expires` y `approved_by`, y aparece en el comentario del PR | ✅ |
| **I**nformación | El valor de un secreto termina en logs, SARIF, panel o comentario | Gitleaks con `--redact`. El parser nunca copia `Secret` ni `Match`. Una prueba verifica que el valor no aparece en ninguna salida | ✅ probado |
| **I** | El panel expone dónde es vulnerable el código | Publicado solo en `127.0.0.1`. La base de datos no tiene puerto en el host | ✅ (sin login: ver limitaciones) |
| **I** | El token del panel para GitHub se filtra en una redirección | httpx quita `Authorization` al redirigir a otro dominio (descarga de artefactos) | ✅ |
| **D**enegación | Un artefacto zip inflado tumba la API | Límite de 20 MB descomprimidos, máximo 10 000 hallazgos por reporte, `client_max_body_size 5m` | ✅ |
| **D** | Un escáner se cuelga | Timeout de 15 min por escáner. El check falla | ✅ |
| **E**levación | Código malicioso del PR se ejecuta durante el escaneo | Los escáneres solo leen. El código se monta en `:ro` y Gitleaks corre con `--network none`. No se ejecuta nada del repo | ✅ |
| **E** | Escape desde los contenedores del panel | Usuarios sin root (uid 10001, nginx 101) | ✅ |

## Riesgo residual

- Sin `CODEOWNERS` en `secureflow.yml`, un PR podría agregar su propia excepción. La excepción queda a la vista
  en el diff y en el comentario, pero la aprobación depende del revisor.
- El panel no tiene autenticación de lectura. Es aceptable en local, no para exponerlo en red.
