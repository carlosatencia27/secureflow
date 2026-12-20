# Política de seguridad

## Versiones con soporte
Solo la última versión publicada (`0.1.x`).

## Reportar una vulnerabilidad
No abras un issue público. Usa **Security › Report a vulnerability** (aviso privado de GitHub) en este repositorio.
Incluye cómo reproducirlo y qué impacto tiene. Respondo en un máximo de 7 días.

## Alcance
- La CLI, la GitHub Action, la API y el panel de este repositorio.
- Fuera de alcance: vulnerabilidades de Semgrep, Gitleaks o Trivy (repórtalas a sus proyectos) y las fallas puestas
  a propósito en `demo/vulnerable-app` y `tests/fixtures/`.

## Prácticas de este repositorio
- El propio CI se escanea con SecureFlow en cada Pull Request.
- Las Actions de terceros están fijadas por SHA y las imágenes de los escáneres tienen versión fija.
- Los valores de los secretos nunca se guardan: ver [modelo de amenazas](docs/threat-model.md).
