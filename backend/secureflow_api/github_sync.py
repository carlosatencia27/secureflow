"""Trae los reportes de SecureFlow desde los artefactos de GitHub Actions.

GitHub no puede llamar a un panel que corre en tu PC, así que el panel va a buscarlos.
Necesita un token de solo lectura (permiso "Actions: read") en la variable GITHUB_TOKEN.
"""
from __future__ import annotations

import io
import json
import zipfile

import httpx

ARTIFACT_NAME = "secureflow-report"
MAX_UNZIPPED = 20 * 1024 * 1024  # defensa contra zips inflados


class SyncError(RuntimeError):
    pass


def _read_report(blob: bytes) -> dict:
    try:
        zf = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as e:
        raise SyncError("el artefacto no es un zip válido") from e
    if sum(i.file_size for i in zf.infolist()) > MAX_UNZIPPED:
        raise SyncError("el artefacto supera el tamaño permitido")
    names = [n for n in zf.namelist() if n.endswith("report.json")]
    if not names:
        raise SyncError("el artefacto no trae report.json")
    return json.loads(zf.read(names[0]).decode("utf-8"))


def fetch_reports(repo: str, token: str, client: httpx.Client | None = None, limit: int = 30):
    """Devuelve (reportes, errores). httpx quita el token si GitHub redirige a otro dominio."""
    own = client is None
    client = client or httpx.Client(base_url="https://api.github.com", timeout=60, follow_redirects=True)
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    reports, errors = [], []
    try:
        r = client.get(f"/repos/{repo}/actions/artifacts", params={"name": ARTIFACT_NAME, "per_page": limit},
                       headers=headers)
        if r.status_code in (401, 403, 404):
            raise SyncError(f"GitHub respondió {r.status_code} para {repo}: revisa el token y el nombre del repo")
        r.raise_for_status()
        for art in r.json().get("artifacts", []):
            if art.get("expired"):
                continue
            try:
                dl = client.get(art["archive_download_url"], headers=headers)
                dl.raise_for_status()
                reports.append(_read_report(dl.content))
            except (httpx.HTTPError, SyncError, ValueError) as e:
                errors.append(f"artefacto {art.get('id')}: {e}")
    finally:
        if own:
            client.close()
    return reports, errors
