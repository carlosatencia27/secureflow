"""Comentario fijo en el PR (se edita en cada ejecución, no se duplica) y contexto de GitHub Actions."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import httpx

from .report import COMMENT_MARKER

API = "https://api.github.com"


def context_from_env(target: Path | None = None) -> dict:
    env = os.environ
    ctx = {"repo": env.get("GITHUB_REPOSITORY"), "ref": env.get("GITHUB_HEAD_REF") or env.get("GITHUB_REF"),
           "commit": env.get("GITHUB_SHA"), "pull_request": None, "run_url": None}
    event = env.get("GITHUB_EVENT_PATH")
    if event and Path(event).exists():
        try:
            data = json.loads(Path(event).read_text(encoding="utf-8"))
            pr = data.get("pull_request") or {}
            ctx["pull_request"] = pr.get("number")
            ctx["commit"] = (pr.get("head") or {}).get("sha") or ctx["commit"]
        except (ValueError, OSError):
            pass
    if env.get("GITHUB_RUN_ID") and ctx["repo"]:
        ctx["run_url"] = f"{env.get('GITHUB_SERVER_URL', 'https://github.com')}/{ctx['repo']}/actions/runs/{env['GITHUB_RUN_ID']}"
    if not ctx["repo"] and target is not None:
        ctx["repo"] = f"local/{target.resolve().name}"
        try:
            ctx["commit"] = subprocess.run(["git", "-C", str(target), "rev-parse", "HEAD"], capture_output=True,
                                           text=True, timeout=10).stdout.strip() or None
        except (OSError, subprocess.SubprocessError):
            pass
    return ctx


def upsert_pr_comment(repo: str, pr: int, body: str, token: str, client: httpx.Client | None = None) -> str:
    """Crea o actualiza el comentario de SecureFlow. Devuelve 'created' o 'updated'."""
    own = client is None
    client = client or httpx.Client(base_url=API, timeout=30)
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    try:
        page = 1
        while True:
            r = client.get(f"/repos/{repo}/issues/{pr}/comments", params={"per_page": 100, "page": page},
                           headers=headers)
            r.raise_for_status()
            comments = r.json()
            for c in comments:
                if COMMENT_MARKER in (c.get("body") or ""):
                    client.patch(f"/repos/{repo}/issues/comments/{c['id']}", json={"body": body},
                                 headers=headers).raise_for_status()
                    return "updated"
            if len(comments) < 100:
                break
            page += 1
        client.post(f"/repos/{repo}/issues/{pr}/comments", json={"body": body}, headers=headers).raise_for_status()
        return "created"
    finally:
        if own:
            client.close()
