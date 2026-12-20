"""Carga un historial SINTÉTICO de demostración (empresa ficticia Acme Andina) si la base está vacía.

Parte de las salidas reales de los escáneres sobre demo/vulnerable-app y demo/fixed-app y simula
cómo el equipo va corrigiendo durante 3 semanas. Cada ejecución queda con source="demo" y el panel
lo avisa en pantalla.
"""
from __future__ import annotations

import json
import random
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import func, select

from secureflow.models import Finding
from secureflow.parsers import parse_gitleaks, parse_semgrep, parse_trivy
from secureflow.policy import Policy, evaluate
from secureflow.report import build_report

from .db import Run
from .schemas import ReportIn

REPO = "acme-andina/tienda-web"


def _load(d: Path) -> list[Finding]:
    j = lambda n: json.loads((d / n).read_text(encoding="utf-8"))  # noqa: E731
    return parse_semgrep(j("semgrep.json"), "/src") + parse_gitleaks(j("gitleaks.json"), "/src") + \
        parse_trivy(j("trivy.json"), "/src")


def build_history(fixtures: Path, runs: int = 12, seed: int = 7) -> list[dict]:
    rng = random.Random(seed)
    vuln, fixed = _load(fixtures / "vulnerable"), _load(fixtures / "fixed")
    order = vuln[:]
    rng.shuffle(order)
    start = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(days=21)
    out = []
    for i in range(runs):
        keep = round(len(order) * (1 - i / (runs - 1)))
        current = order[:keep]
        if i in (4, 8):  # un PR nuevo vuelve a meter algo, como pasa en la vida real
            current = current + order[keep:keep + 2]
        if i == runs - 1:
            current = fixed
        decision = evaluate(current, Policy(), date.today())
        ctx = {"repo": REPO, "ref": f"refs/pull/{40 + i}/merge", "commit": uuid.uuid4().hex[:12],
               "pull_request": 40 + i, "run_url": None}
        rep = build_report(decision, ctx, {})
        rep["created_at"] = (start + timedelta(days=i * 21 / runs, hours=rng.randint(0, 8))).isoformat()
        out.append(rep)
    return out


def seed_if_empty(Session, ingest, fixtures: Path) -> int:
    with Session() as s:
        if s.scalar(select(func.count(Run.id))):
            return 0
        n = 0
        for rep in build_history(fixtures):
            _, created = ingest(s, ReportIn.model_validate(rep), "demo")
            n += created
        return n
