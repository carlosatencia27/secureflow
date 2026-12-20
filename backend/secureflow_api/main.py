"""API del panel de SecureFlow.

Escritura (subir reportes, sincronizar) exige SECUREFLOW_INGEST_TOKEN. Si no está definido,
esos endpoints responden 503: el panel nunca acepta datos sin autenticación.
La lectura no lleva token: docker-compose publica el panel solo en 127.0.0.1.
"""
from __future__ import annotations

import hmac
import os
from collections import Counter
from datetime import timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy import func, select

from .db import FindingRow, Run, make_session_factory
from .github_sync import SyncError, fetch_reports
from .schemas import ReportIn

SEVERITIES = ("critical", "high", "medium", "low")


def create_app(database_url: str | None = None, github_client=None) -> FastAPI:
    app = FastAPI(title="SecureFlow API", version="0.1.0", docs_url="/api/docs", openapi_url="/api/openapi.json")
    Session = make_session_factory(database_url)

    def db():
        with Session() as s:
            yield s

    def require_token(authorization: str = Header(default="")):
        expected = os.environ.get("SECUREFLOW_INGEST_TOKEN", "")
        if not expected:
            raise HTTPException(503, "SECUREFLOW_INGEST_TOKEN no está configurado")
        given = authorization.removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), expected.encode()):
            raise HTTPException(401, "token inválido")

    def ingest(s, report: ReportIn, source: str):
        existing = s.scalar(select(Run).where(Run.report_id == report.report_id))
        if existing:
            return existing, False
        ctx = report.context
        sev = report.summary.by_severity
        created = report.created_at if report.created_at.tzinfo else report.created_at.replace(tzinfo=timezone.utc)
        run = Run(report_id=report.report_id, repo=ctx.repo or "desconocido", ref=ctx.ref, commit=ctx.commit,
                  pull_request=ctx.pull_request, run_url=ctx.run_url, created_at=created,
                  decision=report.decision, blocking=report.summary.blocking, waived=report.summary.waived,
                  info=report.summary.info, ignored=report.summary.ignored, source=source,
                  **{k: int(sev.get(k, 0)) for k in SEVERITIES})
        # cvss viaja en report.json para VulnTrack; el panel de SecureFlow no lo usa (sin migrar la tabla)
        run.findings = [FindingRow(**f.model_dump(exclude={"cvss"})) for f in report.findings]
        s.add(run)
        s.commit()
        return run, True

    def run_out(r: Run) -> dict:
        return {
            "id": r.id, "repo": r.repo, "ref": r.ref, "commit": r.commit, "pull_request": r.pull_request,
            "run_url": r.run_url, "created_at": r.created_at.isoformat(), "decision": r.decision,
            "blocking": r.blocking, "waived": r.waived, "info": r.info, "ignored": r.ignored, "source": r.source,
            "by_severity": {k: getattr(r, k) for k in SEVERITIES},
        }

    seed_dir = os.environ.get("SECUREFLOW_SEED_DEMO")
    if seed_dir:
        from pathlib import Path

        from .seed import seed_if_empty

        seed_if_empty(Session, ingest, Path(seed_dir))

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.post("/api/runs", status_code=201, dependencies=[Depends(require_token)])
    def upload(payload: dict, s=Depends(db)):
        try:
            report = ReportIn.model_validate(payload)
        except ValidationError as e:
            raise HTTPException(422, e.errors(include_url=False, include_input=False)) from e
        run, created = ingest(s, report, "upload")
        if not created:
            return JSONResponse({"id": run.id, "created": False}, status_code=200)
        return {"id": run.id, "created": True}

    @app.post("/api/sync", dependencies=[Depends(require_token)])
    def sync(s=Depends(db)):
        token = os.environ.get("GITHUB_TOKEN", "")
        repos = [r.strip() for r in os.environ.get("GITHUB_REPOS", "").split(",") if r.strip()]
        if not token or not repos:
            raise HTTPException(400, "define GITHUB_TOKEN y GITHUB_REPOS (owner/repo,owner/otro)")
        imported, skipped, errors = 0, 0, []
        for repo in repos:
            try:
                reports, errs = fetch_reports(repo, token, client=github_client)
            except SyncError as e:
                errors.append(str(e))
                continue
            errors += errs
            for raw in reports:
                try:
                    _, created = ingest(s, ReportIn.model_validate(raw), "github")
                except ValidationError:
                    errors.append(f"{repo}: reporte con formato inválido")
                    continue
                imported += created
                skipped += not created
        return {"imported": imported, "skipped": skipped, "errors": errors}

    @app.get("/api/repos")
    def repos(s=Depends(db)):
        rows = s.execute(select(Run.repo, func.count(Run.id), func.max(Run.created_at)).group_by(Run.repo)).all()
        return [{"repo": r, "runs": n, "last_run": last.isoformat() if last else None} for r, n, last in rows]

    @app.get("/api/runs")
    def runs(repo: str | None = None, limit: int = Query(50, ge=1, le=500), s=Depends(db)):
        q = select(Run).order_by(Run.created_at.desc(), Run.id.desc()).limit(limit)
        if repo:
            q = q.where(Run.repo == repo)
        return [run_out(r) for r in s.scalars(q)]

    @app.get("/api/runs/{run_id}")
    def run_detail(run_id: int, s=Depends(db)):
        r = s.get(Run, run_id)
        if not r:
            raise HTTPException(404, "no existe")
        prev = s.scalar(select(Run).where(Run.repo == r.repo, Run.created_at < r.created_at)
                        .order_by(Run.created_at.desc()).limit(1))
        cur_open = {f.fingerprint for f in r.findings if f.status != "ignored"}
        prev_open = {f.fingerprint for f in prev.findings if f.status != "ignored"} if prev else set()
        out = run_out(r)
        out["findings"] = [
            {c: getattr(f, c) for c in ("fingerprint", "tool", "category", "rule_id", "severity", "status", "title",
                                         "file", "line", "package", "installed_version", "fix", "cve")}
            | {"is_new": prev is not None and f.fingerprint not in prev_open}
            for f in r.findings
        ]
        out["fixed_since_previous"] = len(prev_open - cur_open) if prev else None
        out["new_since_previous"] = len(cur_open - prev_open) if prev else None
        return out

    @app.get("/api/trend")
    def trend(repo: str | None = None, limit: int = Query(100, ge=1, le=1000), s=Depends(db)):
        q = select(Run).order_by(Run.created_at.desc(), Run.id.desc()).limit(limit)
        if repo:
            q = q.where(Run.repo == repo)
        rows = list(s.scalars(q))[::-1]
        return [{"id": r.id, "created_at": r.created_at.isoformat(), "decision": r.decision,
                 "blocking": r.blocking, **{k: getattr(r, k) for k in SEVERITIES}} for r in rows]

    @app.get("/api/summary")
    def summary(repo: str | None = None, s=Depends(db)):
        q = select(Run)
        if repo:
            q = q.where(Run.repo == repo)
        all_runs = list(s.scalars(q.order_by(Run.created_at.desc())))
        if not all_runs:
            return {"runs": 0, "blocked": 0, "block_rate": 0, "latest": None, "top_rules": [], "by_tool": {}}
        blocked = sum(r.decision == "blocked" for r in all_runs)
        recent_ids = [r.id for r in all_runs[:20]]
        rows = s.execute(select(FindingRow.tool, FindingRow.rule_id).where(
            FindingRow.run_id.in_(recent_ids), FindingRow.status == "blocking")).all()
        rule_counts = Counter(f"{t}/{rid}" for t, rid in rows)
        return {
            "runs": len(all_runs), "blocked": blocked, "block_rate": round(blocked / len(all_runs), 3),
            "latest": run_out(all_runs[0]),
            "top_rules": [{"rule": k, "count": v} for k, v in rule_counts.most_common(8)],
            "by_tool": dict(Counter(t for t, _ in rows)),
        }

    return app

