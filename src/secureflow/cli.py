"""Línea de comandos de SecureFlow.

Códigos de salida: 0 = sin bloqueos, 1 = error (falla cerrada), 2 = merge bloqueado.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date
from pathlib import Path

import httpx

from . import __version__
from .github import context_from_env, upsert_pr_comment
from .parsers import ParseError, parse_gitleaks, parse_semgrep, parse_trivy
from .policy import DEFAULT_FILE, PolicyError, evaluate, load_policy
from .report import build_markdown, build_report, build_sarif
from .runner import ScanConfig, ScanError, run_scanners, tool_versions

EXIT_OK, EXIT_ERROR, EXIT_BLOCKED = 0, 1, 2


def _load_json(path: Path):
    text = path.read_text(encoding="utf-8").strip()
    return json.loads(text) if text else None


def _findings(semgrep: Path | None, gitleaks: Path | None, trivy: Path | None, root: str | None):
    out = []
    if semgrep:
        out += parse_semgrep(_load_json(semgrep), root=root)
    if gitleaks:
        out += parse_gitleaks(_load_json(gitleaks), root=root)
    if trivy:
        out += parse_trivy(_load_json(trivy), root=root)
    return out


def _finish(findings, policy_path, out: Path, ctx: dict, versions: dict, fail: bool, today=None) -> int:
    policy = load_policy(policy_path)
    decision = evaluate(findings, policy, today or date.today())
    report = build_report(decision, ctx, versions)
    out.mkdir(parents=True, exist_ok=True)
    md = build_markdown(report)
    (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "secureflow.sarif").write_text(json.dumps(build_sarif(decision), indent=2, ensure_ascii=False),
                                          encoding="utf-8")
    (out / "comment.md").write_text(md, encoding="utf-8")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(md)
    s = report["summary"]
    print(f"[secureflow] decisión: {report['decision'].upper()} · {s['blocking']} bloquean, "
          f"{s['waived']} con excepción, {s['info']} informativos, {s['ignored']} ignorados")
    for item in report["findings"]:
        if item["status"] == "blocking":
            print(f"  ⛔ {item['severity']:<8} {item['tool']:<8} {item['file']}:{item['line']}  {item['rule_id']}")
    for p in report["problems"]:
        print(f"  ⚠️  {p}")
    print(f"[secureflow] archivos en {out}: report.json, secureflow.sarif, comment.md")
    return EXIT_BLOCKED if (decision.blocked and fail) else EXIT_OK


def _policy_for(target: Path, explicit: str | None):
    if explicit:
        return explicit
    candidate = target / DEFAULT_FILE
    return candidate if candidate.exists() else None


def cmd_scan(a) -> int:
    target = Path(a.path)
    if not target.is_dir():
        raise ScanError(f"no existe la carpeta {target}")
    out = Path(a.out)
    cfg = ScanConfig(target=target, out=out / "raw", mode=a.mode,
                     semgrep_config=tuple(a.semgrep_config or ["p/default"]), git_range=a.git_range)
    raw = run_scanners(cfg)
    root = "/src" if a.mode == "docker" else str(target)
    findings = _findings(raw["semgrep"], raw["gitleaks"], raw["trivy"], root)
    return _finish(findings, _policy_for(target, a.policy), out, context_from_env(target), tool_versions(a.mode),
                   not a.no_fail)


def cmd_evaluate(a) -> int:
    if not (a.semgrep or a.gitleaks or a.trivy):
        raise ParseError("indica al menos un archivo: --semgrep, --gitleaks o --trivy")
    findings = _findings(*(Path(p) if p else None for p in (a.semgrep, a.gitleaks, a.trivy)), a.root)
    return _finish(findings, a.policy, Path(a.out), context_from_env(), {}, not a.no_fail)


def cmd_comment(a) -> int:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise ScanError("falta la variable de entorno GITHUB_TOKEN")
    body = Path(a.markdown).read_text(encoding="utf-8")
    result = upsert_pr_comment(a.repo, int(a.pr), body, token)
    print(f"[secureflow] comentario {'creado' if result == 'created' else 'actualizado'} en el PR #{a.pr}")
    return EXIT_OK


def cmd_upload(a) -> int:
    token = os.environ.get("SECUREFLOW_INGEST_TOKEN")
    if not token:
        raise ScanError("falta la variable de entorno SECUREFLOW_INGEST_TOKEN")
    report = json.loads(Path(a.report).read_text(encoding="utf-8"))
    r = httpx.post(a.api.rstrip("/") + "/api/runs", json=report, timeout=30,
                   headers={"Authorization": f"Bearer {token}"})
    if r.status_code >= 400:
        raise ScanError(f"el panel respondió {r.status_code}: {r.text[:200]}")
    print(f"[secureflow] reporte enviado al panel ({r.status_code}): ejecución {r.json().get('id')}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secureflow", description=__doc__)
    p.add_argument("--version", action="version", version=f"secureflow {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="ejecuta los 3 escáneres y aplica la política")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--policy", help=f"archivo de política (por defecto {DEFAULT_FILE} en la carpeta)")
    s.add_argument("--out", default="secureflow-out")
    s.add_argument("--mode", choices=["docker", "native"], default="docker")
    s.add_argument("--semgrep-config", action="append", help="reglas de Semgrep (repetible). Por defecto p/default")
    s.add_argument("--git-range", help="rango de commits para Gitleaks, ej. origin/main..HEAD")
    s.add_argument("--no-fail", action="store_true", help="no devolver código 2 aunque haya bloqueos")
    s.set_defaults(func=cmd_scan)

    e = sub.add_parser("evaluate", help="aplica la política a salidas JSON ya generadas")
    e.add_argument("--semgrep")
    e.add_argument("--gitleaks")
    e.add_argument("--trivy")
    e.add_argument("--root", help="prefijo de ruta a quitar (ej. /src)")
    e.add_argument("--policy")
    e.add_argument("--out", default="secureflow-out")
    e.add_argument("--no-fail", action="store_true")
    e.set_defaults(func=cmd_evaluate)

    c = sub.add_parser("comment", help="crea o actualiza el comentario en el PR (usa GITHUB_TOKEN)")
    c.add_argument("--repo", required=True)
    c.add_argument("--pr", required=True)
    c.add_argument("--markdown", default="secureflow-out/comment.md")
    c.set_defaults(func=cmd_comment)

    u = sub.add_parser("upload", help="envía report.json al panel (usa SECUREFLOW_INGEST_TOKEN)")
    u.add_argument("--report", default="secureflow-out/report.json")
    u.add_argument("--api", default="http://localhost:8080")
    u.set_defaults(func=cmd_upload)
    return p


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ScanError, ParseError, PolicyError, OSError, ValueError, httpx.HTTPError) as e:
        print(f"[secureflow] ERROR: {e}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
