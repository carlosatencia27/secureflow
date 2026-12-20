"""Salidas: reporte JSON (para el panel y VulnTrack), SARIF 2.1.0 (GitHub) y comentario Markdown (PR)."""
from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .models import SEVERITIES, severity_rank
from .policy import Decision

REPORT_SCHEMA = "secureflow-report/1"
COMMENT_MARKER = "<!-- secureflow-report -->"
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
STATUS_ORDER = {"blocking": 0, "waived": 1, "info": 2, "ignored": 3}


def _sorted(items):
    return sorted(items, key=lambda i: (STATUS_ORDER[i.status], severity_rank(i.finding.severity),
                                        i.finding.file, i.finding.line))


def build_report(decision: Decision, context: dict, tool_versions: dict | None = None) -> dict:
    items = _sorted(decision.items)
    by_status = Counter(i.status for i in items)
    open_items = [i for i in items if i.status in ("blocking", "info", "waived")]
    return {
        "schema": REPORT_SCHEMA,
        "report_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "secureflow_version": __version__,
        "tools": tool_versions or {},
        "context": {k: context.get(k) for k in ("repo", "ref", "commit", "pull_request", "run_url")},
        "decision": "blocked" if decision.blocked else "passed",
        "summary": {
            "total": len(items),
            "blocking": by_status["blocking"],
            "waived": by_status["waived"],
            "info": by_status["info"],
            "ignored": by_status["ignored"],
            "by_severity": {s: sum(1 for i in open_items if i.finding.severity == s) for s in SEVERITIES},
            "by_tool": dict(Counter(i.finding.tool for i in open_items)),
        },
        "problems": list(decision.problems),
        "expired_exceptions": [
            {"rule": e.rule, "fingerprint": e.fingerprint, "expires": e.expires.isoformat(), "reason": e.reason}
            for e in decision.expired_exceptions
        ],
        "findings": [dict(i.finding.to_dict(), status=i.status, status_reason=i.reason) for i in items],
    }


def build_sarif(decision: Decision) -> dict:
    items = [i for i in _sorted(decision.items) if i.status != "ignored"]
    rules, index = [], {}
    results = []
    for i in items:
        f = i.finding
        rid = f"{f.tool}/{f.rule_id}"
        if rid not in index:
            index[rid] = len(rules)
            rule = {
                "id": rid,
                "name": f.rule_id,
                "shortDescription": {"text": f.title[:120] or rid},
                "properties": {"security-severity": SECURITY_SEVERITY[f.severity],
                               "tags": ["security", f.category, f.tool, *f.cwe[:3]]},
            }
            if f.url:
                rule["helpUri"] = f.url
            rules.append(rule)
        msg = f.title
        if f.package:
            msg = f"{f.package} {f.installed_version or ''}: {f.title}" + (f" (corregido en {f.fix})" if f.fix else "")
        result = {
            "ruleId": rid,
            "ruleIndex": index[rid],
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file or "unknown"},
                "region": {"startLine": max(f.line, 1)},
            }}],
            "partialFingerprints": {"secureflow/v1": f.fingerprint},
            "properties": {"secureflow-status": i.status},
        }
        if i.status == "waived":
            result["suppressions"] = [{"kind": "external", "justification": i.reason}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SecureFlow", "version": __version__,
                                "informationUri": "https://github.com/carlosatencia27/secureflow",
                                "rules": rules}},
            "results": results,
        }],
    }


def _loc(f):
    return f"`{f.file}:{f.line}`" if f.category != "dependency" else f"`{f.file}`"


def _what(f):
    if f.category == "dependency":
        fix = f" → `{f.fix}`" if f.fix else " (sin arreglo aún)"
        return f"{f.package} `{f.installed_version}`{fix} — {f.rule_id}"
    text = f.title.split(". ")[0].rstrip(".")
    if len(text) > 100:
        text = text[:99].rsplit(" ", 1)[0] + "…"
    return f"{text} (`{f.rule_id.split('.')[-1]}`)"


def build_markdown(report: dict, limit: int = 25) -> str:
    s = report["summary"]
    blocked = report["decision"] == "blocked"
    head = ("### 🔴 SecureFlow: merge bloqueado" if blocked else "### 🟢 SecureFlow: sin bloqueos")
    lines = [COMMENT_MARKER, head, "",
             f"**{s['blocking']}** bloquean · **{s['waived']}** con excepción · "
             f"**{s['info']}** informativos · {s['ignored']} ignorados por ruta", ""]
    sev = s["by_severity"]
    lines.append("| Crítica | Alta | Media | Baja |")
    lines.append("|---|---|---|---|")
    lines.append(f"| {sev['critical']} | {sev['high']} | {sev['medium']} | {sev['low']} |")
    lines.append("")
    shown = [x for x in report["findings"] if x["status"] in ("blocking", "waived")]
    if shown:
        lines += ["| Estado | Severidad | Escáner | Dónde | Qué |", "|---|---|---|---|---|"]
        from .models import Finding
        for x in shown[:limit]:
            f = Finding.from_dict(x)
            estado = "⛔ bloquea" if x["status"] == "blocking" else "⚠️ excepción"
            lines.append(f"| {estado} | {f.severity} | {f.tool} | {_loc(f)} | {_what(f)} |".replace("\n", " "))
        if len(shown) > limit:
            lines.append(f"\n…y {len(shown) - limit} más en el reporte completo.")
    for p in report.get("problems") or []:
        lines.append(f"\n> ⚠️ {p}")
    for e in report.get("expired_exceptions") or []:
        lines.append(f"\n> ⌛ Excepción vencida el {e['expires']} para `{e['rule'] or e['fingerprint']}`: ya no se aplica.")
    if blocked:
        lines += ["", "**Cómo desbloquear:** corrige los hallazgos marcados con ⛔. Si es un falso positivo, "
                  "agrega una excepción en `secureflow.yml` con `reason` y `expires` para que quede revisada en el PR."]
    run = (report.get("context") or {}).get("run_url")
    if run:
        lines += ["", f"[Ver ejecución y reporte completo]({run})"]
    lines += ["", f"<sub>SecureFlow {report['secureflow_version']} · los valores de los secretos nunca se guardan ni se muestran</sub>"]
    return "\n".join(lines) + "\n"
