"""Traduce la salida JSON nativa de Semgrep, Gitleaks y Trivy al modelo Finding.

Regla de diseño: si la entrada no tiene la forma esperada se lanza ParseError.
Un escáner roto nunca debe verse como "0 hallazgos" (falla cerrada).
"""
from __future__ import annotations

from .models import Finding, make_fingerprint

SEMGREP_SEVERITY = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INVENTORY": "info",
    "EXPERIMENT": "info",
}
TRIVY_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "info",
}


class ParseError(ValueError):
    pass


def _rel(path: str, root: str | None) -> str:
    p = (path or "").replace("\\", "/")
    if root:
        r = root.replace("\\", "/").rstrip("/") + "/"
        if p.startswith(r):
            p = p[len(r):]
    while p.startswith("./"):
        p = p[2:]
    return p


def parse_semgrep(data, root: str | None = None) -> list[Finding]:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ParseError("Semgrep: se esperaba un objeto con 'results'")
    fatal = [e for e in data.get("errors") or [] if str(e.get("level", "error")).lower() == "error"]
    if fatal:
        msg = fatal[0].get("message", "error desconocido")
        raise ParseError(f"Semgrep reportó {len(fatal)} error(es): {msg}")
    out = []
    for r in data["results"]:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        file = _rel(r.get("path", ""), root)
        line = int((r.get("start") or {}).get("line") or 0)
        rule = r.get("check_id", "desconocida")
        cwe = meta.get("cwe") or []
        if isinstance(cwe, str):
            cwe = [cwe]
        conf = str(meta.get("confidence") or "").lower() or None
        out.append(
            Finding(
                tool="semgrep",
                category="code",
                rule_id=rule,
                severity=SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "medium"),
                title=(extra.get("message") or rule).strip().splitlines()[0][:300],
                file=file,
                line=line,
                fingerprint=make_fingerprint("semgrep", rule, file, str(line)),
                confidence=conf if conf in ("low", "medium", "high") else None,
                cwe=tuple(str(c) for c in cwe),
                fix=(extra.get("fix") or None),
                url=(meta.get("source") or None),
            )
        )
    return out


def parse_gitleaks(data, root: str | None = None) -> list[Finding]:
    if data is None:
        return []
    if not isinstance(data, list):
        raise ParseError("Gitleaks: se esperaba una lista de hallazgos")
    out = []
    for leak in data:
        if not isinstance(leak, dict) or "RuleID" not in leak:
            raise ParseError("Gitleaks: hallazgo sin RuleID")
        file = _rel(leak.get("File", ""), root)
        line = int(leak.get("StartLine") or 0)
        rule = leak["RuleID"]
        commit = leak.get("Commit") or ""
        # Nunca se copian 'Secret' ni 'Match': solo la regla y la ubicación.
        out.append(
            Finding(
                tool="gitleaks",
                category="secret",
                rule_id=rule,
                severity="critical",
                title=(leak.get("Description") or f"Secreto detectado ({rule})")[:300],
                file=file,
                line=line,
                fingerprint=make_fingerprint("gitleaks", rule, file, str(line), commit),
                fix="Revoca la credencial, quítala del código y usa un gestor de secretos.",
            )
        )
    return out


def _cvss(data) -> float | None:
    """Trivy trae CVSS por fuente: se prefiere NVD y si no hay, el primer proveedor con puntaje v3."""
    if not isinstance(data, dict):
        return None
    for src in ["nvd", *sorted(k for k in data if k != "nvd")]:
        score = (data.get(src) or {}).get("V3Score")
        if isinstance(score, (int, float)) and 0 <= score <= 10:
            return float(score)
    return None


def parse_trivy(data, root: str | None = None) -> list[Finding]:
    if not isinstance(data, dict):
        raise ParseError("Trivy: se esperaba un objeto JSON")
    out = []
    for res in data.get("Results") or []:
        target = _rel(res.get("Target", ""), root)
        for v in res.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "desconocida")
            pkg = v.get("PkgName", "")
            out.append(
                Finding(
                    tool="trivy",
                    category="dependency",
                    rule_id=vid,
                    severity=TRIVY_SEVERITY.get(str(v.get("Severity", "")).upper(), "info"),
                    title=(v.get("Title") or f"{vid} en {pkg}")[:300],
                    file=target,
                    line=1,
                    fingerprint=make_fingerprint("trivy", vid, target, pkg),
                    cve=vid if vid.startswith(("CVE-", "GHSA-")) else None,
                    cwe=tuple(v.get("CweIDs") or ()),
                    package=pkg,
                    installed_version=v.get("InstalledVersion"),
                    fix=v.get("FixedVersion") or None,
                    url=v.get("PrimaryURL"),
                    cvss=_cvss(v.get("CVSS")),
                )
            )
        for m in res.get("Misconfigurations") or []:
            if m.get("Status") != "FAIL":
                continue
            mid = m.get("ID") or m.get("AVDID") or "desconocida"
            line = int((m.get("CauseMetadata") or {}).get("StartLine") or 1)
            out.append(
                Finding(
                    tool="trivy",
                    category="config",
                    rule_id=mid,
                    severity=TRIVY_SEVERITY.get(str(m.get("Severity", "")).upper(), "info"),
                    title=(m.get("Title") or mid)[:300],
                    file=target,
                    line=line,
                    fingerprint=make_fingerprint("trivy", mid, target, str(line)),
                    fix=m.get("Resolution") or None,
                    url=m.get("PrimaryURL"),
                )
            )
    return out
