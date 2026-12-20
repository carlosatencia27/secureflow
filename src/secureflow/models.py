"""Modelo común de hallazgo: los tres escáneres se traducen a esto."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("low", "medium", "high")
CATEGORIES = ("secret", "code", "dependency", "config")


def severity_rank(severity: str) -> int:
    """0 = critical ... 4 = info. Menor número = más grave."""
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES) - 1


def make_fingerprint(*parts: str) -> str:
    raw = "|".join(p or "" for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Finding:
    tool: str  # semgrep | gitleaks | trivy
    category: str  # secret | code | dependency | config
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    fingerprint: str
    confidence: str | None = None
    cwe: tuple[str, ...] = field(default_factory=tuple)
    cve: str | None = None
    package: str | None = None
    installed_version: str | None = None
    fix: str | None = None  # versión que corrige o texto de remedio
    url: str | None = None
    cvss: float | None = None  # puntaje base CVSS v3 (NVD si existe; si no, el del proveedor)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["cwe"] = list(self.cwe)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = dict(d)
        d["cwe"] = tuple(d.get("cwe") or ())
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in known})
