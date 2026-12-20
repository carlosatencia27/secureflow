"""Política de merge: decide qué hallazgos bloquean un Pull Request.

Se lee de `secureflow.yml`. Cualquier clave desconocida es un error: un error de
tipeo nunca debe debilitar la política sin que nadie lo note.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from functools import lru_cache
from pathlib import Path

import yaml

from .models import CONFIDENCES, SEVERITIES, Finding

DEFAULT_FILE = "secureflow.yml"


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class PolicyException:
    reason: str
    expires: date
    rule: str | None = None
    fingerprint: str | None = None
    path: str | None = None
    approved_by: str | None = None

    def matches(self, f: Finding) -> bool:
        if self.fingerprint and self.fingerprint != f.fingerprint:
            return False
        if self.rule and self.rule not in (f.rule_id, f.cve):
            return False
        if self.path and not glob_match(self.path, f.file):
            return False
        return True


@dataclass(frozen=True)
class Policy:
    block_secrets: bool = True
    block_severities: frozenset[str] = frozenset({"critical", "high"})
    dependencies_only_if_fixable: bool = True
    code_min_confidence: str = "medium"
    ignore_paths: tuple[str, ...] = ()
    exceptions: tuple[PolicyException, ...] = ()
    max_exception_days: int = 180


@dataclass
class Item:
    finding: Finding
    status: str  # blocking | waived | ignored | info
    reason: str = ""


@dataclass
class Decision:
    items: list[Item] = field(default_factory=list)
    expired_exceptions: list[PolicyException] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def _by(self, status):
        return [i for i in self.items if i.status == status]

    @property
    def blocking(self):
        return self._by("blocking")

    @property
    def waived(self):
        return self._by("waived")

    @property
    def ignored(self):
        return self._by("ignored")

    @property
    def info(self):
        return self._by("info")

    @property
    def blocked(self) -> bool:
        return bool(self.blocking)


@lru_cache(maxsize=256)
def _glob_regex(pattern: str) -> re.Pattern:
    i, out = 0, []
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def glob_match(pattern: str, path: str) -> bool:
    return bool(_glob_regex(pattern).match(path.replace("\\", "/")))


_TOP = {"version", "block", "ignore_paths", "exceptions", "max_exception_days"}
_BLOCK = {"secrets", "severities", "dependencies_only_if_fixable", "code_min_confidence"}
_EXC = {"rule", "fingerprint", "path", "reason", "expires", "approved_by"}


def _check_keys(d: dict, allowed: set, where: str):
    unknown = set(d) - allowed
    if unknown:
        raise PolicyError(f"{where}: clave(s) desconocida(s): {', '.join(sorted(unknown))}")


def load_policy_text(text: str) -> Policy:
    try:
        raw = yaml.safe_load(text) or {}
    except yaml.YAMLError as e:
        raise PolicyError(f"YAML inválido: {e}") from e
    if not isinstance(raw, dict):
        raise PolicyError("la política debe ser un objeto YAML")
    _check_keys(raw, _TOP, "secureflow.yml")
    if raw.get("version", 1) != 1:
        raise PolicyError("solo se admite version: 1")

    block = raw.get("block") or {}
    if not isinstance(block, dict):
        raise PolicyError("'block' debe ser un objeto")
    _check_keys(block, _BLOCK, "block")
    sev = block.get("severities", ["critical", "high"])
    if not isinstance(sev, list) or any(s not in SEVERITIES for s in sev):
        raise PolicyError(f"block.severities debe usar: {', '.join(SEVERITIES)}")
    conf = block.get("code_min_confidence", "medium")
    if conf not in CONFIDENCES:
        raise PolicyError(f"block.code_min_confidence debe ser: {', '.join(CONFIDENCES)}")

    exceptions = []
    for n, e in enumerate(raw.get("exceptions") or [], 1):
        if not isinstance(e, dict):
            raise PolicyError(f"excepción #{n}: debe ser un objeto")
        _check_keys(e, _EXC, f"excepción #{n}")
        if not (e.get("rule") or e.get("fingerprint")):
            raise PolicyError(f"excepción #{n}: necesita 'rule' o 'fingerprint'")
        if not str(e.get("reason") or "").strip():
            raise PolicyError(f"excepción #{n}: falta 'reason' (toda excepción se justifica)")
        exp = e.get("expires")
        if isinstance(exp, str):
            try:
                exp = date.fromisoformat(exp)
            except ValueError as err:
                raise PolicyError(f"excepción #{n}: 'expires' debe ser AAAA-MM-DD") from err
        if not isinstance(exp, date):
            raise PolicyError(f"excepción #{n}: falta 'expires' (AAAA-MM-DD)")
        exceptions.append(PolicyException(
            reason=str(e["reason"]).strip(), expires=exp,
            rule=e.get("rule"), fingerprint=e.get("fingerprint"),
            path=e.get("path"), approved_by=e.get("approved_by"),
        ))

    ignore = raw.get("ignore_paths") or []
    if not isinstance(ignore, list) or not all(isinstance(p, str) for p in ignore):
        raise PolicyError("ignore_paths debe ser una lista de patrones")
    max_days = raw.get("max_exception_days", 180)
    if not isinstance(max_days, int) or max_days < 1:
        raise PolicyError("max_exception_days debe ser un entero positivo")

    return Policy(
        block_secrets=bool(block.get("secrets", True)),
        block_severities=frozenset(sev),
        dependencies_only_if_fixable=bool(block.get("dependencies_only_if_fixable", True)),
        code_min_confidence=conf,
        ignore_paths=tuple(ignore),
        exceptions=tuple(exceptions),
        max_exception_days=max_days,
    )


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        return Policy()
    p = Path(path)
    if not p.exists():
        raise PolicyError(f"no existe el archivo de política: {p}")
    return load_policy_text(p.read_text(encoding="utf-8"))


def _would_block(f: Finding, policy: Policy) -> tuple[bool, str]:
    if f.category == "secret":
        return policy.block_secrets, "secreto en el código"
    if f.severity not in policy.block_severities:
        return False, f"severidad {f.severity} no bloquea"
    if f.category == "dependency" and policy.dependencies_only_if_fixable and not f.fix:
        return False, "sin versión que lo corrija todavía"
    if f.category == "code" and f.confidence:
        if CONFIDENCES.index(f.confidence) < CONFIDENCES.index(policy.code_min_confidence):
            return False, f"confianza {f.confidence} de la regla"
    return True, f"severidad {f.severity}"


def evaluate(findings: list[Finding], policy: Policy, today: date | None = None) -> Decision:
    today = today or date.today()
    d = Decision()
    limit = today + timedelta(days=policy.max_exception_days)
    active = []
    for e in policy.exceptions:
        if e.expires < today:
            d.expired_exceptions.append(e)
        elif e.expires > limit:
            d.problems.append(
                f"excepción para {e.rule or e.fingerprint} vence el {e.expires}: "
                f"supera el máximo de {policy.max_exception_days} días y no se aplica"
            )
        else:
            active.append(e)

    for f in findings:
        if any(glob_match(p, f.file) for p in policy.ignore_paths):
            d.items.append(Item(f, "ignored", "ruta ignorada por la política"))
            continue
        blocks, why = _would_block(f, policy)
        if not blocks:
            d.items.append(Item(f, "info", why))
            continue
        exc = next((e for e in active if e.matches(f)), None)
        if exc:
            d.items.append(Item(f, "waived", f"excepción hasta {exc.expires}: {exc.reason}"))
        else:
            d.items.append(Item(f, "blocking", why))
    return d
