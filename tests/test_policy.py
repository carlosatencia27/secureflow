from datetime import date

import pytest

from secureflow.models import Finding
from secureflow.policy import Policy, PolicyError, evaluate, glob_match, load_policy_text

TODAY = date(2026, 12, 20)


def f(**kw):
    base = dict(tool="semgrep", category="code", rule_id="r1", severity="high", title="t",
                file="src/app.py", line=3, fingerprint="fp" + kw.get("rule_id", "r1"), confidence="high")
    base.update(kw)
    return Finding(**base)


def test_default_policy_blocks_secret_and_high_code():
    d = evaluate([f(), f(tool="gitleaks", category="secret", rule_id="k", severity="critical")], Policy(), TODAY)
    assert d.blocked
    assert {x.finding.rule_id for x in d.blocking} == {"r1", "k"}


def test_medium_and_low_confidence_code_only_inform():
    d = evaluate([f(severity="medium"), f(rule_id="r2", confidence="low")], Policy(), TODAY)
    assert not d.blocked
    assert len(d.info) == 2


def test_dependency_without_fix_informs_but_with_fix_blocks():
    nofix = f(tool="trivy", category="dependency", rule_id="CVE-1", fix=None, confidence=None)
    withfix = f(tool="trivy", category="dependency", rule_id="CVE-2", fix="1.2.3", confidence=None)
    d = evaluate([nofix, withfix], Policy(), TODAY)
    assert [x.finding.rule_id for x in d.blocking] == ["CVE-2"]


def test_secret_blocks_even_if_severity_list_is_empty():
    p = load_policy_text("version: 1\nblock:\n  severities: []\n")
    d = evaluate([f(tool="gitleaks", category="secret", severity="critical")], p, TODAY)
    assert d.blocked


def test_ignore_paths_with_double_star():
    p = load_policy_text('version: 1\nignore_paths: ["tests/fixtures/**", "demo/**"]\n')
    d = evaluate([f(file="tests/fixtures/x/app.py"), f(rule_id="r2", file="demo/app.py")], p, TODAY)
    assert not d.blocked and len(d.ignored) == 2


def test_valid_exception_waives_and_expired_one_does_not():
    text = """
version: 1
exceptions:
  - rule: r1
    reason: "falso positivo: la entrada ya se valida en el middleware"
    expires: 2027-01-31
  - rule: r2
    reason: "pendiente de migración"
    expires: 2026-12-01
"""
    p = load_policy_text(text)
    d = evaluate([f(), f(rule_id="r2")], p, TODAY)
    assert [x.finding.rule_id for x in d.waived] == ["r1"]
    assert "falso positivo" in d.waived[0].reason
    assert [x.finding.rule_id for x in d.blocking] == ["r2"]
    assert len(d.expired_exceptions) == 1


def test_exception_by_fingerprint_and_path():
    text = """
version: 1
exceptions:
  - fingerprint: fpr1
    reason: aceptado por seguridad
    expires: 2027-01-01
  - rule: r2
    path: "legacy/**"
    reason: código legado
    expires: 2027-01-01
"""
    p = load_policy_text(text)
    d = evaluate([f(), f(rule_id="r2", file="src/x.py"), f(rule_id="r2", file="legacy/y.py", fingerprint="z")], p, TODAY)
    assert sorted(x.finding.file for x in d.waived) == ["legacy/y.py", "src/app.py"]
    assert [x.finding.file for x in d.blocking] == ["src/x.py"]


@pytest.mark.parametrize("bad", [
    "version: 1\nblok:\n  secrets: true\n",                       # typo en clave
    "version: 1\nexceptions:\n  - rule: r1\n    expires: 2027-01-01\n",  # sin motivo
    "version: 1\nexceptions:\n  - rule: r1\n    reason: x\n",          # sin vencimiento
    "version: 1\nexceptions:\n  - reason: x\n    expires: 2027-01-01\n",  # sin regla ni huella
    "version: 1\nblock:\n  severities: [urgent]\n",                 # severidad inexistente
    "version: 2\n",
])
def test_invalid_policies_are_rejected(bad):
    with pytest.raises(PolicyError):
        load_policy_text(bad)


def test_exception_too_far_in_future_is_rejected_on_evaluate():
    p = load_policy_text("version: 1\nmax_exception_days: 90\nexceptions:\n  - rule: r1\n    reason: x\n    expires: 2028-01-01\n")
    d = evaluate([f()], p, TODAY)
    assert d.blocked
    assert d.problems and "90" in d.problems[0]


def test_glob_match():
    assert glob_match("tests/**", "tests/a/b.py")
    assert glob_match("**/*.md", "README.md")
    assert glob_match("**/*.md", "docs/x/README.md")
    assert not glob_match("src/*.py", "src/a/b.py")
