import json
from pathlib import Path

import pytest

from secureflow.parsers import ParseError, parse_gitleaks, parse_semgrep, parse_trivy

FIX = Path(__file__).parent / "fixtures" / "vulnerable"


def load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def test_gitleaks_never_keeps_the_secret_value():
    findings = parse_gitleaks(load("gitleaks.json"), root="/src")
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "secret"
    assert f.severity == "critical"
    assert f.file == "app.py" and f.line == 10
    dumped = json.dumps(f.to_dict())
    assert "q8Fk3ZxV2mT7wLp4RbN6yHc1JdE5gUaW" not in dumped


def test_semgrep_maps_severity_confidence_and_strips_root():
    findings = parse_semgrep(load("semgrep.json"), root="/src")
    assert len(findings) == 9  # incluye detected-generic-api-key (Semgrep 1.189.0)
    sqli = [f for f in findings if "sqlalchemy-execute-raw-query" in f.rule_id][0]
    assert sqli.file == "app.py" and sqli.line == 18
    assert sqli.severity == "high"
    assert sqli.confidence == "low"
    assert any(c.startswith("CWE-89") for c in sqli.cwe)
    debug = [f for f in findings if "debug-enabled" in f.rule_id][0]
    assert debug.severity == "medium"


def test_trivy_vulns_have_fix_and_package_and_misconfigs_are_config():
    findings = parse_trivy(load("trivy.json"))
    deps = [f for f in findings if f.category == "dependency"]
    configs = [f for f in findings if f.category == "config"]
    assert len(deps) == 11
    flask = [f for f in deps if f.cve == "CVE-2018-1000656"][0]
    assert flask.package == "flask" and flask.installed_version == "0.12.2"
    assert flask.cvss == 7.5
    assert flask.fix == "0.12.3" and flask.severity == "high"
    assert {f.rule_id for f in configs} >= {"DS-0002"}
    assert all(f.file == "Dockerfile" for f in configs)


def test_fingerprints_are_stable_and_unique():
    a = parse_trivy(load("trivy.json")) + parse_semgrep(load("semgrep.json"), root="/src")
    b = parse_trivy(load("trivy.json")) + parse_semgrep(load("semgrep.json"), root="/src")
    assert [f.fingerprint for f in a] == [f.fingerprint for f in b]
    assert len({f.fingerprint for f in a}) == len(a)


def test_invalid_input_raises_instead_of_passing_silently():
    with pytest.raises(ParseError):
        parse_semgrep({"no": "results"})
    with pytest.raises(ParseError):
        parse_trivy([1, 2])
    with pytest.raises(ParseError):
        parse_gitleaks({"x": 1})


def test_semgrep_errors_are_fatal():
    data = load("semgrep.json")
    data["errors"] = [{"level": "error", "message": "rule download failed"}]
    with pytest.raises(ParseError):
        parse_semgrep(data)


def test_empty_outputs_are_valid():
    assert parse_gitleaks([]) == []
    assert parse_gitleaks(None) == []
    assert parse_semgrep({"results": [], "errors": []}) == []
    assert parse_trivy({"Results": None}) == []
