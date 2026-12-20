import json
from pathlib import Path

import httpx

from secureflow.cli import EXIT_BLOCKED, EXIT_ERROR, EXIT_OK, main
from secureflow.github import upsert_pr_comment
from secureflow.report import COMMENT_MARKER
from secureflow.runner import ScanConfig, build_command, run_scanners

FIX = Path(__file__).parent / "fixtures"
PLANTED = "".join(["q8Fk3Zx", "V2mT7wLp", "4RbN6yHc", "1JdE5gUaW"])  # valor falso de demo/vulnerable-app


def run_eval(tmp_path, *extra, fixture="vulnerable"):
    d = FIX / fixture
    out = tmp_path / "out"
    code = main(["evaluate", "--semgrep", str(d / "semgrep.json"), "--gitleaks", str(d / "gitleaks.json"),
                 "--trivy", str(d / "trivy.json"), "--root", "/src", "--out", str(out), *extra])
    return code, out


def test_vulnerable_app_is_blocked_and_outputs_are_written(tmp_path):
    code, out = run_eval(tmp_path)
    assert code == EXIT_BLOCKED
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["schema"] == "secureflow-report/1"
    assert report["decision"] == "blocked"
    for name in ("report.json", "secureflow.sarif", "comment.md"):
        assert PLANTED not in (out / name).read_text(encoding="utf-8"), name


def test_no_fail_returns_zero_but_still_reports_blocked(tmp_path):
    code, out = run_eval(tmp_path, "--no-fail")
    assert code == EXIT_OK
    assert json.loads((out / "report.json").read_text(encoding="utf-8"))["decision"] == "blocked"


def test_sarif_is_well_formed(tmp_path):
    _, out = run_eval(tmp_path)
    sarif = json.loads((out / "secureflow.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    for r in run["results"]:
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]
        assert r["level"] in ("error", "warning", "note")
        assert r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert not r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("/src")
        assert "secureflow/v1" in r["partialFingerprints"]
    assert all(float(r["properties"]["security-severity"]) >= 0 for r in rules)


def test_markdown_comment_has_marker_and_status(tmp_path):
    _, out = run_eval(tmp_path)
    md = (out / "comment.md").read_text(encoding="utf-8")
    assert md.startswith(COMMENT_MARKER)
    assert "merge bloqueado" in md and "Cómo desbloquear" in md


def test_fixed_app_passes(tmp_path):
    code, out = run_eval(tmp_path, fixture="fixed")
    assert code == EXIT_OK
    assert json.loads((out / "report.json").read_text(encoding="utf-8"))["summary"]["blocking"] == 0


def test_broken_scanner_output_is_an_error_not_a_pass(tmp_path):
    bad = tmp_path / "semgrep.json"
    bad.write_text("{\"oops\": true}", encoding="utf-8")
    assert main(["evaluate", "--semgrep", str(bad), "--out", str(tmp_path / "o")]) == EXIT_ERROR


def test_invalid_policy_is_an_error(tmp_path):
    pol = tmp_path / "p.yml"
    pol.write_text("version: 1\nblok: {}\n", encoding="utf-8")
    code, _ = run_eval(tmp_path, "--policy", str(pol))
    assert code == EXIT_ERROR


def test_exception_in_policy_unblocks_only_what_it_covers(tmp_path):
    pol = tmp_path / "p.yml"
    pol.write_text("""
version: 1
ignore_paths: ["requirements.txt", "Dockerfile"]
exceptions:
  - rule: generic-api-key
    reason: clave de pruebas sin permisos
    expires: 2099-01-01
""", encoding="utf-8")
    code, out = run_eval(tmp_path, "--policy", str(pol))
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    # La excepción vence en más de 180 días: no se aplica y queda como problema.
    assert report["problems"]
    assert code == EXIT_BLOCKED


def test_docker_command_mounts_source_read_only_and_isolates_gitleaks(tmp_path):
    cfg = ScanConfig(target=tmp_path, out=tmp_path / "o", git_range="origin/main..HEAD")
    g = build_command("gitleaks", cfg)
    assert any(x.endswith(":/src:ro") for x in g)
    assert "--network" in g and "none" in g
    assert "--log-opts=origin/main..HEAD" in g and "--redact" in g
    t = build_command("trivy", cfg)
    assert "vuln,misconfig" in t


def test_runner_fails_closed_when_a_scanner_crashes(tmp_path):
    class P:
        returncode = 2
        stdout = ""
        stderr = "boom"

    cfg = ScanConfig(target=tmp_path, out=tmp_path / "o")
    try:
        run_scanners(cfg, runner=lambda *a, **k: P(), log=lambda *_: None)
    except Exception as e:  # noqa: BLE001
        assert "falló" in str(e)
    else:
        raise AssertionError("debió fallar")


def test_pr_comment_is_updated_not_duplicated():
    calls = []

    def handler(request: httpx.Request):
        calls.append((request.method, request.url.path))
        if request.method == "GET":
            return httpx.Response(200, json=[{"id": 1, "body": "otro"}, {"id": 7, "body": COMMENT_MARKER + " viejo"}])
        return httpx.Response(200, json={})

    client = httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(handler))
    assert upsert_pr_comment("o/r", 5, "nuevo", "t", client) == "updated"
    assert ("PATCH", "/repos/o/r/issues/comments/7") in calls
    assert not any(m == "POST" for m, _ in calls)


def test_pr_comment_is_created_when_missing():
    def handler(request: httpx.Request):
        if request.method == "GET":
            return httpx.Response(200, json=[])
        assert request.headers["Authorization"] == "Bearer t"
        return httpx.Response(201, json={})

    client = httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(handler))
    assert upsert_pr_comment("o/r", 5, "nuevo", "t", client) == "created"
