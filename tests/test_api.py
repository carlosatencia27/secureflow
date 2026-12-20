import io
import json
import zipfile
from datetime import date
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from secureflow.parsers import parse_gitleaks, parse_semgrep, parse_trivy
from secureflow.policy import Policy, evaluate
from secureflow.report import build_report
from secureflow_api.main import create_app

FIX = Path(__file__).parent / "fixtures"
TOKEN = "token-de-prueba-123"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def report_for(name, repo="acme/app", created="2026-12-01T10:00:00+00:00"):
    d = FIX / name
    load = lambda n: json.loads((d / n).read_text(encoding="utf-8"))  # noqa: E731
    fs = parse_semgrep(load("semgrep.json"), "/src") + parse_gitleaks(load("gitleaks.json"), "/src") + \
        parse_trivy(load("trivy.json"), "/src")
    r = build_report(evaluate(fs, Policy(), date(2026, 12, 20)), {"repo": repo, "commit": "abc"})
    r["created_at"] = created
    return r


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUREFLOW_INGEST_TOKEN", TOKEN)
    app = create_app(f"sqlite:///{tmp_path / 't.db'}")
    return TestClient(app)


def test_upload_requires_token(client):
    assert client.post("/api/runs", json=report_for("fixed")).status_code == 401
    assert client.post("/api/runs", json=report_for("fixed"), headers={"Authorization": "Bearer x"}).status_code == 401


def test_upload_disabled_without_configured_token(tmp_path, monkeypatch):
    monkeypatch.delenv("SECUREFLOW_INGEST_TOKEN", raising=False)
    c = TestClient(create_app(f"sqlite:///{tmp_path / 'u.db'}"))
    assert c.post("/api/runs", json=report_for("fixed"), headers=AUTH).status_code == 503


def test_upload_is_idempotent_and_validated(client):
    rep = report_for("vulnerable")
    r1 = client.post("/api/runs", json=rep, headers=AUTH)
    assert r1.status_code == 201 and r1.json()["created"]
    r2 = client.post("/api/runs", json=rep, headers=AUTH)
    assert r2.status_code == 200 and not r2.json()["created"]
    bad = dict(rep, schema="otra-cosa")
    assert client.post("/api/runs", json=bad, headers=AUTH).status_code == 422


def test_trend_summary_and_diff_between_runs(client):
    v = client.post("/api/runs", json=report_for("vulnerable", created="2026-12-01T10:00:00+00:00"), headers=AUTH)
    f = client.post("/api/runs", json=report_for("fixed", created="2026-12-02T10:00:00+00:00"), headers=AUTH)
    trend = client.get("/api/trend", params={"repo": "acme/app"}).json()
    assert [p["decision"] for p in trend] == ["blocked", "passed"]
    assert trend[0]["critical"] > 0 and trend[1]["blocking"] == 0
    summary = client.get("/api/summary").json()
    assert summary["runs"] == 2 and summary["blocked"] == 1 and summary["block_rate"] == 0.5
    assert summary["top_rules"]
    detail = client.get(f"/api/runs/{f.json()['id']}").json()
    assert detail["fixed_since_previous"] > 0
    assert client.get(f"/api/runs/{v.json()['id']}").json()["new_since_previous"] is None
    assert client.get("/api/repos").json()[0]["runs"] == 2
    assert client.get("/api/runs/999").status_code == 404


def _zip(report: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("report.json", json.dumps(report))
    return buf.getvalue()


def test_sync_pulls_reports_from_github_artifacts(tmp_path, monkeypatch):
    monkeypatch.setenv("SECUREFLOW_INGEST_TOKEN", TOKEN)
    monkeypatch.setenv("GITHUB_TOKEN", "gh-test")
    monkeypatch.setenv("GITHUB_REPOS", "acme/app")
    rep = report_for("vulnerable")

    def handler(req: httpx.Request):
        assert req.headers["Authorization"] == "Bearer gh-test"
        if req.url.path.endswith("/actions/artifacts"):
            return httpx.Response(200, json={"artifacts": [
                {"id": 1, "expired": False, "archive_download_url": "https://api.github.com/dl/1"},
                {"id": 2, "expired": True, "archive_download_url": "https://api.github.com/dl/2"},
                {"id": 3, "expired": False, "archive_download_url": "https://api.github.com/dl/3"},
            ]})
        if req.url.path == "/dl/1":
            return httpx.Response(200, content=_zip(rep))
        return httpx.Response(200, content=b"no soy un zip")

    gh = httpx.Client(base_url="https://api.github.com", transport=httpx.MockTransport(handler))
    c = TestClient(create_app(f"sqlite:///{tmp_path / 's.db'}", github_client=gh))
    out = c.post("/api/sync", headers=AUTH).json()
    assert out["imported"] == 1 and len(out["errors"]) == 1
    again = c.post("/api/sync", headers=AUTH).json()
    assert again["imported"] == 0 and again["skipped"] == 1
