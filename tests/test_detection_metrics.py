"""Métricas de detección sobre salidas REALES de los escáneres (versiones fijadas en runner.IMAGES).

- demo/vulnerable-app tiene 6 fallas puestas a propósito (verdad de referencia abajo).
- demo/fixed-app es la misma app corregida: nada debería bloquear (falsos positivos = 0).
Para regenerar las salidas: `secureflow scan demo/vulnerable-app` y copiar secureflow-out/raw/*.json.
"""
import json
import os
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

from secureflow.parsers import parse_gitleaks, parse_semgrep, parse_trivy
from secureflow.policy import Policy, evaluate

ROOT = Path(__file__).parents[1]
FIX = ROOT / "tests" / "fixtures"

# (nombre, debe_bloquear, condición sobre un hallazgo)
PLANTED = [
    ("secreto en app.py:10", True, lambda f: f.file == "app.py" and f.line == 10 and f.category == "secret"),
    ("inyección SQL app.py:18", True, lambda f: f.file == "app.py" and f.line == 18),
    ("inyección de comandos app.py:25", True, lambda f: f.file == "app.py" and f.line == 25),
    ("debug activo app.py:29", False, lambda f: f.file == "app.py" and f.line == 29),
    ("dependencias vulnerables", True, lambda f: f.category == "dependency" and f.file == "requirements.txt"),
    ("contenedor como root", True, lambda f: f.file == "Dockerfile" and ("root" in f.title.lower() or "user" in f.title.lower())),
]


def findings(name):
    d = FIX / name
    load = lambda n: json.loads((d / n).read_text(encoding="utf-8"))  # noqa: E731
    return (parse_semgrep(load("semgrep.json"), "/src") + parse_gitleaks(load("gitleaks.json"), "/src")
            + parse_trivy(load("trivy.json"), "/src"))


def test_every_planted_flaw_is_detected_and_blocks_when_it_should():
    decision = evaluate(findings("vulnerable"), Policy(), date(2026, 12, 20))
    detected, blocked_ok = 0, 0
    for name, must_block, cond in PLANTED:
        hits = [i for i in decision.items if cond(i.finding)]
        assert hits, f"no se detectó: {name}"
        detected += 1
        is_blocking = any(i.status == "blocking" for i in hits)
        assert is_blocking == must_block, f"{name}: bloquea={is_blocking}, esperado={must_block}"
        blocked_ok += 1
    print(f"\nverdaderos positivos: {detected}/{len(PLANTED)} · decisión correcta: {blocked_ok}/{len(PLANTED)}")
    assert decision.blocked


def test_fixed_app_has_zero_blocking_false_positives():
    decision = evaluate(findings("fixed"), Policy(), date(2026, 12, 20))
    assert decision.blocking == [], [i.finding.rule_id for i in decision.blocking]


@pytest.mark.docker
@pytest.mark.skipif(os.environ.get("SECUREFLOW_DOCKER_TESTS") != "1" or not shutil.which("docker"),
                    reason="define SECUREFLOW_DOCKER_TESTS=1 para correr los escáneres de verdad")
@pytest.mark.parametrize("app,expected", [("vulnerable-app", 2), ("fixed-app", 0)])
def test_end_to_end_with_real_scanners(tmp_path, app, expected):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    proc = subprocess.run([sys.executable, "-m", "secureflow", "scan", str(ROOT / "demo" / app), "--out",
                           str(tmp_path)], capture_output=True, text=True, env=env, timeout=1800)
    assert proc.returncode == expected, proc.stdout + proc.stderr
