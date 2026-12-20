"""Ejecuta Semgrep, Gitleaks y Trivy. No reimplementa ningún escáner: solo los orquesta.

Modo `docker` (por defecto, sirve en Windows, Mac, Linux y en GitHub Actions) o `native`
(binarios en el PATH). El código se monta en solo lectura.
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

IMAGES = {
    "semgrep": "semgrep/semgrep:1.189.0",
    "gitleaks": "ghcr.io/gitleaks/gitleaks:v8.21.2",
    "trivy": "aquasec/trivy:0.77.0",
}
OUTPUT = {"semgrep": "semgrep.json", "gitleaks": "gitleaks.json", "trivy": "trivy.json"}
TIMEOUT = 900


class ScanError(RuntimeError):
    pass


@dataclass
class ScanConfig:
    target: Path
    out: Path
    mode: str = "docker"
    semgrep_config: tuple[str, ...] = ("p/default",)
    git_range: str | None = None  # ej. "origin/main..HEAD": revisa los commits del PR, no solo el estado final


def _args(tool: str, cfg: ScanConfig, src: str, out: str) -> list[str]:
    o = f"{out}/{OUTPUT[tool]}"
    if tool == "semgrep":
        a = ["semgrep", "scan", "--metrics=off", "--json", "-o", o, "--quiet"]
        for c in cfg.semgrep_config:
            a += ["--config", c]
        return a + [src]
    if tool == "gitleaks":
        if cfg.git_range:
            return ["gitleaks", "git", src, f"--log-opts={cfg.git_range}", "--report-format", "json",
                    "--report-path", o, "--exit-code", "0", "--no-banner", "--redact"]
        return ["gitleaks", "dir", src, "--report-format", "json", "--report-path", o,
                "--exit-code", "0", "--no-banner", "--redact"]
    if tool == "trivy":
        # Los secretos los revisa Gitleaks; Trivy se encarga de dependencias y configuración.
        return ["trivy", "fs", "--scanners", "vuln,misconfig", "--format", "json", "-o", o, "--quiet", src]
    raise ValueError(tool)


def build_command(tool: str, cfg: ScanConfig) -> list[str]:
    if cfg.mode == "native":
        return _args(tool, cfg, str(cfg.target), str(cfg.out))
    if cfg.mode != "docker":
        raise ValueError("mode debe ser docker o native")
    cmd = ["docker", "run", "--rm",
           "-v", f"{cfg.target.resolve()}:/src:ro",
           "-v", f"{cfg.out.resolve()}:/out"]
    if tool == "gitleaks":
        cmd += ["--network", "none",
                "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*"]
    if tool == "trivy":
        cmd += ["-v", "secureflow-trivy-cache:/root/.cache/"]
    image = IMAGES[tool]
    args = _args(tool, cfg, "/src", "/out")
    if tool in ("gitleaks", "trivy"):
        args = args[1:]  # en estas imágenes el binario ya es el ENTRYPOINT
    return cmd + [image] + args


def run_scanners(cfg: ScanConfig, runner=subprocess.run, log=print) -> dict[str, Path]:
    cfg.out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, MSYS_NO_PATHCONV="1")  # Git Bash en Windows no debe reescribir /src
    paths = {}
    for tool in ("gitleaks", "semgrep", "trivy"):
        dest = cfg.out / OUTPUT[tool]
        if dest.exists():
            dest.unlink()
        cmd = build_command(tool, cfg)
        log(f"[secureflow] ejecutando {tool}…")
        try:
            proc = runner(cmd, capture_output=True, text=True, timeout=TIMEOUT, env=env)
        except FileNotFoundError as e:
            raise ScanError(f"{tool}: no se encontró '{cmd[0]}'. ¿Está instalado?") from e
        except subprocess.TimeoutExpired as e:
            raise ScanError(f"{tool}: superó {TIMEOUT} s") from e
        ok_codes = (0, 1) if tool == "semgrep" else (0,)
        if proc.returncode not in ok_codes or not dest.exists():
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-5:]
            raise ScanError(f"{tool} falló (código {proc.returncode}): " + " | ".join(tail))
        paths[tool] = dest
    return paths


def tool_versions(mode: str) -> dict:
    if mode == "docker":
        return {k: v.split(":")[-1] for k, v in IMAGES.items()}
    return {}
