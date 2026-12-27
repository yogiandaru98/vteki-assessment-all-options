#!/usr/bin/env python3
"""One-command verification for the V-TEKI four-option monorepo (stdlib only).

Usage:
    python scripts/verify.py            # seed + pytest -v for each option in temp DBs
    python scripts/verify.py --check    # validate required files/evidence/env template only
    python scripts/verify.py --python /path/to/python   # override interpreter

Default interpreter: repo-local `.venv` (if present), else `sys.executable`.
Each option runs against an isolated temporary SQLite database via its
OPTION_*_DB_PATH environment variable, so no local database is touched.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]

OPTIONS = [
    ("option-a", "OPTION_A_DB_PATH"),
    ("option-b", "OPTION_B_DB_PATH"),
    ("option-c", "OPTION_C_DB_PATH"),
    ("option-d", "OPTION_D_DB_PATH"),
]

OPTION_REQUIRED = [
    "README.md",
    "requirements.txt",
    "seed.py",
    "models.py",
    "db.py",
    "service.py",
    "app.py",
    "templates",
    "tests/test_service.py",
    "tests/test_api.py",
    "evidence/representative_outputs.json",
    "evidence/pytest_output.txt",
]

ROOT_REQUIRED = [
    "README.md",
    ".gitignore",
    ".env.example",
    "REVISED_PROMPT.md",
    "docs/DecisionNote.md",
    "docs/Andaru_Yogi_VTEKI_AISE_DecisionNote.pdf",
    "docs/AINote.md",
    "docs/Andaru_Yogi_VTEKI_AISE_AINote.pdf",
    "docs/submission-email.md",
    "docs/defense-briefs.md",
    "docs/requirements-matrix.md",
    "scripts/verify.py",
]

ENV_KEYS = [
    "OPTION_A_DB_PATH",
    "OPTION_B_DB_PATH",
    "OPTION_C_DB_PATH",
    "OPTION_C_MAX_RETRIES",
    "OPTION_D_DB_PATH",
]

GITIGNORE_ENTRIES = [".venv/", "__pycache__/", ".pytest_cache/", ".env", "*.db", "*.db-journal"]


def resolve_python(override: str | None) -> str:
    if override:
        return override
    env_python = os.environ.get("VTEKI_PYTHON")
    if env_python:
        return env_python
    if os.name == "nt":
        venv_python = ROOT / ".venv" / "Scripts" / "python.exe"
    else:
        venv_python = ROOT / ".venv" / "bin" / "python"
    if venv_python.exists():
        return str(venv_python)
    return sys.executable


def check_required() -> list[str]:
    """Return a list of problems; empty means the repo layout is submission-ready."""
    problems: list[str] = []
    for rel in ROOT_REQUIRED:
        if not (ROOT / rel).exists():
            problems.append(f"missing root file: {rel}")
    for folder, _env_key in OPTIONS:
        for rel in OPTION_REQUIRED:
            if not (ROOT / folder / rel).exists():
                problems.append(f"missing {folder}/{rel}")

    env_path = ROOT / ".env.example"
    if env_path.exists():
        env_text = env_path.read_text(encoding="utf-8")
        for key in ENV_KEYS:
            if f"{key}=" not in env_text:
                problems.append(f".env.example missing env var: {key}")

    gitignore = ROOT / ".gitignore"
    if gitignore.exists():
        lines = {line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()}
        for entry in GITIGNORE_ENTRIES:
            if entry not in lines:
                problems.append(f".gitignore missing entry: {entry}")
    return problems


def run_step(label: str, cmd: list[str], cwd: pathlib.Path, env: dict[str, str]) -> tuple[bool, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return proc.returncode == 0, proc.stdout


def run_option(folder: str, env_key: str, python: str) -> bool:
    option_dir = ROOT / folder
    temp_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"vteki-{folder}-"))
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env[env_key] = str(temp_dir / f"{folder}.db")
    # Keep dependent temp scans (e.g. Option D) inside the temp dir where supported.
    env.setdefault("TMPDIR", str(temp_dir))
    print(f"\n=== {folder} ===")
    print(f"DB: {env[env_key]}")
    try:
        ok, output = run_step(f"{folder}:seed", [python, "seed.py"], option_dir, env)
        print(f"seed.py: {'PASS' if ok else 'FAIL'}")
        if not ok:
            print(output[-4000:])
            return False
        ok, output = run_step(f"{folder}:pytest", [python, "-m", "pytest", "-v"], option_dir, env)
        summary = [line for line in output.splitlines() if "passed" in line or "failed" in line or "error" in line]
        print(f"pytest: {'PASS' if ok else 'FAIL'}")
        print(summary[-1] if summary else output[-1000:])
        if not ok:
            print(output[-6000:])
        return ok
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify the four V-TEKI option slices.")
    parser.add_argument("--check", action="store_true", help="Validate required files/evidence/env only.")
    parser.add_argument("--python", default=None, help="Python interpreter to use for seed/pytest.")
    args = parser.parse_args()

    if args.check:
        problems = check_required()
        if problems:
            print("CHECK FAILED:")
            for problem in problems:
                print(f"  - {problem}")
            return 1
        print(f"CHECK OK: {len(OPTIONS)} options, root docs/PDFs, evidence and env template present.")
        return 0

    python = resolve_python(args.python)
    print(f"Python: {python}")
    results = [run_option(folder, env_key, python) for folder, env_key in OPTIONS]
    print("\n=== Summary ===")
    for (folder, _), ok in zip(OPTIONS, results):
        print(f"{folder}: {'PASS' if ok else 'FAIL'}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
