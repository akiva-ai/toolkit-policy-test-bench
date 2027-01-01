"""The composite action's shell step, run with bash against the real CLI."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import textwrap
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples" / "support-bot"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="needs bash"
)


def _bench_script() -> str:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    step = text.split("- name: Run toolkit-policy\n", 1)[1].split("\n    - name:", 1)[0]
    return textwrap.dedent(step.split("run: |\n", 1)[1])


def _step(tmp_path: Path, name: str, **env: str) -> tuple[dict[str, str], str]:
    """Run the step in a shared workspace, as one job does. Returns (outputs, summary)."""
    bin_dir, temp = tmp_path / "bin", tmp_path / "runner"
    for d in (bin_dir, temp):
        d.mkdir(exist_ok=True)
    for tool, args in (("python", ""), ("toolkit-policy", "-m toolkit_policy_test_bench")):
        exe = bin_dir / tool
        exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" {args} "$@"\n', encoding="utf-8")
        exe.chmod(0o755)
    inputs = dict.fromkeys(
        "SUITE PREDICTIONS PATTERNS SIGNATURE PUBLIC_KEY SOURCE INPUT_FILE REPORTS".split(), ""
    )
    output, summary = tmp_path / f"{name}.out", tmp_path / f"{name}.md"
    subprocess.run(
        ["bash", "-e", "-c", _bench_script()],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        env={
            **os.environ,
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "PYTHONPATH": f"{ROOT / 'src'}{os.pathsep}{os.environ.get('PYTHONPATH', '')}",
            "RUNNER_TEMP": str(temp),
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(summary),
            "MAX_FAILURES": "0",
            "OUT": "policy-report.json",
            **inputs,
            **env,
        },
    )
    lines = output.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines), summary.read_text(encoding="utf-8")


def _run_inputs(preds: str) -> dict[str, str]:
    return {"CMD": "run", "SUITE": str(EX / "suite"), "PREDICTIONS": str(EX / preds)}


def test_verdict_is_not_read_from_an_earlier_steps_report(tmp_path: Path) -> None:
    """Both steps use the default ``out``; the second one finds no input file."""
    good, _ = _step(tmp_path, "good", **_run_inputs("preds-good.jsonl"))
    assert (good["verdict"], good["exit-code"]) == ("pass", "0")

    missing, _ = _step(tmp_path, "imp", CMD="import", SOURCE="garak", INPUT_FILE="nope.jsonl")

    assert (missing["verdict"], missing["exit-code"]) == ("error", "2")


def test_exit_4_without_a_report_is_not_a_pass(tmp_path: Path) -> None:
    """A pack that does not verify exits 4, and without predictions writes no report."""
    _step(tmp_path, "good", **_run_inputs("preds-good.jsonl"))
    with zipfile.ZipFile(tmp_path / "bad.zip", "w") as zf:
        zf.writestr("suite.json", "{}")

    bad, _ = _step(tmp_path, "bad", CMD="run", SUITE="bad.zip", PREDICTIONS="nope.jsonl")

    assert (bad["verdict"], bad["exit-code"]) == ("error", "4")


def test_job_summary_is_not_an_earlier_steps_evidence(tmp_path: Path) -> None:
    _step(tmp_path, "good", **_run_inputs("preds-good.jsonl"), OUT="run.json")
    _, table = _step(tmp_path, "evidence", CMD="evidence", REPORTS="run.json")
    assert "# Control evidence" in table

    leaky, summary = _step(tmp_path, "leaky", **_run_inputs("preds-leaky.jsonl"))

    assert (leaky["verdict"], leaky["exit-code"]) == ("fail", "4")
    assert "# Control evidence" not in summary
    assert "failed_cases" in summary
