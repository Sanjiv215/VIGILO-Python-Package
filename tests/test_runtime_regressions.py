"""Regression tests for correctness diagnostics through the real CLI."""

import json
from pathlib import Path

import pytest

from vigilo.cli import main


@pytest.mark.parametrize(
    "source",
    [
        "return 42\n",
        "break\n",
        "continue\n",
        "await run()\n",
        "def f(arg, arg):\n    pass\n",
    ],
)
def test_compiler_rejected_python_is_not_reported_clean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], source: str
) -> None:
    file = tmp_path / "invalid.py"
    file.write_text(source, encoding="utf-8")
    assert main(["diagnose", str(file), "--format", "json"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is False
    assert any(finding["id"] == "VIGILO-C01" for finding in report["findings"])
    assert report["errors"][0]["stage"] == "parse"


def test_compile_validation_does_not_execute_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "valid.py"
    file.write_text("raise RuntimeError('must not execute')\n", encoding="utf-8")
    assert main(["diagnose", str(file), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is True
