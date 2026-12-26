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


def test_postponed_annotations_allow_forward_references(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "forward.py"
    file.write_text(
        "from __future__ import annotations\n"
        "def echo(value: Later) -> Later:\n"
        "    return value\n"
        "assigned: Later = None\n"
        "class Later:\n"
        "    pass\n",
        encoding="utf-8",
    )
    assert main(["diagnose", str(file), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is True
    assert report["findings"] == []


def test_postponed_annotations_do_not_hide_undefined_runtime_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "runtime.py"
    file.write_text(
        "from __future__ import annotations\n"
        "def echo(value: Later = missing_default) -> Later:\n"
        "    return missing_body\n"
        "class Later:\n"
        "    pass\n",
        encoding="utf-8",
    )
    assert main(["diagnose", str(file), "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    findings = [f for f in report["findings"] if f["id"] == "VIGILO-C02"]
    assert len(findings) == 2
    assert any("missing_default" in f["message"] for f in findings)
    assert any("missing_body" in f["message"] for f in findings)


def test_eager_annotation_remains_checked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "eager.py"
    file.write_text(
        "def echo(value: Missing) -> int:\n    return value\n",
        encoding="utf-8",
    )
    assert main(["diagnose", str(file), "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert any(
        finding["id"] == "VIGILO-C02" and "Missing" in finding["message"]
        for finding in report["findings"]
    )
