"""Regression tests for fail-closed scanner and privacy behavior."""

import json
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from vigilo.cli import main
from vigilo.scanner import ScanConfig, Scanner


def test_cli_excludes_extend_builtin_defaults(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hidden = tmp_path / ".git"
    hidden.mkdir()
    (hidden / "ignored.py").write_text("unbound_name\n")
    (tmp_path / "generated.py").write_text("unbound_name\n")
    (tmp_path / "normal.py").write_text("value = 1\n")
    assert main(["scan", str(tmp_path), "--exclude", "generated.py", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is True
    assert report["findings"] == []


def test_security_only_invalid_python_is_not_reported_clean(tmp_path: Path) -> None:
    path = tmp_path / "invalid.py"
    path.write_text("def incomplete(\n")
    scanner = Scanner(ScanConfig(paths=[path], include_correctness=False))
    assert scanner.scan() == []
    assert scanner.incomplete
    assert scanner.errors[0].stage == "parse"


def test_security_only_invalid_javascript_is_not_reported_clean(tmp_path: Path) -> None:
    path = tmp_path / "invalid.js"
    path.write_text("function incomplete(\n")
    scanner = Scanner(ScanConfig(paths=[path], include_correctness=False))
    scanner.scan()
    assert scanner.incomplete
    assert scanner.errors[0].stage == "parse"


def test_python_parser_respects_declared_source_encoding(tmp_path: Path) -> None:
    path = tmp_path / "encoding.py"
    content = "# coding: cp1252\nlabel = '€'\n"
    path.write_bytes(content.encode("cp1252"))
    tree, source, error = Scanner.parse_python_file(path)
    assert tree is not None and error is None
    assert source == content


def test_python_parser_accepts_utf8_bom(tmp_path: Path) -> None:
    path = tmp_path / "bom.py"
    path.write_bytes("value = 1\n".encode("utf-8-sig"))
    tree, source, error = Scanner.parse_python_file(path)
    assert tree is not None and error is None
    assert source == "value = 1\n"


def test_multiline_private_key_body_is_never_in_report_text() -> None:
    from vigilo.redaction import redact_text

    marker = "synthetic-fixture-key-body"
    pem_type = "PRIVATE KEY"
    prefix = f"before\n-----BEGIN RSA {pem_type}-----\n"
    suffix = "\n-----END RSA PRIVATE KEY-----\nafter"
    original = f"{prefix}{marker}{suffix}"
    redacted = redact_text(original)
    assert marker not in redacted
    assert "before" in redacted and "after" in redacted
    assert marker not in redact_text(f"-----BEGIN {pem_type}-----\n{marker}")


def test_terminal_text_removes_osc_and_escapes_line_controls() -> None:
    from vigilo.reporter import sanitize_terminal_text

    text = "before\x1b]0;untrusted-title\x07after\r\nnext"
    result = sanitize_terminal_text(text)
    assert result == r"beforeafter\r\nnext"


def test_reports_redact_credential_shaped_path_components() -> None:
    from vigilo.models import ScanError
    from vigilo.reporter import format_json_report, format_text_report

    marker = "ghp_" + "A" * 36
    error = ScanError(file=Path(f"fixture/{marker}.py"), stage="read", message="Unable to read")
    for report in (format_json_report([], [error]), format_text_report([], False, [error])):
        assert marker not in report
        assert "[REDACTED]" in report


def test_cli_error_output_does_not_reveal_credential_shaped_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    marker = "ghp_" + "A" * 36
    assert main(["scan", str(tmp_path / f"{marker}\nmissing.py")]) == 2
    output = capsys.readouterr().err
    assert marker not in output
    assert "[REDACTED]" in output
    assert r"\nmissing.py" in output


def test_undecodable_config_file_marks_scan_incomplete(tmp_path: Path) -> None:
    file_path = tmp_path / "invalid.json"
    file_path.write_bytes(b"\xff\xff")
    scanner = Scanner(ScanConfig(paths=[file_path]))
    assert scanner.scan() == []
    assert scanner.incomplete
    assert scanner.errors[0].stage == "read"


def test_explicit_extensions_match_env_files_and_case_insensitively(tmp_path: Path) -> None:
    from vigilo.discovery import discover_files

    for name in (".env", ".env.local", "code.PY", "exclude.js"):
        (tmp_path / name).write_text("fixture")
    assert [p.name for p in discover_files(tmp_path, extensions=[".ENV", ".PY"])] == [
        ".env",
        ".env.local",
        "code.PY",
    ]
    assert discover_files(tmp_path, extensions=[]) == []


def test_directory_walk_error_prevents_false_clean_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_walk(
        *args: object, onerror: Callable[[OSError], None] | None = None, **kwargs: object
    ) -> Iterator[tuple[str, list[str], list[str]]]:
        assert onerror is not None
        onerror(PermissionError(13, "denied", str(tmp_path / "blocked")))
        return iter(())

    monkeypatch.setattr("vigilo.discovery.os.walk", fake_walk)
    scanner = Scanner(ScanConfig(paths=[tmp_path]))
    assert scanner.scan() == []
    assert scanner.incomplete
    assert scanner.errors[0].file == tmp_path / "blocked"


def test_database_urls_without_path_redact_credentials() -> None:
    from vigilo.redaction import COMMON_SECRET_PATTERNS, redact_text

    db_pattern = next(
        regex
        for name, regex in COMMON_SECRET_PATTERNS
        if name == "Database Connection String with Credentials"
    )
    for suffix in ("", "?tls=true", "/db?tls=true"):
        raw = "redis://fixture-user:fixture-pass@example.test:6379" + suffix
        assert db_pattern.search(raw) is not None
        cleaned = redact_text(raw)
        assert "fixture-user" not in cleaned
        assert "fixture-pass" not in cleaned
        assert "example.test:6379" + suffix in cleaned
