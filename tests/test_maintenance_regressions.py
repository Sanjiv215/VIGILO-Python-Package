"""Offline regression tests for maintenance fixes."""


def test_full_scan_syntax_error_marks_coverage_incomplete(tmp_path):
    from vigilo.models import Severity
    from vigilo.scanner import ScanConfig, Scanner

    for suffix, source in ((".py", "def incomplete(\n"), (".js", "function incomplete(\n")):
        path = tmp_path / ("broken" + suffix)
        path.write_text(source)
        scanner = Scanner(ScanConfig(paths=[path], min_severity=Severity.HIGH))
        findings = scanner.scan()
        assert any(item.detector.id == "VIGILO-C01" for item in findings)
        assert scanner.incomplete
        assert scanner.errors[0].stage == "parse"

    clean = tmp_path / "valid.jsx"
    clean.write_text("export function Component() { return <p>Terms & Notes</p>; }")
    security_only = Scanner(ScanConfig(paths=[clean], include_correctness=False))
    assert security_only.scan() == []
    assert not security_only.incomplete


def test_invalid_js_encoding_is_a_read_error(tmp_path):
    from vigilo.parsers.js_parser import parse_js_ts
    from vigilo.scanner import ScanConfig, Scanner

    path = tmp_path / "invalid.js"
    raw = b"//\xff\nconst value = 1;\n"
    path.write_bytes(raw)
    tree, text, raw_bytes, error = parse_js_ts(raw, path)
    assert tree is None
    assert text == ""
    assert raw_bytes == raw
    assert error == "Invalid UTF-8 source encoding"
    scanner = Scanner(ScanConfig(paths=[path]))
    assert scanner.scan() == []
    assert scanner.incomplete
    assert scanner.errors[0].stage == "read"


def test_real_directory_precedes_symlink_alias(tmp_path, monkeypatch):
    import os

    from vigilo.discovery import discover_files

    actual = tmp_path / "real"
    actual.mkdir()
    (actual / "fixture.py").write_text("value = 1")
    alias = tmp_path / "alias"
    alias.symlink_to(actual, target_is_directory=True)
    original_walk = os.walk

    def alias_first_walk(*args, **kwargs):
        for root, dirs, files in original_walk(*args, **kwargs):
            dirs.sort()
            yield root, dirs, files

    monkeypatch.setattr("vigilo.discovery.os.walk", alias_first_walk)
    assert discover_files(tmp_path, follow_symlinks=True) == [actual / "fixture.py"]


def test_linked_directory_stat_errors_are_reported(tmp_path, monkeypatch):
    from pathlib import Path

    from vigilo.discovery import discover_files

    child = tmp_path / "restricted"
    child.mkdir()
    original = Path.stat

    def denied(self, *args, **kwargs):
        if self == child and kwargs.get("follow_symlinks", True):
            raise PermissionError(13, "fixture denied", str(child))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", denied)
    errors = []
    discover_files(tmp_path, follow_symlinks=True, on_error=errors.append)
    assert len(errors) == 1
    assert errors[0].filename == str(child)


def test_named_pipe_target_is_not_reported_clean(tmp_path, capsys):
    import os

    import pytest

    from vigilo.cli import main
    from vigilo.discovery import discover_files

    if not hasattr(os, "mkfifo"):
        pytest.skip("named pipes unavailable")
    pipe = tmp_path / "special.py"
    os.mkfifo(pipe)
    with pytest.raises(ValueError, match="regular file or directory"):
        discover_files(pipe)
    assert main(["scan", str(pipe), "--format", "json"]) == 2
    assert "regular file or directory" in capsys.readouterr().err


def test_overlapping_target_aliases_are_deduplicated(tmp_path, monkeypatch):
    from pathlib import Path

    from vigilo.scanner import ScanConfig, Scanner

    path = tmp_path / "fixture.py"
    path.write_text("undefined_fixture_name\n")
    monkeypatch.chdir(tmp_path)
    scanner = Scanner(ScanConfig(paths=[Path("fixture.py"), path, tmp_path]))
    findings = scanner.scan()
    assert len(findings) == 1
    assert not scanner.incomplete


def test_terminal_metadata_cannot_inject_display_controls():
    from pathlib import Path

    from vigilo.models import DetectorMeta, Finding, Location, ScanError, Severity
    from vigilo.reporter import format_text_report

    marker = "ghp_" + "F" * 36
    meta = DetectorMeta(
        id="FIXTURE\nID", name=f"Fixture {marker}", cwe=None,
        description="", severity=Severity.HIGH, category="fixture\rCategory",
    )
    finding = Finding(
        detector=meta, location=Location(Path("fixture.py"), 1, 0), message="fixture",
        fix_hint="fixture", severity=Severity.HIGH, confidence="high\x1b[2J",
    )
    error = ScanError(Path("fixture.py"), "read\nnoise", "fixture", "rule\x1b[2J")
    report = format_text_report([finding], use_color=False, errors=[error])
    assert marker not in report
    assert "\x1b" not in report
    assert "FIXTURE\nID" not in report
    assert "read\nnoise" not in report
    assert "[REDACTED]" in report


def test_http_url_credentials_and_token_parameters_are_private():
    from vigilo.redaction import redact_text

    raw = (
        "https://fixture-user:fixture-password@example.test/"
        "?accessToken=fixture-private&display=ok#refresh_token=fixture-refresh"
    )
    cleaned = redact_text(raw)
    assert "fixture-user" not in cleaned
    assert "fixture-password" not in cleaned
    assert "fixture-private" not in cleaned
    assert "fixture-refresh" not in cleaned
    assert "display=ok" in cleaned
    assert "example.test/" in cleaned


def test_invalid_category_config_fails_explicitly(tmp_path):
    import pytest

    from vigilo.scanner import ScanConfig, Scanner

    for invalid in ([], ["typo"], ["security", "typo"]):
        with pytest.raises(ValueError, match="categories"):
            Scanner(ScanConfig(paths=[tmp_path], categories=invalid))
    scanner = Scanner(ScanConfig(paths=[tmp_path], categories=["security"]))
    assert scanner.py_detectors


def test_structured_api_result_preserves_findings_and_errors(tmp_path):
    import vigilo

    broken = tmp_path / "broken.py"
    broken.write_text("def incomplete(\n")
    result = vigilo.scan_with_result(broken)
    assert not result.complete
    assert result.errors[0].stage == "parse"
    assert result.findings[0].detector.id == "VIGILO-C01"
    clean = tmp_path / "clean.py"
    clean.write_text("value = 1\n")
    clean_result = vigilo.scan_with_result(clean)
    assert clean_result.complete
    assert clean_result.errors == []
    assert clean_result.findings == vigilo.scan(clean)
