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
