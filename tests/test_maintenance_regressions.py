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
