"""Unit tests for Vigilo report formatters (Text & JSON)."""

import json
import unittest
from pathlib import Path

from vigilo.models import DetectorMeta, Finding, Location, ScanError, Severity
from vigilo.reporter import format_json_report, format_report, format_text_report


class TestReporter(unittest.TestCase):
    def test_json_report_redacts_untrusted_metadata(self) -> None:
        marker = "ghp_" + "Z" * 36
        meta = DetectorMeta(
            id=marker, name=marker, cwe=None, description="", severity=Severity.HIGH
        )
        finding = Finding(
            detector=meta,
            location=Location(Path("fixture.py"), 1, 1),
            message="fixture",
            fix_hint="fixture",
            severity=Severity.HIGH,
            confidence=marker,
            category=marker,
            language=marker,
        )
        error = ScanError(Path("fixture.py"), marker, "read failed", marker)
        data = format_json_report([finding], errors=[error])
        self.assertNotIn(marker, data)
        self.assertIn("[REDACTED]", data)

    def setUp(self) -> None:
        self.meta = DetectorMeta(
            id="VIGILO-001",
            name="SQL Injection",
            cwe=89,
            description="SQL Injection",
            severity=Severity.HIGH,
        )
        self.finding = Finding(
            detector=self.meta,
            location=Location(file=Path("app.py"), line=10, col=4),
            message="Possible SQL injection in execute()",
            fix_hint="Use parameterized query",
            severity=Severity.HIGH,
            confidence="high",
            source_line="db.execute(f'SELECT * FROM users WHERE id = {user_id}')",
        )

    def test_text_report_clean(self) -> None:
        report = format_text_report([], use_color=False)
        self.assertIn("No findings recorded for this scan", report)

    def test_text_report_with_finding(self) -> None:
        report = format_text_report([self.finding], use_color=False)
        self.assertIn("app.py:10:4", report)
        self.assertIn("HIGH", report)
        self.assertIn("VIGILO-001 SQL Injection (CWE-89)", report)
        self.assertIn("Fix: Use parameterized query", report)
        self.assertIn("1 vulnerability found (1 high, 0 medium, 0 low)", report)

    def test_text_report_incomplete_does_not_claim_clean_result(self) -> None:
        error = ScanError(Path("fixture.py"), "read", "fixture error")
        report = format_text_report([], use_color=False, errors=[error])
        self.assertIn("1 error encountered", report)
        self.assertNotIn("No findings recorded", report)
        report = format_text_report([], use_color=False, errors=[error, error])
        self.assertIn("2 errors encountered", report)

    def test_text_report_plural_findings(self) -> None:
        report = format_text_report([self.finding, self.finding], use_color=False)
        self.assertIn("2 vulnerabilities found", report)

    def test_json_report(self) -> None:
        report = format_json_report([self.finding])
        data = json.loads(report)

        from vigilo import __version__

        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["summary"]["total"], 1)
        self.assertEqual(data["summary"]["high"], 1)
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["id"], "VIGILO-001")
        self.assertEqual(data["findings"][0]["language"], "python")
        self.assertEqual(data["findings"][0]["location"]["line"], 10)

    def test_format_report_dispatch(self) -> None:
        text_out = format_report([self.finding], output_format="text", use_color=False)
        json_out = format_report([self.finding], output_format="json")

        self.assertIn("app.py:10:4", text_out)
        self.assertTrue(json_out.startswith("{"))

    def test_format_report_rejects_unknown_formats(self) -> None:
        for output_format in ("", "yaml", "josn"):
            with self.subTest(output_format=output_format):
                with self.assertRaisesRegex(ValueError, "Unsupported report format"):
                    format_report([], output_format=output_format)

    def test_format_report_preserves_case_insensitive_dispatch(self) -> None:
        self.assertEqual(format_report([], "JSON"), format_json_report([]))
        self.assertEqual(
            format_report([], "TEXT", use_color=False),
            format_text_report([], use_color=False),
        )

    def test_terminal_escape_injection_sanitized(self) -> None:
        malicious_finding = Finding(
            detector=self.meta,
            location=Location(file=Path("\033[2J\033[Hevil.py"), line=1, col=1),
            message="Error \033[31;1mINJECTION\033[0m",
            fix_hint="Fix \033]0;Title\007",
            severity=Severity.HIGH,
            confidence="high",
            source_line="eval('\033[2Jmalicious\033[0m')",
        )
        report = format_text_report([malicious_finding], use_color=False)
        self.assertNotIn("\033[2J", report)
        self.assertNotIn("\033[H", report)
        self.assertNotIn("\033]0;", report)
        self.assertIn("evil.py:1:1", report)
        self.assertIn("Error INJECTION", report)
        self.assertIn("eval('malicious')", report)

    def test_json_report_special_characters_encoded(self) -> None:
        tricky_finding = Finding(
            detector=self.meta,
            location=Location(file=Path('quote"file\\name\n.py'), line=1, col=1),
            message='Message with "quotes" and \\backslashes\\ and \ttabs',
            fix_hint="Fix hint with 'single' and \"double\" quotes",
            severity=Severity.HIGH,
            confidence="high",
            source_line='x = "some\\"string\\n"',
        )
        report_json = format_json_report([tricky_finding])
        data = json.loads(report_json)
        self.assertEqual(data["findings"][0]["location"]["file"], 'quote"file\\name\n.py')
        self.assertIn("quotes", data["findings"][0]["message"])

    def test_long_snippet_truncation_text_and_json(self) -> None:
        # Create a 30,000-character single line
        huge_line = "eval(" + "nested(" * 3000 + "payload" + ")" * 3000 + ")"
        long_finding = Finding(
            detector=self.meta,
            location=Location(file=Path("huge.py"), line=1, col=1),
            message="Code Injection",
            fix_hint="Avoid dynamic code",
            severity=Severity.HIGH,
            confidence="high",
            source_line=huge_line,
        )

        # 1. Text report should truncate and not contain the full 30KB line
        text_report = format_text_report([long_finding], use_color=False)
        self.assertIn("... [truncated, ", text_report)
        self.assertNotIn(huge_line, text_report)
        self.assertLess(len(text_report), 2000)

    def test_reporter_string_formatting_and_spacing(self) -> None:
        # 1. JS Security Finding (asserts space between rule ID and name)
        js_finding = Finding(
            detector=DetectorMeta(
                id="VIGILO-JS-002",
                name="Code Injection",
                cwe=94,
                description="Code injection",
                severity=Severity.HIGH,
                category="security",
                language="javascript",
            ),
            location=Location(file=Path("app.js"), line=5, col=10),
            message="Dynamic eval execution",
            fix_hint="Avoid dynamic code",
            severity=Severity.HIGH,
            confidence="high",
            source_line="eval(user_code)",
            category="security",
            language="javascript",
        )

        # 2. Correctness Undefined Name (asserts space between [CORRECTNESS] and rule ID)
        c02_finding = Finding(
            detector=DetectorMeta(
                id="VIGILO-C02",
                name="Undefined Name Usage",
                cwe=None,
                description="Undefined name",
                severity=Severity.MEDIUM,
                category="correctness",
                language="python",
            ),
            location=Location(file=Path("app.py"), line=1, col=1),
            message="Undefined name `PRint`",
            fix_hint="Fix typo",
            severity=Severity.MEDIUM,
            confidence="high",
            source_line='PRint("Hello")',
            category="correctness",
            language="python",
        )

        # 3. Correctness Unused Code (asserts standardized "Unused Import / Variable")
        c03_finding = Finding(
            detector=DetectorMeta(
                id="VIGILO-C03",
                name="Unused Import / Variable",
                cwe=None,
                description="Unused import",
                severity=Severity.LOW,
                category="correctness",
                language="python",
            ),
            location=Location(file=Path("app.py"), line=2, col=1),
            message="Imported name `math` is never used.",
            fix_hint="Remove unused import",
            severity=Severity.LOW,
            confidence="high",
            source_line="import math",
            category="correctness",
            language="python",
        )

        report = format_text_report([js_finding, c02_finding, c03_finding], use_color=False)

        # Exact substring assertions
        self.assertIn("VIGILO-JS-002 Code Injection", report)
        self.assertNotIn("VIGILO-JS-002Code Injection", report)

        self.assertIn("[CORRECTNESS] VIGILO-C02", report)
        self.assertNotIn("[CORRECTNESS]VIGILO-C02", report)

        self.assertIn("[CORRECTNESS] VIGILO-C03 Unused Import / Variable", report)
        self.assertNotIn("Unused Import/ Variable", report)

    def test_redaction_text_json_and_cross_rule(self) -> None:
        import tempfile

        from vigilo.scanner import ScanConfig, Scanner

        fake_aws = "AKIAIOSFODNN7EXAMPLE"
        fake_pass = "Sup3rS3cret!PassValue"
        fake_db_url = "postgres://admin:db_secret_pw@db.internal:5432/appdb"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "app.py").write_text(
                f'aws_id = "{fake_aws}"\n'
                f'db_password = "{fake_pass}"\n'
                f'def run(x):\n    eval(f"{fake_aws} {{x}}")\n'
            )
            (tmp / ".env").write_text(f"DATABASE_URL={fake_db_url}\n")
            (tmp / "cfg.ts").write_text(f'const apiSecret = "{fake_pass}";\n')

            findings = Scanner(ScanConfig(paths=[tmp])).scan()
            text_out = format_text_report(findings, use_color=False)
            json_out = format_json_report(findings)
            parsed = json.loads(json_out)

            # No raw credentials in API findings, text report, or JSON report
            for secret in (fake_aws, fake_pass, "admin:db_secret_pw"):
                self.assertNotIn(secret, text_out)
                self.assertNotIn(secret, json_out)
                for f in findings:
                    self.assertNotIn(secret, f.source_line)
                    self.assertNotIn(secret, f.message)
                    self.assertNotIn(secret, f.fix_hint)

            # Useful locations and rule IDs preserved
            self.assertIn("[REDACTED]", text_out)
            self.assertIn("app.py", text_out)
            self.assertIn(".env", text_out)
            self.assertIn("DATABASE_URL=[REDACTED]", text_out)
            self.assertIn("cfg.ts", text_out)
            self.assertGreaterEqual(parsed["summary"]["total"], 4)

    def test_redaction_preserves_non_secret_snippets(self) -> None:
        safe = Finding(
            detector=self.meta,
            location=Location(file=Path("safe.py"), line=2, col=0),
            message="Possible SQL injection in execute()",
            fix_hint="Use parameterized queries",
            severity=Severity.HIGH,
            confidence="high",
            source_line='api_key = os.environ.get("API_KEY")',
        )
        text_out = format_text_report([safe], use_color=False)
        self.assertIn('api_key = os.environ.get("API_KEY")', text_out)
        self.assertNotIn("[REDACTED]", text_out)


if __name__ == "__main__":
    unittest.main()
