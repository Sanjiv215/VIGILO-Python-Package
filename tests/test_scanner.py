"""Unit tests for Vigilo scanner orchestrator."""

import ast
import tempfile
import unittest
from pathlib import Path

from vigilo.detectors.base import BaseDetector
from vigilo.models import DetectorMeta, Finding, Severity
from vigilo.scanner import ScanConfig, Scanner


class DummyDetector(BaseDetector):
    meta = DetectorMeta(
        id="DUMMY-001",
        name="Dummy Detector",
        cwe=100,
        description="Flags dummy calls",
        severity=Severity.HIGH,
    )

    def run(self, tree: ast.Module, file_path: Path, source: str) -> list[Finding]:
        findings = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == "insecure_call":
                    findings.append(
                        self.create_finding(
                            node=node,
                            file_path=file_path,
                            source=source,
                            message="Insecure call found",
                            fix_hint="Do not use insecure_call",
                        )
                    )
        return findings


class TestScanner(unittest.TestCase):
    def test_empty_scan_paths_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "at least one target"):
            Scanner(ScanConfig(paths=[]))

    def test_parse_valid_and_invalid_file(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("x = 1\n")
            tmp_path = Path(tmp.name)

        try:
            tree, source, error = Scanner.parse_file(tmp_path)
            self.assertIsNotNone(tree)
            self.assertIsNone(error)
            self.assertEqual(source, "x = 1\n")
        finally:
            tmp_path.unlink()

        # Syntax error file
        with tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False) as tmp:
            tmp.write("def broken(\n")
            tmp_path = Path(tmp.name)

        try:
            tree, source, error = Scanner.parse_file(tmp_path)
            self.assertIsNone(tree)
            self.assertIsNotNone(error)
            self.assertTrue(isinstance(error, SyntaxError) or "Syntax error" in str(error))
        finally:
            tmp_path.unlink()

    def test_scanner_orchestration_and_sorting(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            f1 = tmp_path / "a.py"
            f1.write_text("insecure_call()\n")

            f2 = tmp_path / "b.py"
            f2.write_text("# safe\nx = 1\n")

            config = ScanConfig(
                paths=[tmp_path],
                detectors=[DummyDetector],
                min_severity=Severity.LOW,
            )
            scanner = Scanner(config)
            findings = scanner.scan()

            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].detector.id, "DUMMY-001")
            self.assertEqual(findings[0].location.line, 1)
            self.assertEqual(findings[0].source_line, "insecure_call()")

    def test_min_severity_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            f1 = tmp_path / "a.py"
            f1.write_text("insecure_call()\n")

            # High finding with min_severity=HIGH -> returned
            config = ScanConfig(
                paths=[tmp_path],
                detectors=[DummyDetector],
                min_severity=Severity.HIGH,
            )
            self.assertEqual(len(Scanner(config).scan()), 1)

    def test_config_and_env_secrets_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stripe_key = "sk_test_51MxzT2vK8qL1wM9p0X4yZ7aB2cD5eF8gH1iJ3kL5mN7oP9qR"
            (tmp / ".env").write_text(f"STRIPE_KEY={stripe_key}\n")
            (tmp / "settings.json").write_text('{"api_secret": "my_super_secret_token_123"}\n')
            (tmp / "config.yaml").write_text("aws_key: AKIAIOSFODNN7EXAMPLE\n")
            (tmp / "package-lock.json").write_text(f'{{"fake": "{stripe_key}"}}\n')

            config = ScanConfig(paths=[tmp], include_correctness=False)
            findings = Scanner(config).scan()

            # Should detect .env, settings.json, config.yaml, but NOT package-lock.json
            self.assertEqual(len(findings), 3)
            files_found = {f.location.file.name for f in findings}
            self.assertEqual(files_found, {".env", "settings.json", "config.yaml"})
            self.assertTrue(all(f.detector.id == "VIGILO-006" for f in findings))

    def test_detector_and_read_errors_surface_as_incomplete(self) -> None:
        from unittest.mock import patch

        from vigilo.cli import main
        from vigilo.reporter import format_json_report, format_text_report

        class FailingDetector(BaseDetector):
            meta = DetectorMeta(
                id="FAIL-001",
                name="Failing Detector",
                cwe=None,
                description="Always raises",
                severity=Severity.LOW,
            )

            def run(self, tree: ast.Module, file_path: Path, source: str) -> list[Finding]:
                raise RuntimeError("boom")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            py_file = tmp / "sample.py"
            py_file.write_text("x = 1\n")

            scanner = Scanner(ScanConfig(paths=[py_file], detectors=[FailingDetector]))
            findings = scanner.scan()
            self.assertEqual(findings, [])
            self.assertTrue(scanner.incomplete)
            self.assertEqual(len(scanner.errors), 1)
            self.assertEqual(scanner.errors[0].stage, "detector")
            self.assertEqual(scanner.errors[0].detector_id, "FAIL-001")

            text_out = format_text_report(findings, use_color=False, errors=scanner.errors)
            self.assertIn("Scan incomplete", text_out)
            self.assertNotIn("No security vulnerabilities or correctness issues found", text_out)

            json_out = format_json_report(findings, errors=scanner.errors)
            import json

            parsed = json.loads(json_out)
            self.assertFalse(parsed["complete"])
            self.assertEqual(parsed["summary"]["errors"], 1)

            # Unreadable JS/TS and config files must surface errors
            js_file = tmp / "a.js"
            js_file.write_text("const a = 1;\n")
            cfg_file = tmp / ".env"
            cfg_file.write_text("FOO=bar\n")

            with patch.object(Path, "read_bytes", side_effect=PermissionError("denied")):
                js_scanner = Scanner(ScanConfig(paths=[js_file]))
                js_scanner.scan()
                self.assertTrue(js_scanner.incomplete)
                self.assertEqual(js_scanner.errors[0].stage, "read")

            with patch.object(Path, "read_text", side_effect=PermissionError("denied")):
                cfg_scanner = Scanner(ScanConfig(paths=[cfg_file]))
                cfg_scanner.scan()
                self.assertTrue(cfg_scanner.incomplete)
                self.assertEqual(cfg_scanner.errors[0].stage, "read")

            # CLI must return exit code 2 on incomplete scan
            import io
            import sys

            out = io.StringIO()
            old_stdout = sys.stdout
            try:
                sys.stdout = out
                with patch("vigilo.scanner.tokenize.open", side_effect=PermissionError("denied")):
                    code = main(["scan", str(py_file), "--no-color"])
            finally:
                sys.stdout = old_stdout
            self.assertEqual(code, 2)
            self.assertIn("Scan incomplete", out.getvalue())

    def test_clean_scan_reports_complete(self) -> None:
        import json

        from vigilo.reporter import format_json_report

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "ok.py").write_text("x = 1\n")
            scanner = Scanner(ScanConfig(paths=[tmp]))
            findings = scanner.scan()
            self.assertFalse(scanner.incomplete)
            self.assertEqual(scanner.errors, [])
            parsed = json.loads(format_json_report(findings, errors=scanner.errors))
            self.assertTrue(parsed["complete"])
            self.assertEqual(parsed["summary"]["errors"], 0)

    def test_compact_json_and_multi_pair_config_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "compact.json").write_text(
                '{"host":"localhost","api_key":"compact_secret_123","nested":{"db_password":"nested_pw_456"}}'
            )
            (tmp / "flow.yaml").write_text(
                '{env: "prod", api_secret: "yaml_flow_sec_111", auth_token: "yaml_flow_tok_222"}\n'
            )
            (tmp / "inline.toml").write_text(
                'auth = { api_key = "toml_sec_11111", client_secret = "toml_sec_22222" }\n'
            )
            (tmp / "multi.env").write_text("API_TOKEN=base64secretvalue==\nHOST=localhost\n")
            (tmp / "safe.json").write_text('{"host":"localhost","name":"my-service"}\n')

            findings = Scanner(ScanConfig(paths=[tmp], include_correctness=False)).scan()
            by_file: dict[str, int] = {}
            for f in findings:
                by_file[f.location.file.name] = by_file.get(f.location.file.name, 0) + 1

            self.assertEqual(by_file.get("compact.json"), 2)
            self.assertEqual(by_file.get("flow.yaml"), 2)
            self.assertEqual(by_file.get("inline.toml"), 2)
            self.assertEqual(by_file.get("multi.env"), 1)
            self.assertNotIn("safe.json", by_file)

    def test_missing_scan_path_raises_file_not_found(self) -> None:
        from vigilo import scan

        missing = "/nonexistent/vigilo/scan/target"
        with self.assertRaises(FileNotFoundError):
            Scanner(ScanConfig(paths=[missing])).scan()
        with self.assertRaises(FileNotFoundError):
            scan(missing)

    def test_explicit_detectors_and_categories_gate_config_scanning(self) -> None:
        from vigilo.detectors.hardcoded_secrets import HardcodedSecretsDetector
        from vigilo.detectors.sql_injection import SQLInjectionDetector

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / ".env").write_text("API_SECRET=super_secret_token_999\n")

            # Explicit detector without HardcodedSecretsDetector must NOT scan config files
            sql_only = Scanner(ScanConfig(paths=[tmp], detectors=[SQLInjectionDetector])).scan()
            self.assertEqual(sql_only, [])

            # Correctness category must NOT scan config files
            corr_only = Scanner(ScanConfig(paths=[tmp], categories=["correctness"])).scan()
            self.assertEqual(corr_only, [])

            # Explicit HardcodedSecretsDetector DOES scan config files
            sec_explicit = Scanner(
                ScanConfig(paths=[tmp], detectors=[HardcodedSecretsDetector])
            ).scan()
            self.assertEqual(len(sec_explicit), 1)
            self.assertEqual(sec_explicit[0].detector.id, "VIGILO-006")


if __name__ == "__main__":
    unittest.main()
