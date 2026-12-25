"""Tests for JavaScript, TypeScript, and React security detectors."""

from pathlib import Path

from vigilo.detectors.js.base import BaseJSDetector
from vigilo.detectors.js.code_injection import JSCodeInjectionDetector
from vigilo.detectors.js.command_injection import JSCommandInjectionDetector
from vigilo.detectors.js.hardcoded_secrets import JSHardcodedSecretsDetector
from vigilo.detectors.js.prototype_pollution import JSPrototypePollutionDetector
from vigilo.detectors.js.xss import JSXSSDetector
from vigilo.models import Finding
from vigilo.parsers.js_parser import parse_js_ts
from vigilo.scanner import ScanConfig, Scanner

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
JS_VULN_DIR = FIXTURES_DIR / "js_vulnerable"
JS_CLEAN_DIR = FIXTURES_DIR / "js_clean"


def _run_js_detector(detector_cls: type[BaseJSDetector], file_path: Path) -> list[Finding]:
    source_bytes = file_path.read_bytes()
    tree, source_str, raw_bytes, err = parse_js_ts(source_bytes, file_path)
    assert tree is not None, f"Parse failed for {file_path}: {err}"
    detector = detector_cls()
    return detector.run(tree, file_path, source_str, raw_bytes)


class TestJSXSSDetector:
    def test_react_tsx_and_dom_xss(self) -> None:
        file_path = JS_VULN_DIR / "xss_react.tsx"
        findings = _run_js_detector(JSXSSDetector, file_path)
        assert len(findings) >= 2

        rule_ids = {f.detector.id for f in findings}
        assert "VIGILO-JS-001" in rule_ids

        # Check languages and messages
        for f in findings:
            assert f.language == "typescript"
            assert f.detector.cwe == 79
            assert (
                "XSS" in f.message
                or "dangerouslySetInnerHTML" in f.message
                or "innerHTML" in f.message
            )

    def test_clean_react_tsx_no_findings(self) -> None:
        file_path = JS_CLEAN_DIR / "safe_react.tsx"
        findings = _run_js_detector(JSXSSDetector, file_path)
        assert len(findings) == 0


class TestJSCodeInjectionDetector:
    def test_eval_and_function_constructors(self) -> None:
        file_path = JS_VULN_DIR / "code_injection.js"
        findings = _run_js_detector(JSCodeInjectionDetector, file_path)
        assert len(findings) >= 3

        for f in findings:
            assert f.detector.id == "VIGILO-JS-002"
            assert f.detector.cwe == 94
            assert f.language == "javascript"

    def test_clean_eval_and_timers(self) -> None:
        file_path = JS_CLEAN_DIR / "safe_eval_timers.js"
        findings = _run_js_detector(JSCodeInjectionDetector, file_path)
        assert len(findings) == 0


class TestJSCommandInjectionDetector:
    def test_node_child_process_exec(self) -> None:
        file_path = JS_VULN_DIR / "command_injection.ts"
        findings = _run_js_detector(JSCommandInjectionDetector, file_path)
        assert len(findings) >= 3

        for f in findings:
            assert f.detector.id == "VIGILO-JS-003"
            assert f.detector.cwe == 78
            assert f.language == "typescript"

    def test_clean_node_commands(self) -> None:
        file_path = JS_CLEAN_DIR / "safe_command.ts"
        findings = _run_js_detector(JSCommandInjectionDetector, file_path)
        assert len(findings) == 0


class TestJSPrototypePollutionDetector:
    def test_proto_and_constructor_assignments(self) -> None:
        file_path = JS_VULN_DIR / "prototype_pollution.js"
        findings = _run_js_detector(JSPrototypePollutionDetector, file_path)
        assert len(findings) >= 2

        for f in findings:
            assert f.detector.id == "VIGILO-JS-004"
            assert f.detector.cwe == 1321
            assert f.language == "javascript"

    def test_clean_object_manipulation(self) -> None:
        file_path = JS_CLEAN_DIR / "safe_objects.js"
        findings = _run_js_detector(JSPrototypePollutionDetector, file_path)
        assert len(findings) == 0


class TestJSHardcodedSecretsDetector:
    def test_tokens_and_connection_strings(self) -> None:
        file_path = JS_VULN_DIR / "hardcoded_secrets.ts"
        findings = _run_js_detector(JSHardcodedSecretsDetector, file_path)
        assert len(findings) >= 4

        for f in findings:
            assert f.detector.id == "VIGILO-JS-005"
            assert f.detector.cwe == 798
            assert f.language == "typescript"

    def test_clean_env_secrets(self) -> None:
        file_path = JS_CLEAN_DIR / "safe_secrets.ts"
        findings = _run_js_detector(JSHardcodedSecretsDetector, file_path)
        assert len(findings) == 0

    def test_generalized_api_keys_and_prefixed_names(self, tmp_path: Path) -> None:
        test_file = tmp_path / "keys.js"
        test_file.write_text(
            """
export const SYNC_SERVICE_API_KEY = "sk_test_51MxzT2vK8qL1wM9p0X4yZ7aB2cD5eF8gH1iJ3kL5mN7oP9qR";
const openai = "sk-1234567890abcdef1234567890abcdef";
const sendgrid = "SG.1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef12";
const my_custom_secret = "super_unpredictable_secret_val_123";
"""
        )
        findings = _run_js_detector(JSHardcodedSecretsDetector, test_file)
        assert len(findings) == 4
        assert all(f.detector.id == "VIGILO-JS-005" for f in findings)

    def test_attribute_assignment_secrets(self, tmp_path: Path) -> None:
        test_file = tmp_path / "attrs.ts"
        test_file.write_text(
            """
class Client {
  constructor() {
    this.apiKey = "attr_secret_value_998877";
    config.db_password = "attr_password_value_6655";
    this.appName = "safe_application_name";
  }
}
"""
        )
        findings = _run_js_detector(JSHardcodedSecretsDetector, test_file)
        assert len(findings) == 2
        assert all(f.detector.id == "VIGILO-JS-005" for f in findings)
        assert all("attr_secret_value_998877" not in f.source_line for f in findings)
        assert all("attr_password_value_6655" not in f.source_line for f in findings)

    def test_constant_string_concat_secrets(self, tmp_path: Path) -> None:
        test_file = tmp_path / "concat.js"
        test_file.write_text(
            """
const awsKey = "AKIA" + "IOSFODNN7EXAMPLE";
const apiSecret = "sup" + "er_sec" + "ret_12345";
const dynKey = "AKIA" + getEnv();
"""
        )
        findings = _run_js_detector(JSHardcodedSecretsDetector, test_file)
        assert len(findings) == 2
        assert all(f.detector.id == "VIGILO-JS-005" for f in findings)
        assert all("IOSFODNN7EXAMPLE" not in f.source_line for f in findings)
        assert all("er_sec" not in f.source_line for f in findings)

    def test_pkcs8_private_key_header(self, tmp_path: Path) -> None:
        test_file = tmp_path / "pem.ts"
        test_file.write_text(
            'const priv = "-----BEGIN PRIVATE KEY-----";\n'
            'const pub = "-----BEGIN PUBLIC KEY-----";\n'
            'const cert = "-----BEGIN CERTIFICATE-----";\n'
        )
        findings = _run_js_detector(JSHardcodedSecretsDetector, test_file)
        assert len(findings) == 1
        assert findings[0].detector.id == "VIGILO-JS-005"


class TestJSScannerIntegration:
    def test_scan_full_js_vulnerable_fixtures(self) -> None:
        scanner = Scanner(ScanConfig(paths=[JS_VULN_DIR]))
        findings = scanner.scan()
        assert len(findings) >= 14

        detector_ids = {f.detector.id for f in findings}
        expected_ids = {
            "VIGILO-JS-001",
            "VIGILO-JS-002",
            "VIGILO-JS-003",
            "VIGILO-JS-004",
            "VIGILO-JS-005",
        }
        assert expected_ids.issubset(detector_ids)

    def test_scan_full_js_clean_fixtures_zero_false_positives(self) -> None:
        scanner = Scanner(ScanConfig(paths=[JS_CLEAN_DIR]))
        findings = scanner.scan()
        assert len(findings) == 0, f"Unexpected false positives: {[f.message for f in findings]}"

    def test_malformed_js_ts_surfaces_syntax_error_not_silently_skipped(self) -> None:
        malformed_ts = FIXTURES_DIR / "diagnostics" / "js_syntax_malformed.ts"
        unclosed_tsx = FIXTURES_DIR / "diagnostics" / "jsx_syntax_unclosed.tsx"

        scanner = Scanner(ScanConfig(paths=[malformed_ts, unclosed_tsx]))
        findings = scanner.scan()

        # Both malformed files must produce visible findings
        assert len(findings) == 2
        for f in findings:
            assert f.detector.id == "VIGILO-C01"
            assert f.category == "correctness"
            assert "Syntax error" in f.message
            assert f.language == "typescript"
            assert f.location.line >= 1

    def test_jsx_parse_error_nodes_no_crash_and_accurate_line(self, tmp_path: Path) -> None:
        import gc

        # 1. Valid JSX with bare ampersand must NOT be flagged as syntax error
        jsx_file = tmp_path / "Component.jsx"
        jsx_file.write_text(
            "import React from 'react';\n"
            "export function Component() {\n"
            "  return (\n"
            "    <div>\n"
            "      <h1>Terms & Notes</h1>\n"
            "    </div>\n"
            "  );\n"
            "}\n",
            encoding="utf-8",
        )
        scanner = Scanner(ScanConfig(paths=[jsx_file]))
        findings = scanner.scan()
        assert len(findings) == 0, "Valid JSX with bare ampersands should not trigger syntax errors"
        gc.collect()

        # 2. Genuine malformed JSX must report syntax error without crash or memory corruption
        broken_file = tmp_path / "Broken.jsx"
        broken_file.write_text(
            "import React from 'react';\n"
            "export function Broken() {\n"
            "  return (\n"
            "    <div>\n"
            "      <h1>Terms & Notes\n"
            "    </div>\n"
            "  );\n"
            "}\n",
            encoding="utf-8",
        )
        broken_scanner = Scanner(ScanConfig(paths=[broken_file]))
        broken_findings = broken_scanner.scan()
        assert len(broken_findings) == 1
        assert broken_findings[0].detector.id == "VIGILO-C01"
        assert broken_findings[0].location.line >= 1
        gc.collect()


def test_parser_rejects_unencodable_unicode_input() -> None:
    malformed = "let value = '" + chr(0xD800) + "';"
    tree, text, raw, error = parse_js_ts(malformed, Path("fixture.js"))
    assert tree is None
    assert text == ""
    assert raw == b""
    assert error == "Invalid UTF-8 source encoding"
