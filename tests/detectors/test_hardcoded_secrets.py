"""Unit tests for Python HardcodedSecretsDetector (VIGILO-006 / CWE-798)."""

import ast
import unittest
from pathlib import Path

from vigilo.detectors.hardcoded_secrets import HardcodedSecretsDetector
from vigilo.models import Finding


class TestHardcodedSecretsDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = HardcodedSecretsDetector()

    def _scan(self, code: str) -> list[Finding]:
        tree = ast.parse(code)
        return self.detector.run(tree, Path("test.py"), code)

    def test_aws_key_and_stripe_secret_patterns(self) -> None:
        code = """
aws_id = "AKIAIOSFODNN7EXAMPLE"
stripe_key = "sk_test_51MxzT2vK8qL1wM9p0X4yZ7aB2cD5eF8gH1iJ3kL5mN7oP9qR"
openai_key = "sk-1234567890abcdef1234567890abcdef"
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.detector.id == "VIGILO-006" for f in findings))
        self.assertTrue(all(f.detector.cwe == 798 for f in findings))

    def test_sensitive_name_heuristics(self) -> None:
        code = """
SECRET_TOKEN = "custom_secret_value_123456"
db_password: str = "P@ssw0rd!VerySecure99"
config = {"auth_token": "bearer_custom_token_abc123"}
connect(client_secret="app_secret_value_456")
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 4)
        self.assertTrue(all(f.detector.id == "VIGILO-006" for f in findings))

    def test_false_positive_elimination(self) -> None:
        code = """
import os

api_key = os.environ.get("API_KEY")
db_pass = os.getenv("DB_PASSWORD")
dummy_token = "placeholder"
sample_secret = "your-api-key-here"
url_token = "https://auth.example.com/token"
short = "abc"
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 0)

    def test_sensitive_attribute_assignments(self) -> None:
        code = """
class Config:
    def __init__(self):
        self.api_key = "real_secret_value_987654"
        self.db_password: str = "SuperSecretAttrPass!9"
        self.app_name = "my_cool_application"
settings.SECRET_TOKEN = "token_attr_value_abcdef12"
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.detector.id == "VIGILO-006" for f in findings))
        # Ensure values are redacted in source_line
        for f in findings:
            self.assertNotIn("real_secret_value_987654", f.source_line)
            self.assertNotIn("SuperSecretAttrPass!9", f.source_line)
            self.assertNotIn("token_attr_value_abcdef12", f.source_line)

    def test_bounded_constant_string_concatenation(self) -> None:
        code = """
aws_id = "AKIA" + "IOSFODNN7EXAMPLE"
api_secret = "sup" + "er_sec" + "ret_12345"
send("AKIA" + "IOSFODNN7EXAMPLE")
dynamic_key = "prefix_" + get_env_value()
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.detector.id == "VIGILO-006" for f in findings))
        # Redacted in output
        for f in findings:
            self.assertNotIn("IOSFODNN7EXAMPLE", f.source_line)
            self.assertNotIn("er_sec", f.source_line)

        # Deep concat beyond bound must safely return None without crashing
        deep_expr = " + ".join(['"a"'] * 40)
        deep_code = f"api_key = {deep_expr}\n"
        self.assertEqual(len(self._scan(deep_code)), 0)

    def test_pkcs8_private_key_headers_and_public_negatives(self) -> None:
        vuln_code = """
k1 = "-----BEGIN PRIVATE KEY-----"
k2 = "-----BEGIN ENCRYPTED PRIVATE KEY-----"
k3 = "-----BEGIN RSA PRIVATE KEY-----"
"""
        findings = self._scan(vuln_code)
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.detector.id == "VIGILO-006" for f in findings))

        safe_code = """
p1 = "-----BEGIN PUBLIC KEY-----"
p2 = "-----BEGIN RSA PUBLIC KEY-----"
p3 = "-----BEGIN CERTIFICATE-----"
p4 = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
"""
        self.assertEqual(len(self._scan(safe_code)), 0)

    def test_multiple_secrets_same_line_preserved(self) -> None:
        code = (
            'cfg = {"api_key": "first_secret_1234", "db_password": "second_secret_5678"}\n'
            'pair = "AKIAIOSFODNN7EXAMPLE sk-1234567890abcdef1234567890abcdef"\n'
            'a = "AKIAIOSFODNN7EXAMPLE"; b = "sk-abcdef1234567890abcdef1234567890"\n'
        )
        findings = self._scan(code)
        self.assertEqual(len(findings), 6)
        cols = {(f.location.line, f.location.col) for f in findings}
        self.assertEqual(len(cols), 6)

    def test_precise_placeholder_suppression(self) -> None:
        # Credential-like values with placeholder-ish prefixes MUST still be flagged
        vuln_code = """
password = "test_9f8a7b6c5d4e3f2a1b0c"
api_key = "demo_K8xP2qL9mN4wR7vT1zB5"
auth_token = "example-live-88f9a1b2c3d4e5"
client_secret = "fake_9a8b7c6d5e4f3a2b1c0d"
db_password = "mock1234!RealAdminPass"
access_token = "your9X7kL2mP4qR8tV1w"
"""
        self.assertEqual(len(self._scan(vuln_code)), 6)

        # Genuine placeholders MUST remain suppressed
        safe_code = """
api_key = "placeholder"
auth_token = "your-api-key-here"
db_password = "test_password"
client_secret = "demo_secret"
access_token = "mock_token"
secret = "changeme"
"""
        self.assertEqual(len(self._scan(safe_code)), 0)


if __name__ == "__main__":
    unittest.main()
