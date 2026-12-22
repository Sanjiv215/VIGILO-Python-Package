"""Unit tests for Unsafe Deserialization detector (VIGILO-004 / CWE-502)."""

import ast
import unittest
from pathlib import Path

from vigilo.detectors.unsafe_deserialization import UnsafeDeserializationDetector
from vigilo.models import Finding


class TestUnsafeDeserializationDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = UnsafeDeserializationDetector()

    def _scan(self, code: str) -> list[Finding]:
        tree = ast.parse(code)
        return self.detector.run(tree, Path("test.py"), code)

    def test_pickle_loads_dynamic_flagged(self) -> None:
        code = """
import pickle

def load_payload(data):
    return pickle.loads(data)
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].detector.id, "VIGILO-004")

    def test_yaml_load_unsafe_flagged(self) -> None:
        code = """
import yaml

def parse_config(raw_yaml):
    return yaml.load(raw_yaml)
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].detector.id, "VIGILO-004")

    def test_yaml_safe_load_not_flagged(self) -> None:
        code = """
import yaml
from yaml import SafeLoader

def parse_config(raw_yaml):
    cfg1 = yaml.safe_load(raw_yaml)
    cfg2 = yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    cfg3 = yaml.load(raw_yaml, Loader=SafeLoader)
    return cfg1, cfg2, cfg3
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 0)

    def test_pickle_constant_not_flagged(self) -> None:
        code = """
import pickle

def load_static():
    return pickle.loads(b"cos\\nsystem\\n(S'ls'\\ntR.")
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 0)

    def test_aliases_and_shadowing(self) -> None:
        vuln_code = """
import pickle as pkl
from pickle import loads as p_loads
import yaml as y
from yaml import load as y_load

def f(data):
    pkl.loads(data)
    p_loads(data)
    y.load(data)
    y_load(data)
"""
        findings = self._scan(vuln_code)
        self.assertEqual(len(findings), 4)

        safe_alias_code = """
import yaml as y
from yaml import SafeLoader as SL

def f(raw):
    return y.load(raw, Loader=SL)
"""
        self.assertEqual(len(self._scan(safe_alias_code)), 0)

        shadowed_code = """
import pickle as pkl
from mylib import loads, load

def f(data):
    loads(data)
    load(data)
    pkl = object()
    pkl.loads(data)

def g(yaml, raw):
    yaml.load(raw)
"""
        self.assertEqual(len(self._scan(shadowed_code)), 0)

    def test_pyyaml_unsafe_api_variants(self) -> None:
        vuln_code = """
import yaml
from yaml import unsafe_load, unsafe_load_all, load_all

def f(raw):
    yaml.unsafe_load(raw)
    yaml.unsafe_load_all(raw)
    unsafe_load(raw)
    unsafe_load_all(raw)
    yaml.load_all(raw)
    load_all(raw, Loader=yaml.UnsafeLoader)
    yaml.load(stream=raw, Loader=yaml.FullLoader)
"""
        self.assertEqual(len(self._scan(vuln_code)), 7)

        safe_code = """
import yaml

def f(raw):
    yaml.safe_load(raw)
    yaml.safe_load_all(raw)
    yaml.load(raw, Loader=yaml.SafeLoader)
    yaml.load_all(raw, Loader=yaml.CSafeLoader)
    yaml.load(raw, Loader=yaml.BaseLoader)
"""
        self.assertEqual(len(self._scan(safe_code)), 0)


if __name__ == "__main__":
    unittest.main()
