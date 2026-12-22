"""Unit tests for OS Command Injection detector (VIGILO-002 / CWE-78)."""

import ast
import unittest
from pathlib import Path

from vigilo.detectors.command_injection import CommandInjectionDetector
from vigilo.models import Finding


class TestCommandInjectionDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = CommandInjectionDetector()

    def _scan(self, code: str) -> list[Finding]:
        tree = ast.parse(code)
        return self.detector.run(tree, Path("test.py"), code)

    def test_os_system_dynamic_flagged(self) -> None:
        code = """
import os

def ping(host):
    os.system(f"ping -c 1 {host}")
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].detector.id, "VIGILO-002")

    def test_os_popen_dynamic_flagged(self) -> None:
        code = """
import os

def run_cmd(user_cmd):
    os.popen(user_cmd)
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 1)

    def test_subprocess_shell_true_dynamic_flagged(self) -> None:
        code = """
import subprocess

def run_script(script_name):
    subprocess.run(f"python {script_name}", shell=True)
    subprocess.Popen("cat " + script_name, shell=True)
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 2)

    def test_subprocess_shell_false_safe_list_not_flagged(self) -> None:
        code = """
import subprocess

def ping(host):
    subprocess.run(["ping", "-c", "1", host], shell=False)
    subprocess.run(["ls", "-la"])
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 0)

    def test_os_system_constant_not_flagged(self) -> None:
        code = """
import os

def clear_screen():
    os.system("clear")
    cmd = "cls"
    os.system(cmd)
"""
        findings = self._scan(code)
        self.assertEqual(len(findings), 0)

    def test_aliases_and_shadowing(self) -> None:
        vuln_code = """
import os as operating_sys
import subprocess as sp
from os import system as run_sys
from subprocess import run as sp_run

def f(cmd):
    operating_sys.system(cmd)
    run_sys(cmd)
    sp.run(cmd, shell=True)
    sp_run(cmd, shell=True)
"""
        findings = self._scan(vuln_code)
        self.assertEqual(len(findings), 4)

        shadowed_code = """
import subprocess as sp
from mylib import run

def call(cmd, shell=False):
    return cmd

def f(cmd):
    run(cmd, shell=True)
    call(cmd, shell=True)
    sp = object()
    sp.run(cmd, shell=True)

def g(os, cmd):
    os.system(cmd)
"""
        self.assertEqual(len(self._scan(shadowed_code)), 0)

    def test_keyword_specified_commands(self) -> None:
        vuln_code = """
import os
import subprocess

def f(cmd):
    subprocess.run(args=cmd, shell=True)
    subprocess.Popen(args=f"cat {cmd}", shell=True)
    subprocess.check_output(args=cmd, shell=True)
    os.system(command=cmd)
    os.popen(cmd=cmd)
"""
        self.assertEqual(len(self._scan(vuln_code)), 5)

        safe_code = """
import os
import subprocess

def f(arg):
    subprocess.run(args=["echo", arg], shell=False)
    subprocess.run(args="ls -la", shell=True)
    os.system(command="clear")
"""
        self.assertEqual(len(self._scan(safe_code)), 0)


if __name__ == "__main__":
    unittest.main()
