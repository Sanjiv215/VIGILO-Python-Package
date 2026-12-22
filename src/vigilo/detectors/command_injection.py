"""Detector for OS Command Injection vulnerabilities (CWE-78 / VIGILO-002)."""

from __future__ import annotations

import ast
from pathlib import Path

from vigilo.detectors.base import BaseDetector, resolve_call_symbols
from vigilo.flow import FlowAnalyzer
from vigilo.models import DetectorMeta, Finding, Severity

SUBPROCESS_METHODS = {
    "run",
    "Popen",
    "call",
    "check_call",
    "check_output",
}
OS_CMD_METHODS = {"system", "popen"}


class CommandInjectionDetector(BaseDetector):
    """Detects dangerous OS command executions with dynamic or unsanitized input."""

    meta = DetectorMeta(
        id="VIGILO-002",
        name="OS Command Injection",
        cwe=78,
        description="Detects dynamic shell commands passed to execution functions",
        severity=Severity.HIGH,
    )

    def _get_command_arg(self, node: ast.Call, keyword_names: tuple[str, ...]) -> ast.expr | None:
        if node.args:
            return node.args[0]
        for kw in node.keywords:
            if kw.arg in keyword_names:
                return kw.value
        return None

    def _has_shell_true(self, node: ast.Call) -> bool:
        """Check if shell=True is present in keyword arguments."""
        for kw in node.keywords:
            if kw.arg == "shell":
                val = FlowAnalyzer.get_constant_value(kw.value)
                return bool(val is True)
        return False

    def run(self, tree: ast.Module, file_path: Path, source: str) -> list[Finding]:
        findings: list[Finding] = []
        parent_map = self.build_parent_map(tree)
        resolver = resolve_call_symbols(tree)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            scope = self.get_enclosing_function(node, parent_map) or tree
            resolved = resolver.call_targets.get(node)
            bindings = resolver.node_bindings.get(node, {})

            # Check os.system(...) and os.popen(...) (including aliases)
            os_method: str | None = None
            if resolved in ("os.system", "os.popen"):
                os_method = resolved.split(".", 1)[1]
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if (
                    node.func.value.id == "os"
                    and node.func.attr in OS_CMD_METHODS
                    and not resolver.is_bound("os", bindings)
                ):
                    os_method = node.func.attr

            if os_method is not None:
                kw_names = ("command",) if os_method == "system" else ("cmd",)
                cmd_arg = self._get_command_arg(node, kw_names)
                if cmd_arg is not None and FlowAnalyzer.is_dynamic(cmd_arg, scope):
                    msg = f"Possible OS command injection: dynamic command in `os.{os_method}()`."
                    hint = (
                        "Use `subprocess.run([...], shell=False)` with an argument list "
                        "instead of invoking shell commands."
                    )
                    findings.append(
                        self.create_finding(
                            node=node,
                            file_path=file_path,
                            source=source,
                            message=msg,
                            fix_hint=hint,
                            severity=self.meta.severity,
                            confidence="high",
                        )
                    )
                    continue

            # Check subprocess methods with shell=True and dynamic input (including aliases)
            sub_method: str | None = None
            if resolved and resolved.startswith("subprocess."):
                cand = resolved.split(".", 1)[1]
                if cand in SUBPROCESS_METHODS:
                    sub_method = cand
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if (
                    node.func.value.id == "subprocess"
                    and node.func.attr in SUBPROCESS_METHODS
                    and not resolver.is_bound("subprocess", bindings)
                ):
                    sub_method = node.func.attr

            if sub_method is not None:
                cmd_arg = self._get_command_arg(node, ("args",))
                if (
                    cmd_arg is not None
                    and self._has_shell_true(node)
                    and FlowAnalyzer.is_dynamic(cmd_arg, scope)
                ):
                    msg = (
                        f"Possible OS command injection: dynamic command in "
                        f"`subprocess.{sub_method}(shell=True)`."
                    )
                    hint = (
                        "Avoid `shell=True`. Pass a list of command arguments with `shell=False` "
                        "(e.g., subprocess.run(['cmd', arg], shell=False))."
                    )
                    findings.append(
                        self.create_finding(
                            node=node,
                            file_path=file_path,
                            source=source,
                            message=msg,
                            fix_hint=hint,
                            severity=self.meta.severity,
                            confidence="high",
                        )
                    )

        return findings
