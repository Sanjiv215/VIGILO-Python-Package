"""Detector for Code Injection vulnerabilities (CWE-94 / VIGILO-003)."""

from __future__ import annotations

import ast
from pathlib import Path

from vigilo.detectors.base import BaseDetector, resolve_call_symbols
from vigilo.flow import FlowAnalyzer
from vigilo.models import DetectorMeta, Finding, Severity

CODE_EXEC_FUNCTIONS = {"eval", "exec", "compile"}


class CodeInjectionDetector(BaseDetector):
    """Detects dangerous evaluation or execution of dynamically constructed code."""

    meta = DetectorMeta(
        id="VIGILO-003",
        name="Code Injection",
        cwe=94,
        description="Detects dynamic expressions passed to eval(), exec(), or compile()",
        severity=Severity.HIGH,
    )

    def run(self, tree: ast.Module, file_path: Path, source: str) -> list[Finding]:
        findings: list[Finding] = []
        parent_map = self.build_parent_map(tree)
        resolver = resolve_call_symbols(tree)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue

            resolved = resolver.call_targets.get(node)
            bindings = resolver.node_bindings.get(node, {})
            func_name: str | None = None

            if resolved and resolved.startswith("builtins."):
                cand = resolved.split(".", 1)[1]
                if cand in CODE_EXEC_FUNCTIONS:
                    func_name = cand
            elif isinstance(node.func, ast.Name) and node.func.id in CODE_EXEC_FUNCTIONS:
                if not resolver.is_bound(node.func.id, bindings):
                    func_name = node.func.id
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if (
                    node.func.value.id == "builtins"
                    and node.func.attr in CODE_EXEC_FUNCTIONS
                    and not resolver.is_bound("builtins", bindings)
                ):
                    func_name = node.func.attr

            if func_name in CODE_EXEC_FUNCTIONS and node.args:
                code_arg = node.args[0]
                scope = self.get_enclosing_function(node, parent_map) or tree

                if FlowAnalyzer.is_dynamic(code_arg, scope):
                    msg = f"Possible code injection: dynamic expression passed to `{func_name}()`."
                    hint = (
                        "Avoid executing arbitrary code. Use `ast.literal_eval()` for safely "
                        "parsing literals, or use `json.loads()` for structured data."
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
