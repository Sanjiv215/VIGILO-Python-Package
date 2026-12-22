"""Detector for hardcoded secrets, keys, and credentials in Python (VIGILO-006 / CWE-798)."""

from __future__ import annotations

import ast
import re
from dataclasses import replace
from pathlib import Path

from vigilo.detectors.base import BaseDetector
from vigilo.models import DetectorMeta, Finding, Severity
from vigilo.redaction import COMMON_SECRET_PATTERNS as COMMON_SECRET_PATTERNS
from vigilo.redaction import redact_value_in_line

SENSITIVE_VARIABLE_NAMES = re.compile(
    r"(?:(?:api|secret|auth|jwt|private|client|db|database|admin|service|access|master|encryption|token|session)[-_]?(?:key|secret|token|password|pass|cred|credential)s?|"
    r"^(?:password|passwd|secret|token|api_?key)$|"
    r".*_(?:key|secret|token|password|credential|apikey)$)",
    re.IGNORECASE,
)

PLACEHOLDER_REGEX = re.compile(
    r"^(?:placeholder|your[-_]?.*|test[-_]?.*|demo[-_]?.*|mock[-_]?.*|fake[-_]?.*|"
    r"sample[-_]?.*|dummy.*|changeme.*|replace[-_]?.*|example.*|none|undefined|null|"
    r"x{3,}|\*{3,}|production|development|staging|localhost|standard|default|"
    r"authorized|unauthorized|true|false|Bearer\s?)$",
    re.IGNORECASE,
)


_MAX_CONCAT_DEPTH = 16
_MAX_CONCAT_LENGTH = 4096


class HardcodedSecretsDetector(BaseDetector):
    """Detects hardcoded API keys, tokens, and credentials in Python source code."""

    meta = DetectorMeta(
        id="VIGILO-006",
        name="Hardcoded Secrets & Credentials",
        cwe=798,
        description="Hardcoded API keys, passwords, private keys, or tokens in source code.",
        severity=Severity.HIGH,
    )

    def _redacted_finding(
        self,
        node: ast.AST,
        file_path: Path,
        source: str,
        val: str,
        message: str,
        fix_hint: str,
    ) -> Finding:
        finding = self.create_finding(
            node=node,
            file_path=file_path,
            source=source,
            message=message,
            fix_hint=fix_hint,
            confidence="high",
        )
        span: tuple[int, int] | None = None
        lineno = getattr(node, "lineno", 0)
        end_lineno = getattr(node, "end_lineno", None)
        col = getattr(node, "col_offset", None)
        end_col = getattr(node, "end_col_offset", None)
        if end_lineno == lineno and col is not None and end_col is not None:
            span = (col, end_col)
        return replace(
            finding,
            source_line=redact_value_in_line(finding.source_line, val, span=span),
        )

    def _check_string_val(
        self,
        val: str,
        node: ast.AST,
        file_path: Path,
        source: str,
        name_hint: str | None = None,
    ) -> Finding | None:
        val = val.strip()
        # 1. Check known high-entropy / signature patterns
        for pattern_name, regex in COMMON_SECRET_PATTERNS:
            if regex.search(val):
                return self._redacted_finding(
                    node=node,
                    file_path=file_path,
                    source=source,
                    val=val,
                    message=f"Hardcoded {pattern_name} detected in source code.",
                    fix_hint=(
                        "Store secrets in environment variables (e.g. os.environ) or "
                        "vault managers."
                    ),
                )

        # 2. Check sensitive variable / key names
        if name_hint and SENSITIVE_VARIABLE_NAMES.match(name_hint):
            prefixes = ("http://", "https://", "/", "./", "../")
            if len(val) >= 8 and not PLACEHOLDER_REGEX.match(val) and not val.startswith(prefixes):
                return self._redacted_finding(
                    node=node,
                    file_path=file_path,
                    source=source,
                    val=val,
                    message=f"Hardcoded secret assigned to sensitive variable '{name_hint}'.",
                    fix_hint=(
                        "Load sensitive credentials dynamically from environment variables "
                        "(e.g. os.getenv) or secret managers."
                    ),
                )

        return None

    @staticmethod
    def _extract_const_str(node: ast.AST, depth: int = 0) -> str | None:
        """Extract bounded compile-time constant string value without executing code."""
        if depth > _MAX_CONCAT_DEPTH:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value if len(node.value) <= _MAX_CONCAT_LENGTH else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = HardcodedSecretsDetector._extract_const_str(node.left, depth + 1)
            if left is None:
                return None
            right = HardcodedSecretsDetector._extract_const_str(node.right, depth + 1)
            if right is None or len(left) + len(right) > _MAX_CONCAT_LENGTH:
                return None
            return left + right
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            total = 0
            for elt in node.values:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    part: str | None = elt.value
                elif isinstance(elt, ast.FormattedValue):
                    part = HardcodedSecretsDetector._extract_const_str(elt.value, depth + 1)
                else:
                    return None
                if part is None or total + len(part) > _MAX_CONCAT_LENGTH:
                    return None
                parts.append(part)
                total += len(part)
            return "".join(parts)
        return None

    @staticmethod
    def _target_name(target: ast.AST) -> str | None:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
        return None

    def run(self, tree: ast.Module, file_path: Path, source: str) -> list[Finding]:
        findings: list[Finding] = []
        reported_lines: set[int] = set()
        parent_map = self.build_parent_map(tree)

        for node in ast.walk(tree):
            # Check variable / attribute assignments: foo = "secret", self.api_key = "a" + "b"
            if isinstance(node, ast.Assign):
                val = self._extract_const_str(node.value)
                if val is not None:
                    var_names = [
                        name for t in node.targets if (name := self._target_name(t)) is not None
                    ]
                    name_hint = var_names[0] if var_names else None
                    finding = self._check_string_val(
                        val, node.value, file_path, source, name_hint=name_hint
                    )
                    if finding and finding.location.line not in reported_lines:
                        reported_lines.add(finding.location.line)
                        findings.append(finding)

            # Check annotated assignments: foo: str = "secret", self.api_key: str = "a" + "b"
            elif isinstance(node, ast.AnnAssign) and node.value:
                val = self._extract_const_str(node.value)
                if val is not None:
                    name_hint = self._target_name(node.target)
                    finding = self._check_string_val(
                        val, node.value, file_path, source, name_hint=name_hint
                    )
                    if finding and finding.location.line not in reported_lines:
                        reported_lines.add(finding.location.line)
                        findings.append(finding)

            # Check dictionary key-value literals: {"api_key": "secret"}
            elif isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values, strict=False):
                    if v is None:
                        continue
                    val = self._extract_const_str(v)
                    if val is not None:
                        name_hint = None
                        if isinstance(k, ast.Constant) and isinstance(k.value, str):
                            name_hint = k.value
                        finding = self._check_string_val(
                            val, v, file_path, source, name_hint=name_hint
                        )
                        if finding and finding.location.line not in reported_lines:
                            reported_lines.add(finding.location.line)
                            findings.append(finding)

            # Check keyword arguments in function calls: connect(password="secret")
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg:
                        val = self._extract_const_str(kw.value)
                        if val is not None:
                            finding = self._check_string_val(
                                val, kw.value, file_path, source, name_hint=kw.arg
                            )
                            if finding and finding.location.line not in reported_lines:
                                reported_lines.add(finding.location.line)
                                findings.append(finding)

            # Check general standalone string literals / outermost constant concats
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                lineno = getattr(node, "lineno", 0)
                if lineno not in reported_lines:
                    for pattern_name, regex in COMMON_SECRET_PATTERNS:
                        if regex.search(node.value):
                            finding = self._redacted_finding(
                                node=node,
                                file_path=file_path,
                                source=source,
                                val=node.value,
                                message=f"Hardcoded {pattern_name} detected in source code.",
                                fix_hint=(
                                    "Store secrets in environment variables or vault managers."
                                ),
                            )
                            reported_lines.add(lineno)
                            findings.append(finding)
                            break

            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                parent = parent_map.get(node)
                if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Add):
                    continue
                lineno = getattr(node, "lineno", 0)
                if lineno not in reported_lines:
                    concat_val = self._extract_const_str(node)
                    if concat_val is not None:
                        for pattern_name, regex in COMMON_SECRET_PATTERNS:
                            if regex.search(concat_val):
                                finding = self._redacted_finding(
                                    node=node,
                                    file_path=file_path,
                                    source=source,
                                    val=concat_val,
                                    message=f"Hardcoded {pattern_name} detected in source code.",
                                    fix_hint=(
                                        "Store secrets in environment variables or vault managers."
                                    ),
                                )
                                reported_lines.add(lineno)
                                findings.append(finding)
                                break

        return findings
