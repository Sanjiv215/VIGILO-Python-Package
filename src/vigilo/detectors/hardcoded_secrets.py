"""Detector for hardcoded secrets, keys, and credentials in Python (VIGILO-006 / CWE-798)."""

from __future__ import annotations

import ast
import re
from dataclasses import replace
from pathlib import Path

from vigilo.detectors.base import BaseDetector
from vigilo.models import DetectorMeta, Finding, Location, Severity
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
        col_override: int | None = None,
    ) -> Finding:
        finding = self.create_finding(
            node=node,
            file_path=file_path,
            source=source,
            message=message,
            fix_hint=fix_hint,
            confidence="high",
        )
        loc = finding.location
        if col_override is not None:
            loc = Location(
                file=loc.file,
                line=loc.line,
                col=col_override,
                end_line=loc.end_line,
                end_col=loc.end_col,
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
            location=loc,
            source_line=redact_value_in_line(finding.source_line, val, span=span),
        )

    def _check_string_val(
        self,
        val: str,
        node: ast.AST,
        file_path: Path,
        source: str,
        name_hint: str | None = None,
    ) -> list[Finding]:
        val = val.strip()
        results: list[Finding] = []
        base_col = getattr(node, "col_offset", 0)
        # 1. Check known high-entropy / signature patterns (preserve multiple matches)
        for pattern_name, regex in COMMON_SECRET_PATTERNS:
            for match in regex.finditer(val):
                results.append(
                    self._redacted_finding(
                        node=node,
                        file_path=file_path,
                        source=source,
                        val=match.group(0),
                        message=f"Hardcoded {pattern_name} detected in source code.",
                        fix_hint=(
                            "Store secrets in environment variables (e.g. os.environ) or "
                            "vault managers."
                        ),
                        col_override=base_col + match.start(),
                    )
                )

        if results:
            return results

        # 2. Check sensitive variable / key names
        if name_hint and SENSITIVE_VARIABLE_NAMES.match(name_hint):
            prefixes = ("http://", "https://", "/", "./", "../")
            if len(val) >= 8 and not PLACEHOLDER_REGEX.match(val) and not val.startswith(prefixes):
                results.append(
                    self._redacted_finding(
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
                )

        return results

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
        seen_locations: set[tuple[str, int, int]] = set()
        handled_nodes: set[ast.AST] = set()
        parent_map = self.build_parent_map(tree)

        def _record(items: list[Finding], expr_node: ast.AST) -> None:
            if items:
                handled_nodes.add(expr_node)
                for sub in ast.walk(expr_node):
                    handled_nodes.add(sub)
            for item in items:
                loc_key = (item.detector.id, item.location.line, item.location.col)
                if loc_key not in seen_locations:
                    seen_locations.add(loc_key)
                    findings.append(item)

        for node in ast.walk(tree):
            # Check variable / attribute assignments: foo = "secret", self.api_key = "a" + "b"
            if isinstance(node, ast.Assign):
                val = self._extract_const_str(node.value)
                if val is not None:
                    var_names = [
                        name for t in node.targets if (name := self._target_name(t)) is not None
                    ]
                    name_hint = var_names[0] if var_names else None
                    _record(
                        self._check_string_val(
                            val, node.value, file_path, source, name_hint=name_hint
                        ),
                        node.value,
                    )

            # Check annotated assignments: foo: str = "secret", self.api_key: str = "a" + "b"
            elif isinstance(node, ast.AnnAssign) and node.value:
                val = self._extract_const_str(node.value)
                if val is not None:
                    name_hint = self._target_name(node.target)
                    _record(
                        self._check_string_val(
                            val, node.value, file_path, source, name_hint=name_hint
                        ),
                        node.value,
                    )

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
                        _record(
                            self._check_string_val(val, v, file_path, source, name_hint=name_hint),
                            v,
                        )

            # Check keyword arguments in function calls: connect(password="secret")
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg:
                        val = self._extract_const_str(kw.value)
                        if val is not None:
                            _record(
                                self._check_string_val(
                                    val, kw.value, file_path, source, name_hint=kw.arg
                                ),
                                kw.value,
                            )

        # Standalone string literals / outermost constant concats not already reported
        for node in ast.walk(tree):
            if node in handled_nodes:
                continue
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                base_col = getattr(node, "col_offset", 0)
                for pattern_name, regex in COMMON_SECRET_PATTERNS:
                    for match in regex.finditer(node.value):
                        item = self._redacted_finding(
                            node=node,
                            file_path=file_path,
                            source=source,
                            val=match.group(0),
                            message=f"Hardcoded {pattern_name} detected in source code.",
                            fix_hint="Store secrets in environment variables or vault managers.",
                            col_override=base_col + match.start(),
                        )
                        loc_key = (item.detector.id, item.location.line, item.location.col)
                        if loc_key not in seen_locations:
                            seen_locations.add(loc_key)
                            findings.append(item)

            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                parent = parent_map.get(node)
                if isinstance(parent, ast.BinOp) and isinstance(parent.op, ast.Add):
                    continue
                concat_val = self._extract_const_str(node)
                if concat_val is not None:
                    base_col = getattr(node, "col_offset", 0)
                    for pattern_name, regex in COMMON_SECRET_PATTERNS:
                        for match in regex.finditer(concat_val):
                            item = self._redacted_finding(
                                node=node,
                                file_path=file_path,
                                source=source,
                                val=concat_val,
                                message=f"Hardcoded {pattern_name} detected in source code.",
                                fix_hint=(
                                    "Store secrets in environment variables or vault managers."
                                ),
                                col_override=base_col + match.start(),
                            )
                            loc_key = (item.detector.id, item.location.line, item.location.col)
                            if loc_key not in seen_locations:
                                seen_locations.add(loc_key)
                                findings.append(item)

        return findings
