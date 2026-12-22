"""Hardcoded Secrets and Credentials detector in JS/TS (VIGILO-JS-005)."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

import tree_sitter

from vigilo.detectors.js.base import BaseJSDetector
from vigilo.models import DetectorMeta, Finding, Location, Severity
from vigilo.parsers.js_parser import get_node_text, walk_tree
from vigilo.redaction import COMMON_SECRET_PATTERNS, redact_value_in_line

_MAX_CONCAT_DEPTH = 16
_MAX_CONCAT_LENGTH = 4096


class JSHardcodedSecretsDetector(BaseJSDetector):
    """Detects hardcoded API keys, authentication tokens, private keys, and database passwords."""

    meta = DetectorMeta(
        id="VIGILO-JS-005",
        name="Hardcoded Secrets & Credentials",
        cwe=798,
        description="Hardcoded API keys, JWT tokens, private keys, or credentials found in code.",
        severity=Severity.HIGH,
        category="security",
        language="javascript",
    )

    PATTERNS: list[tuple[str, re.Pattern[str]]] = COMMON_SECRET_PATTERNS

    # Sensitive key/variable names
    SENSITIVE_NAMES = re.compile(
        r"(?:(?:api|secret|auth|jwt|private|client|db|database|admin|service|access|master|encryption|token|session)[-_]?(?:key|secret|token|password|pass|cred|credential)s?|"
        r"^(?:password|passwd|secret|token|api_?key)$|"
        r".*_(?:key|secret|token|password|credential|apikey)$)",
        re.IGNORECASE,
    )

    # Common dummy / placeholder strings to ignore
    PLACEHOLDERS = re.compile(
        r"^(?:placeholder|your[-_]?.*|test[-_]?.*|demo[-_]?.*|mock[-_]?.*|fake[-_]?.*|"
        r"sample[-_]?.*|dummy.*|changeme.*|replace[-_]?.*|example.*|none|undefined|null|"
        r"x{3,}|\*{3,}|production|development|staging|localhost|standard|default|"
        r"authorized|unauthorized|true|false|Bearer\s?)$",
        re.IGNORECASE,
    )

    def _strip_quotes(self, s: str) -> str:
        s = s.strip()
        if (
            (s.startswith('"') and s.endswith('"'))
            or (s.startswith("'") and s.endswith("'"))
            or (s.startswith("`") and s.endswith("`"))
        ):
            return s[1:-1]
        return s

    def _extract_const_str(
        self,
        node: tree_sitter.Node,
        source_bytes: bytes,
        depth: int = 0,
    ) -> str | None:
        if depth > _MAX_CONCAT_DEPTH:
            return None
        if node.type == "string":
            val = self._strip_quotes(get_node_text(node, source_bytes))
            return val if len(val) <= _MAX_CONCAT_LENGTH else None
        if node.type == "template_string":
            if any(c.type in ("template_substitution", "substitution") for c in node.children):
                return None
            val = self._strip_quotes(get_node_text(node, source_bytes))
            return val if len(val) <= _MAX_CONCAT_LENGTH else None
        if node.type == "parenthesized_expression" and node.named_children:
            return self._extract_const_str(node.named_children[0], source_bytes, depth + 1)
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and get_node_text(op, source_bytes) != "+":
                return None
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is None or right is None:
                return None
            lv = self._extract_const_str(left, source_bytes, depth + 1)
            if lv is None:
                return None
            rv = self._extract_const_str(right, source_bytes, depth + 1)
            if rv is None or len(lv) + len(rv) > _MAX_CONCAT_LENGTH:
                return None
            return lv + rv
        return None

    def run(
        self,
        tree: tree_sitter.Tree,
        file_path: Path,
        source_str: str,
        source_bytes: bytes,
    ) -> list[Finding]:
        findings: list[Finding] = []
        seen_locations: set[tuple[str, int, int]] = set()
        all_nodes = walk_tree(tree.root_node)

        def _add_finding(finding: Finding) -> None:
            key = (finding.detector.id, finding.location.line, finding.location.col)
            if key not in seen_locations:
                seen_locations.add(key)
                findings.append(finding)

        for node in all_nodes:
            # Check string literals, template literals, and outermost constant concats
            if node.type in ("string", "template_string", "binary_expression"):
                if (
                    node.type == "binary_expression"
                    and node.parent is not None
                    and node.parent.type == "binary_expression"
                ):
                    continue
                val = self._extract_const_str(node, source_bytes)
                if val is None:
                    continue

                for name, pattern in self.PATTERNS:
                    for match in pattern.finditer(val):
                        finding = self.create_finding(
                            node=node,
                            file_path=file_path,
                            source_str=source_str,
                            message=f"Hardcoded {name} detected in source code.",
                            fix_hint=(
                                "Store secrets in environment variables (process.env) or "
                                "vault managers."
                            ),
                            confidence="high",
                        )
                        loc = finding.location
                        if node.start_point.row == node.end_point.row:
                            loc = Location(
                                file=loc.file,
                                line=loc.line,
                                col=loc.col + match.start(),
                                end_line=loc.end_line,
                                end_col=loc.end_col,
                            )
                        span = (
                            (node.start_point.column, node.end_point.column)
                            if node.start_point.row == node.end_point.row
                            else None
                        )
                        _add_finding(
                            replace(
                                finding,
                                location=loc,
                                source_line=redact_value_in_line(
                                    finding.source_line, match.group(0), span=span
                                ),
                            )
                        )

            # Check variable / property declarations with sensitive names
            elif node.type in (
                "variable_declarator",
                "pair",
                "property",
                "assignment_expression",
            ):
                key_node = None
                val_node = None

                if node.type == "variable_declarator":
                    key_node = node.child_by_field_name("name")
                    val_node = node.child_by_field_name("value")
                elif node.type in ("pair", "property"):
                    key_node = node.child_by_field_name("key")
                    val_node = node.child_by_field_name("value")
                elif node.type == "assignment_expression":
                    key_node = node.child_by_field_name("left")
                    val_node = node.child_by_field_name("right")

                if key_node is not None and val_node is not None:
                    if key_node.type == "member_expression":
                        prop_node = key_node.child_by_field_name("property")
                        key_name = (
                            get_node_text(prop_node, source_bytes).strip("'\"`")
                            if prop_node is not None
                            else ""
                        )
                    else:
                        key_name = get_node_text(key_node, source_bytes).strip("'\"`")
                    if self.SENSITIVE_NAMES.match(key_name):
                        raw_val = self._extract_const_str(val_node, source_bytes)
                        if raw_val is not None:
                            prefixes = ("http://", "https://", "/", "./", "../")
                            if (
                                len(raw_val) >= 8
                                and not self.PLACEHOLDERS.match(raw_val)
                                and not raw_val.startswith(prefixes)
                            ):
                                if not any(p[1].search(raw_val) for p in self.PATTERNS):
                                    finding = self.create_finding(
                                        node=node,
                                        file_path=file_path,
                                        source_str=source_str,
                                        message=(
                                            f"Hardcoded secret assigned to sensitive variable "
                                            f"'{key_name}'."
                                        ),
                                        fix_hint=(
                                            "Load sensitive credentials dynamically using "
                                            "process.env or secret managers."
                                        ),
                                        confidence="high",
                                    )
                                    span = (
                                        (val_node.start_point.column, val_node.end_point.column)
                                        if val_node.start_point.row == val_node.end_point.row
                                        else None
                                    )
                                    _add_finding(
                                        replace(
                                            finding,
                                            source_line=redact_value_in_line(
                                                finding.source_line, raw_val, span=span
                                            ),
                                        )
                                    )

        return findings
