"""Detector for unclosed file resources and missing with context managers (VIGILO-C04)."""

from __future__ import annotations

import ast
from pathlib import Path

from vigilo.detectors.base import BaseDetector
from vigilo.models import DetectorMeta, Finding, Severity


class UnclosedResourceDetector(BaseDetector):
    """Detects open() calls executed without a `with` context manager."""

    meta = DetectorMeta(
        id="VIGILO-C04",
        name="Unclosed File Resource",
        cwe=None,
        description="Detects `open()` calls without a `with` context manager.",
        severity=Severity.MEDIUM,
        category="correctness",
    )

    @staticmethod
    def _is_close_call(stmt_node: ast.AST, var_name: str) -> bool:
        return (
            isinstance(stmt_node, ast.Call)
            and isinstance(stmt_node.func, ast.Attribute)
            and stmt_node.func.attr == "close"
            and isinstance(stmt_node.func.value, ast.Name)
            and stmt_node.func.value.id == var_name
        )

    @classmethod
    def _has_finally_close(cls, stmts: list[ast.stmt], assign_idx: int, var_name: str) -> bool:
        for stmt in stmts[assign_idx + 1 :]:
            if isinstance(stmt, ast.Try):
                for final_node in ast.walk(ast.Module(body=stmt.finalbody, type_ignores=[])):
                    if cls._is_close_call(final_node, var_name):
                        return True
        return False

    @classmethod
    def _has_explicit_close(cls, stmts: list[ast.stmt], assign_idx: int, var_name: str) -> bool:
        for stmt in stmts[assign_idx + 1 :]:
            for sub in ast.walk(stmt):
                if cls._is_close_call(sub, var_name):
                    return True
        return False

    @staticmethod
    def _is_managed_open_expr(expr: ast.expr, open_call: ast.Call) -> bool:
        if expr is open_call:
            return True
        if isinstance(expr, ast.Call) and expr.args:
            fn = expr.func
            name = (
                fn.attr
                if isinstance(fn, ast.Attribute)
                else (fn.id if isinstance(fn, ast.Name) else "")
            )
            if name in ("closing", "enter_context") and expr.args[0] is open_call:
                return True
        return False

    def run(self, tree: ast.Module, file_path: Path, source: str) -> list[Finding]:
        findings: list[Finding] = []
        managed_open_calls: set[ast.Call] = set()
        finally_closed_calls: set[ast.Call] = set()
        explicit_closed_calls: set[ast.Call] = set()

        # Collect open() calls wrapped in `with` / `closing()` / `enter_context()`
        for node in ast.walk(tree):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if isinstance(item.context_expr, ast.Call):
                        managed_open_calls.add(item.context_expr)
                        if item.context_expr.args and isinstance(
                            item.context_expr.args[0], ast.Call
                        ):
                            if self._is_managed_open_expr(
                                item.context_expr, item.context_expr.args[0]
                            ):
                                managed_open_calls.add(item.context_expr.args[0])
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "enter_context"
                and node.args
                and isinstance(node.args[0], ast.Call)
            ):
                managed_open_calls.add(node.args[0])

        # Inspect statement blocks for `f = open(...)` followed by try...finally or f.close()
        for block_owner in ast.walk(tree):
            for field in ("body", "orelse", "finalbody"):
                stmts = getattr(block_owner, field, None)
                if not isinstance(stmts, list) or not stmts:
                    continue
                for idx, stmt in enumerate(stmts):
                    if not isinstance(stmt, ast.stmt):
                        continue
                    var_name: str | None = None
                    call_node: ast.Call | None = None
                    if (
                        isinstance(stmt, ast.Assign)
                        and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], ast.Name)
                        and isinstance(stmt.value, ast.Call)
                    ):
                        var_name = stmt.targets[0].id
                        call_node = stmt.value
                    elif (
                        isinstance(stmt, ast.AnnAssign)
                        and isinstance(stmt.target, ast.Name)
                        and isinstance(stmt.value, ast.Call)
                    ):
                        var_name = stmt.target.id
                        call_node = stmt.value

                    if var_name is None or call_node is None:
                        continue
                    if self._has_finally_close(stmts, idx, var_name):
                        finally_closed_calls.add(call_node)
                    elif self._has_explicit_close(stmts, idx, var_name):
                        explicit_closed_calls.add(call_node)

        # Check for open() calls that are not safely managed
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute) and node.func.attr == "open":
                    if isinstance(node.func.value, ast.Name) and node.func.value.id in ("os", "io"):
                        func_name = f"{node.func.value.id}.open"

                if func_name not in ("open", "io.open"):
                    continue
                if node in managed_open_calls or node in finally_closed_calls:
                    continue

                if node in explicit_closed_calls:
                    msg = (
                        f"Potential leak: `{func_name}()` is closed explicitly without `with` "
                        "or `try...finally`."
                    )
                    hint = (
                        "Wrap with `with open(...) as f:` or close inside a `finally:` block "
                        "so exceptions do not skip `.close()`."
                    )
                    confidence = "medium"
                else:
                    msg = f"`{func_name}()` called without a `with` context manager."
                    hint = "Use `with open(...) as f:` to ensure the file is closed."
                    confidence = "high"

                findings.append(
                    self.create_finding(
                        node=node,
                        file_path=file_path,
                        source=source,
                        message=msg,
                        fix_hint=hint,
                        confidence=confidence,
                    )
                )

        return findings
