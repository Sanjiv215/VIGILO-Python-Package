"""Base classes and interfaces for vulnerability detectors in Vigilo."""

from __future__ import annotations

import ast
from abc import ABC, abstractmethod
from pathlib import Path

from vigilo.models import DetectorMeta, Finding, Location, Severity


class BaseDetector(ABC):
    """Abstract base class for all Vigilo vulnerability detectors."""

    meta: DetectorMeta

    @abstractmethod
    def run(self, tree: ast.Module, file_path: Path, source: str) -> list[Finding]:
        """Scan a parsed Python AST module for vulnerability patterns.

        Args:
            tree: Parsed AST module node.
            file_path: Path to the scanned file.
            source: Raw string content of the source file.

        Returns:
            List of findings discovered in this file.
        """
        ...

    def create_finding(
        self,
        node: ast.AST,
        file_path: Path,
        source: str,
        message: str,
        fix_hint: str,
        severity: Severity | None = None,
        confidence: str = "high",
    ) -> Finding:
        """Create a standardized Finding instance from an AST node."""
        lineno = getattr(node, "lineno", 1)
        col_offset = getattr(node, "col_offset", 0)
        end_lineno = getattr(node, "end_lineno", None)
        end_col_offset = getattr(node, "end_col_offset", None)

        source_lines = source.splitlines()
        source_line = ""
        if 1 <= lineno <= len(source_lines):
            source_line = source_lines[lineno - 1]

        location = Location(
            file=file_path,
            line=lineno,
            col=col_offset,
            end_line=end_lineno,
            end_col=end_col_offset,
        )

        return Finding(
            detector=self.meta,
            location=location,
            message=message,
            fix_hint=fix_hint,
            severity=severity or self.meta.severity,
            confidence=confidence,
            source_line=source_line,
            category=self.meta.category,
        )

    @staticmethod
    def build_parent_map(tree: ast.Module) -> dict[ast.AST, ast.AST]:
        """Build a mapping of child AST nodes to their parent nodes."""
        parent_map: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parent_map[child] = parent
        return parent_map

    @staticmethod
    def get_enclosing_function(
        node: ast.AST, parent_map: dict[ast.AST, ast.AST]
    ) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        """Find the enclosing function definition for a given AST node."""
        curr: ast.AST | None = node
        while curr is not None:
            if isinstance(curr, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return curr
            curr = parent_map.get(curr)
        return None


def _extract_binding_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for elt in target.elts:
            names.extend(_extract_binding_names(elt))
        return names
    return []


class ScopeSymbolResolver(ast.NodeVisitor):
    """Resolves imported aliases and tracks local shadowing per lexical scope.

    Each scope maps local names to either a canonical dotted symbol (e.g.
    ``"subprocess.run"``, ``"os"``) or ``""`` when shadowed by a non-import binding.
    """

    def __init__(self) -> None:
        self._scopes: list[dict[str, str]] = [{}]
        self.call_targets: dict[ast.Call, str | None] = {}
        self.node_bindings: dict[ast.AST, dict[str, str]] = {}

    def _snapshot(self) -> dict[str, str]:
        merged: dict[str, str] = {}
        for scope in self._scopes:
            merged.update(scope)
        return merged

    def _bind(self, name: str, symbol: str) -> None:
        self._scopes[-1][name] = symbol

    def _resolve_expr(self, node: ast.AST) -> str | None:
        parts: list[str] = []
        curr: ast.AST = node
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if not isinstance(curr, ast.Name):
            return None
        base_name = curr.id
        parts.append(base_name)
        parts.reverse()

        resolved_base: str | None = None
        for scope in reversed(self._scopes):
            if base_name in scope:
                resolved_base = scope[base_name]
                break

        if resolved_base == "":
            return None
        if resolved_base is not None:
            parts[0] = resolved_base
            return ".".join(parts)
        return None

    def resolve_expr_with_bindings(self, node: ast.AST, bindings: dict[str, str]) -> str | None:
        """Resolve a Name or Attribute node using a previously captured binding snapshot."""
        parts: list[str] = []
        curr: ast.AST = node
        while isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        if not isinstance(curr, ast.Name):
            return None
        base_name = curr.id
        parts.append(base_name)
        parts.reverse()
        if base_name in bindings:
            resolved = bindings[base_name]
            if not resolved:
                return None
            parts[0] = resolved
            return ".".join(parts)
        return None

    def is_bound(self, name: str, bindings: dict[str, str]) -> bool:
        return name in bindings

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self._bind(alias.asname, alias.name)
            else:
                top = alias.name.split(".")[0]
                self._bind(top, top)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level > 0 or not node.module:
            for alias in node.names:
                if alias.name != "*":
                    self._bind(alias.asname or alias.name, "")
            return
        for alias in node.names:
            if alias.name == "*":
                continue
            local = alias.asname or alias.name
            self._bind(local, f"{node.module}.{alias.name}")

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        self._bind(node.name, "")
        self._scopes.append({})
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            self._bind(arg.arg, "")
        if node.args.vararg:
            self._bind(node.args.vararg.arg, "")
        if node.args.kwarg:
            self._bind(node.args.kwarg.arg, "")
        for stmt in node.body:
            self.visit(stmt)
        self._scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        self._scopes.append({})
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            self._bind(arg.arg, "")
        if node.args.vararg:
            self._bind(node.args.vararg.arg, "")
        if node.args.kwarg:
            self._bind(node.args.kwarg.arg, "")
        self.visit(node.body)
        self._scopes.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)
        self._bind(node.name, "")
        self._scopes.append({})
        for stmt in node.body:
            self.visit(stmt)
        self._scopes.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            if not isinstance(target, ast.Name):
                self.visit(target)
            for name in _extract_binding_names(target):
                self._bind(name, "")

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
        if not isinstance(node.target, ast.Name):
            self.visit(node.target)
        for name in _extract_binding_names(node.target):
            self._bind(name, "")

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        prev_present = False
        prev_val = ""
        if node.name:
            prev_present = node.name in self._scopes[-1]
            prev_val = self._scopes[-1].get(node.name, "")
            self._bind(node.name, "")
        for stmt in node.body:
            self.visit(stmt)
        if node.name:
            if prev_present:
                self._scopes[-1][node.name] = prev_val
            else:
                self._scopes[-1].pop(node.name, None)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                for name in _extract_binding_names(item.optional_vars):
                    self._bind(name, "")
        for stmt in node.body:
            self.visit(stmt)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                for name in _extract_binding_names(item.optional_vars):
                    self._bind(name, "")
        for stmt in node.body:
            self.visit(stmt)

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        for name in _extract_binding_names(node.target):
            self._bind(name, "")
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        for name in _extract_binding_names(node.target):
            self._bind(name, "")
        for stmt in node.body:
            self.visit(stmt)
        for stmt in node.orelse:
            self.visit(stmt)

    def visit_Call(self, node: ast.Call) -> None:
        bindings = self._snapshot()
        self.node_bindings[node] = bindings
        self.call_targets[node] = self._resolve_expr(node.func)
        self.generic_visit(node)


def resolve_call_symbols(tree: ast.Module) -> ScopeSymbolResolver:
    """Build resolved call-target and scope-binding maps for a Python AST module."""
    resolver = ScopeSymbolResolver()
    resolver.visit(tree)
    return resolver
