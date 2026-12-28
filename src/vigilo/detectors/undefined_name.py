"""Detector for undefined name / unbound variable usage (VIGILO-C02)."""

from __future__ import annotations

import ast
import builtins
from pathlib import Path

from vigilo.detectors.base import BaseDetector
from vigilo.models import DetectorMeta, Finding, Severity

BUILTIN_NAMES = set(dir(builtins)) | {
    "__name__",
    "__doc__",
    "__file__",
    "__package__",
    "__loader__",
    "__spec__",
    "__path__",
    "__all__",
    "__annotations__",
    "__builtins__",
    "__debug__",
    "__cached__",
    "__class__",
    "__qualname__",
    "exit",
    "quit",
    "help",
    "copyright",
    "credits",
    "license",
    "WindowsError",
}


def _collect_top_level_definitions(
    statements: list[ast.stmt],
    target_scope: set[str],
    include_vars: bool = True,
) -> bool:
    has_star = False
    for stmt in statements:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            target_scope.add(stmt.name)
        elif include_vars and isinstance(stmt, ast.Import):
            for alias in stmt.names:
                target_scope.add(alias.asname or alias.name.split(".")[0])
        elif include_vars and isinstance(stmt, ast.ImportFrom):
            if stmt.module != "__future__":
                for alias in stmt.names:
                    if alias.name == "*":
                        has_star = True
                    else:
                        target_scope.add(alias.asname or alias.name)
        elif include_vars and isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                for name in _extract_target_names(target):
                    target_scope.add(name)
        elif include_vars and isinstance(stmt, ast.AnnAssign):
            for name in _extract_target_names(stmt.target):
                target_scope.add(name)
        elif isinstance(stmt, (ast.If, ast.With, ast.AsyncWith)):
            sub_has_star = _collect_top_level_definitions(
                stmt.body, target_scope, include_vars=include_vars
            )
            if hasattr(stmt, "orelse") and stmt.orelse:
                sub_has_star = sub_has_star or _collect_top_level_definitions(
                    stmt.orelse, target_scope, include_vars=include_vars
                )
            has_star = has_star or sub_has_star
        elif isinstance(stmt, ast.Try):
            sub_has_star = _collect_top_level_definitions(
                stmt.body, target_scope, include_vars=include_vars
            )
            for handler in stmt.handlers:
                handler_star = _collect_top_level_definitions(
                    handler.body, target_scope, include_vars=include_vars
                )
                sub_has_star = sub_has_star or handler_star
            if stmt.orelse:
                sub_has_star = sub_has_star or _collect_top_level_definitions(
                    stmt.orelse, target_scope, include_vars=include_vars
                )
            if stmt.finalbody:
                sub_has_star = sub_has_star or _collect_top_level_definitions(
                    stmt.finalbody, target_scope, include_vars=include_vars
                )
            has_star = has_star or sub_has_star
    return has_star


class ScopeVisitor(ast.NodeVisitor):
    """Tracks nested lexical scopes and finds referenced names that are not defined."""

    def __init__(self, tree: ast.Module | None = None) -> None:
        self.scopes: list[set[str]] = [set(BUILTIN_NAMES)]
        self.scope_kinds: list[str] = ["module"]
        self.deferred_module_names: set[str] = set()
        self.undefined_nodes: list[tuple[ast.Name, str, bool]] = []
        self.star_import_active = False
        self._in_function = 0
        self.postponed_annotations = tree is not None and any(
            isinstance(stmt, ast.ImportFrom)
            and stmt.module == "__future__"
            and stmt.level == 0
            and any(alias.name == "annotations" for alias in stmt.names)
            for stmt in tree.body
        )

        # Pre-collect only top-level functions/classes for forward refs inside functions;
        # module-level statements and wildcard imports are tracked in execution order.
        if tree is not None:
            _collect_top_level_definitions(
                tree.body, self.deferred_module_names, include_vars=False
            )

    def push_scope(self, kind: str = "function") -> None:
        self.scopes.append(set())
        self.scope_kinds.append(kind)

    def pop_scope(self) -> None:
        self.scopes.pop()
        self.scope_kinds.pop()

    def add_name(self, name: str) -> None:
        self.scopes[-1].add(name)

    def is_defined(self, name: str) -> bool:
        if name in self.scopes[-1]:
            return True
        # Class bodies are not enclosing lexical scopes for nested functions/lambdas/classes
        for scope, kind in zip(
            reversed(self.scopes[:-1]), reversed(self.scope_kinds[:-1]), strict=True
        ):
            if kind == "class":
                continue
            if name in scope:
                return True
        if self._in_function > 0 and name in self.deferred_module_names:
            return True
        return False

    def _record_undefined(self, node: ast.Name) -> None:
        self.undefined_nodes.append((node, node.id, self.star_import_active))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.asname or alias.name.split(".")[0]
            self.add_name(name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            if alias.name == "*":
                if node.module != "__future__":
                    self.star_import_active = True
            else:
                name = alias.asname or alias.name
                self.add_name(name)
        self.generic_visit(node)

    def _visit_annotation(self, annotation: ast.expr | None) -> None:
        # With the future directive, annotation names are not evaluated at definition time.
        if annotation is not None and not self.postponed_annotations:
            self.visit(annotation)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Evaluate decorators, defaults, and annotations in defining scope before binding args/name
        for dec in node.decorator_list:
            self.visit(dec)
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        all_args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        for arg in all_args:
            self._visit_annotation(arg.annotation)
        if node.args.vararg:
            self._visit_annotation(node.args.vararg.annotation)
        if node.args.kwarg:
            self._visit_annotation(node.args.kwarg.annotation)
        self._visit_annotation(node.returns)

        self.add_name(node.name)
        self.push_scope("function")
        self._in_function += 1
        for arg in all_args:
            self.add_name(arg.arg)
        if node.args.vararg:
            self.add_name(node.args.vararg.arg)
        if node.args.kwarg:
            self.add_name(node.args.kwarg.arg)
        for stmt in node.body:
            self.visit(stmt)
        self._in_function -= 1
        self.pop_scope()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.visit_FunctionDef(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in node.args.defaults:
            self.visit(default)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        self.push_scope("function")
        for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            self.add_name(arg.arg)
        if node.args.vararg:
            self.add_name(node.args.vararg.arg)
        if node.args.kwarg:
            self.add_name(node.args.kwarg.arg)
        self.visit(node.body)
        self.pop_scope()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)
        self.add_name(node.name)
        self.push_scope("class")
        for stmt in node.body:
            self.visit(stmt)
        self.pop_scope()

    def visit_Global(self, node: ast.Global) -> None:
        for name in node.names:
            self.scopes[0].add(name)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        pass

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        if node.name:
            self.add_name(node.name)
        for stmt in node.body:
            self.visit(stmt)
        if node.name:
            # Python 3 deletes the exception alias at the end of the except block
            self.scopes[-1].discard(node.name)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self.add_name(node.name)
        self.generic_visit(node)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self.add_name(node.name)
        self.generic_visit(node)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self.add_name(node.rest)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        # Evaluate RHS before binding targets so `x = x + 1` catches unbound `x`
        self.visit(node.value)
        for target in node.targets:
            self.visit(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._visit_annotation(node.annotation)
        if node.value is not None:
            self.visit(node.value)
        self.visit(node.target)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and not self.is_defined(node.target.id):
            self._record_undefined(node.target)
        else:
            self.visit(node.target)
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self.add_name(node.target.id)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Store):
            self.add_name(node.id)
        elif isinstance(node.ctx, ast.Load):
            if not self.is_defined(node.id):
                self._record_undefined(node)
        self.generic_visit(node)

    def _visit_comprehension(
        self,
        node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
    ) -> None:
        # Outermost iterable is evaluated in the enclosing scope (e.g. class body)
        if node.generators:
            self.visit(node.generators[0].iter)
        self.push_scope("comp")
        for idx, gen in enumerate(node.generators):
            if idx > 0:
                self.visit(gen.iter)
            for target_name in _extract_target_names(gen.target):
                self.add_name(target_name)
            for if_expr in gen.ifs:
                self.visit(if_expr)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self.pop_scope()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node)


def _extract_target_names(target: ast.AST) -> list[str]:
    names: list[str] = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_extract_target_names(elt))
    return names


class UndefinedNameDetector(BaseDetector):
    """Detects undefined names and unbound variable usage."""

    meta = DetectorMeta(
        id="VIGILO-C02",
        name="Undefined Name Usage",
        cwe=None,
        description="Detects referenced variables/functions not defined in enclosing scopes.",
        severity=Severity.MEDIUM,
        category="correctness",
    )

    def run(self, tree: ast.Module, file_path: Path, source: str) -> list[Finding]:
        visitor = ScopeVisitor(tree)
        visitor.visit(tree)

        findings: list[Finding] = []
        seen_locations: set[tuple[int, int]] = set()

        for node, name, uncertain in visitor.undefined_nodes:
            loc_key = (node.lineno, node.col_offset)
            if loc_key in seen_locations:
                continue
            seen_locations.add(loc_key)

            if uncertain:
                msg = f"Name `{name}` may be undefined; wildcard import prevents static certainty."
                hint = f"Replace wildcard import with explicit imports or define `{name}`."
                finding = self.create_finding(
                    node=node,
                    file_path=file_path,
                    source=source,
                    message=msg,
                    fix_hint=hint,
                    severity=Severity.LOW,
                    confidence="low",
                )
            else:
                finding = self.create_finding(
                    node=node,
                    file_path=file_path,
                    source=source,
                    message=(
                        f"Undefined name `{name}` is referenced without being defined or imported."
                    ),
                    fix_hint=(
                        f"Define or import `{name}` before referencing it, or check for typos."
                    ),
                    confidence="high",
                )
            findings.append(finding)

        return findings
