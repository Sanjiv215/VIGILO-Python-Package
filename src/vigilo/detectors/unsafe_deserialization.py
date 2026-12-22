"""Detector for Unsafe Deserialization vulnerabilities (CWE-502 / VIGILO-004)."""

from __future__ import annotations

import ast
from pathlib import Path

from vigilo.detectors.base import BaseDetector, ScopeSymbolResolver, resolve_call_symbols
from vigilo.flow import FlowAnalyzer
from vigilo.models import DetectorMeta, Finding, Severity

SAFE_YAML_LOADERS = {
    "SafeLoader",
    "CSafeLoader",
    "BaseLoader",
}
YAML_UNSAFE_ALWAYS_METHODS = {"unsafe_load", "unsafe_load_all"}
YAML_LOADER_METHODS = {"load", "load_all"}

PICKLE_MODULES = {"pickle", "_pickle", "cPickle", "marshal"}
PICKLE_METHODS = {"loads", "load"}


class UnsafeDeserializationDetector(BaseDetector):
    """Detects unsafe deserialization using pickle, marshal, or PyYAML without SafeLoader."""

    meta = DetectorMeta(
        id="VIGILO-004",
        name="Unsafe Deserialization",
        cwe=502,
        description="Detects insecure deserialization with pickle, marshal, or unsafe PyYAML",
        severity=Severity.HIGH,
    )

    def _is_safe_loader_expr(
        self,
        expr: ast.expr,
        resolver: ScopeSymbolResolver,
        bindings: dict[str, str],
    ) -> bool:
        resolved = resolver.resolve_expr_with_bindings(expr, bindings)
        if resolved and resolved.startswith("yaml."):
            return resolved.split(".", 1)[1] in SAFE_YAML_LOADERS
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            if expr.value.id == "yaml" and not resolver.is_bound("yaml", bindings):
                return expr.attr in SAFE_YAML_LOADERS
        if isinstance(expr, ast.Name) and not resolver.is_bound(expr.id, bindings):
            return expr.id in SAFE_YAML_LOADERS
        return False

    def _is_safe_yaml_loader(
        self,
        node: ast.Call,
        resolver: ScopeSymbolResolver,
        bindings: dict[str, str],
    ) -> bool:
        """Check if yaml.load specifies a safe loader via keyword or positional argument."""
        for kw in node.keywords:
            if kw.arg == "Loader":
                return self._is_safe_loader_expr(kw.value, resolver, bindings)

        if len(node.args) >= 2:
            return self._is_safe_loader_expr(node.args[1], resolver, bindings)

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

            # Resolve pickle/marshal module.method (including aliases & from-imports)
            pickle_target: tuple[str, str] | None = None
            if resolved and "." in resolved:
                mod, meth = resolved.split(".", 1)
                if mod in PICKLE_MODULES and meth in PICKLE_METHODS:
                    pickle_target = (mod, meth)
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                mod = node.func.value.id
                meth = node.func.attr
                if (
                    mod in PICKLE_MODULES
                    and meth in PICKLE_METHODS
                    and not resolver.is_bound(mod, bindings)
                ):
                    pickle_target = (mod, meth)

            if pickle_target is not None:
                module_name, method_name = pickle_target
                if node.args and FlowAnalyzer.is_dynamic(node.args[0], scope):
                    msg = f"Insecure deserialization: `{module_name}.{method_name}()` used."
                    hint = (
                        "Avoid unpickling untrusted data. Use safer data formats "
                        "like JSON (`json.loads()`) or use signed serialization."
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

            # Resolve PyYAML unsafe deserialization API (including aliases & from-imports)
            yaml_method: str | None = None
            if resolved and resolved.startswith("yaml."):
                cand = resolved.split(".", 1)[1]
                if cand in YAML_UNSAFE_ALWAYS_METHODS or cand in YAML_LOADER_METHODS:
                    yaml_method = cand
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if (
                    node.func.value.id == "yaml"
                    and node.func.attr in (YAML_UNSAFE_ALWAYS_METHODS | YAML_LOADER_METHODS)
                    and not resolver.is_bound("yaml", bindings)
                ):
                    yaml_method = node.func.attr

            if yaml_method is not None:
                data_arg: ast.expr | None = node.args[0] if node.args else None
                if data_arg is None:
                    for kw in node.keywords:
                        if kw.arg == "stream":
                            data_arg = kw.value
                            break
                is_unsafe = yaml_method in YAML_UNSAFE_ALWAYS_METHODS or (
                    not self._is_safe_yaml_loader(node, resolver, bindings)
                )
                if is_unsafe and data_arg is not None and FlowAnalyzer.is_dynamic(data_arg, scope):
                    if yaml_method in YAML_UNSAFE_ALWAYS_METHODS:
                        msg = f"Insecure YAML deserialization: `yaml.{yaml_method}()` used."
                    else:
                        msg = (
                            f"Insecure YAML deserialization: `yaml.{yaml_method}()` "
                            "without SafeLoader."
                        )
                    hint = (
                        "Use `yaml.safe_load(data)` / `yaml.safe_load_all(data)` or pass "
                        "`Loader=yaml.SafeLoader` to prevent arbitrary code execution."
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
