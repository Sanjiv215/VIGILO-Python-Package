"""Lightweight local data flow and AST analysis utilities for Vigilo."""

from __future__ import annotations

import ast
from typing import Any


class FlowAnalyzer:
    """Utilities for local scope analysis, constant evaluation, and taint tracking."""

    @staticmethod
    def resolve_module_constants(tree: ast.Module) -> dict[str, bool]:
        """One-time pre-pass to resolve module-level constants."""
        known_constants: dict[str, bool] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    name = node.targets[0].id
                    if FlowAnalyzer.is_constant(node.value):
                        known_constants[name] = True
                    elif isinstance(node.value, ast.Name) and node.value.id in known_constants:
                        known_constants[name] = True
                    elif isinstance(node.value, ast.BinOp) and isinstance(
                        node.value.op, (ast.Add, ast.Div)
                    ):
                        left_is_const = FlowAnalyzer.is_constant(node.value.left) or (
                            isinstance(node.value.left, ast.Name)
                            and node.value.left.id in known_constants
                        )
                        right_is_const = FlowAnalyzer.is_constant(node.value.right) or (
                            isinstance(node.value.right, ast.Name)
                            and node.value.right.id in known_constants
                        )
                        if left_is_const and right_is_const:
                            known_constants[name] = True
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                name = node.target.id
                if node.value and FlowAnalyzer.is_constant(node.value):
                    known_constants[name] = True
        return known_constants

    @staticmethod
    def is_constant(node: ast.AST | None) -> bool:
        """Check if an AST expression evaluates to a compile-time constant."""
        if node is None:
            return False

        if isinstance(node, ast.Constant):
            return True

        if isinstance(node, ast.JoinedStr):
            # An f-string is constant only if all formatted values are themselves constant
            for val in node.values:
                if isinstance(val, ast.Constant):
                    continue
                if isinstance(val, ast.FormattedValue):
                    if not FlowAnalyzer.is_constant(val.value):
                        return False
                else:
                    return False
            return True

        if isinstance(node, ast.BinOp):
            return FlowAnalyzer.is_constant(node.left) and FlowAnalyzer.is_constant(node.right)

        if isinstance(node, ast.UnaryOp):
            return FlowAnalyzer.is_constant(node.operand)

        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return all(FlowAnalyzer.is_constant(elt) for elt in node.elts)

        if isinstance(node, ast.Dict):
            return all(
                (k is None or FlowAnalyzer.is_constant(k)) and FlowAnalyzer.is_constant(v)
                for k, v in zip(node.keys, node.values, strict=False)
            )

        return False

    @staticmethod
    def get_constant_value(node: ast.AST | None) -> Any:
        """Attempt to extract literal value from a constant AST node.

        Returns the value if statically resolvable, or None.
        """
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            for val in node.values:
                if isinstance(val, ast.Constant):
                    parts.append(str(val.value))
                elif isinstance(val, ast.FormattedValue):
                    const_val = FlowAnalyzer.get_constant_value(val.value)
                    if const_val is not None:
                        parts.append(str(const_val))
                    else:
                        return None
                else:
                    return None
            return "".join(parts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = FlowAnalyzer.get_constant_value(node.left)
            right = FlowAnalyzer.get_constant_value(node.right)
            if isinstance(left, str) and isinstance(right, str):
                return left + right
        return None

    @staticmethod
    def is_parameter(name: str, func_node: ast.FunctionDef | ast.AsyncFunctionDef | None) -> bool:
        """Check if a variable name is an argument/parameter to the enclosing function."""
        if func_node is None:
            return False

        args = func_node.args
        all_args = list(args.args) + list(args.posonlyargs) + list(args.kwonlyargs)
        if any(arg.arg == name for arg in all_args):
            return True
        if args.vararg and args.vararg.arg == name:
            return True
        if args.kwarg and args.kwarg.arg == name:
            return True
        return False

    @staticmethod
    def _flatten_statements_before(
        stmts: list[ast.stmt],
        before_lineno: int,
    ) -> list[ast.stmt]:
        """Recursively collect statements occurring before `before_lineno` in lexical order."""
        result: list[ast.stmt] = []
        for stmt in stmts:
            lineno = getattr(stmt, "lineno", 0)
            if lineno >= before_lineno:
                break

            result.append(stmt)

            if isinstance(stmt, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                result.extend(FlowAnalyzer._flatten_statements_before(stmt.body, before_lineno))
                if stmt.orelse:
                    result.extend(
                        FlowAnalyzer._flatten_statements_before(stmt.orelse, before_lineno)
                    )
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                result.extend(FlowAnalyzer._flatten_statements_before(stmt.body, before_lineno))
            elif isinstance(stmt, ast.Try):
                result.extend(FlowAnalyzer._flatten_statements_before(stmt.body, before_lineno))
                for handler in stmt.handlers:
                    result.extend(
                        FlowAnalyzer._flatten_statements_before(handler.body, before_lineno)
                    )
                if stmt.orelse:
                    result.extend(
                        FlowAnalyzer._flatten_statements_before(stmt.orelse, before_lineno)
                    )
                if stmt.finalbody:
                    result.extend(
                        FlowAnalyzer._flatten_statements_before(stmt.finalbody, before_lineno)
                    )
        return result

    @staticmethod
    def _all_parameter_names(scope: ast.AST | None) -> set[str]:
        if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return set()
        args = scope.args
        names = {arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs}
        if args.vararg:
            names.add(args.vararg.arg)
        if args.kwarg:
            names.add(args.kwarg.arg)
        return names

    @staticmethod
    def _extract_target_names(target: ast.AST) -> list[str]:
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            names: list[str] = []
            for elt in target.elts:
                names.extend(FlowAnalyzer._extract_target_names(elt))
            return names
        return []

    @staticmethod
    def _stmt_always_terminates(stmt: ast.stmt) -> bool:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.If) and stmt.orelse:
            return FlowAnalyzer._block_terminates(stmt.body) and FlowAnalyzer._block_terminates(
                stmt.orelse
            )
        return False

    @staticmethod
    def _block_terminates(stmts: list[ast.stmt]) -> bool:
        return any(FlowAnalyzer._stmt_always_terminates(s) for s in stmts)

    @staticmethod
    def _join_const_states(a: dict[str, bool], b: dict[str, bool]) -> dict[str, bool]:
        keys = set(a) | set(b)
        return {k: a.get(k, False) and b.get(k, False) for k in keys}

    @staticmethod
    def _expr_is_const_with_state(node: ast.AST | None, state: dict[str, bool]) -> bool:
        if node is None:
            return False
        if FlowAnalyzer.is_constant(node):
            return True
        if isinstance(node, ast.Name):
            return state.get(node.id, False)
        if isinstance(node, ast.JoinedStr):
            for val in node.values:
                if isinstance(val, ast.FormattedValue):
                    if not FlowAnalyzer._expr_is_const_with_state(val.value, state):
                        return False
                elif not isinstance(val, ast.Constant):
                    return False
            return True
        if isinstance(node, ast.BinOp):
            return FlowAnalyzer._expr_is_const_with_state(
                node.left, state
            ) and FlowAnalyzer._expr_is_const_with_state(node.right, state)
        if isinstance(node, ast.UnaryOp):
            return FlowAnalyzer._expr_is_const_with_state(node.operand, state)
        return False

    @staticmethod
    def _contains_node(root: ast.AST, target: ast.AST) -> bool:
        return any(child is target for child in ast.walk(root))

    @classmethod
    def _walk_const_state(
        cls,
        stmts: list[ast.stmt],
        state: dict[str, bool],
        target_node: ast.AST | None,
        before_lineno: int | None,
    ) -> tuple[dict[str, bool], dict[str, bool] | None, bool]:
        """Propagate definite-constant state across statements with branch joins.

        Returns (exit_state, state_at_target, terminated).
        """
        curr = dict(state)
        for stmt in stmts:
            lineno = getattr(stmt, "lineno", 0)
            if target_node is None and before_lineno is not None and lineno >= before_lineno:
                return curr, dict(curr), False

            if isinstance(stmt, ast.Assign):
                if target_node is not None and cls._contains_node(stmt.value, target_node):
                    return curr, dict(curr), False
                val_const = cls._expr_is_const_with_state(stmt.value, curr)
                for tgt in stmt.targets:
                    for name in cls._extract_target_names(tgt):
                        curr[name] = val_const
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    if target_node is not None and cls._contains_node(stmt.value, target_node):
                        return curr, dict(curr), False
                    val_const = cls._expr_is_const_with_state(stmt.value, curr)
                    for name in cls._extract_target_names(stmt.target):
                        curr[name] = val_const
            elif isinstance(stmt, ast.AugAssign):
                if target_node is not None and cls._contains_node(stmt.value, target_node):
                    return curr, dict(curr), False
                if isinstance(stmt.target, ast.Name):
                    curr[stmt.target.id] = curr.get(
                        stmt.target.id, False
                    ) and cls._expr_is_const_with_state(stmt.value, curr)
            elif isinstance(stmt, ast.If):
                if target_node is not None and cls._contains_node(stmt.test, target_node):
                    return curr, dict(curr), False
                b_state, b_found, b_term = cls._walk_const_state(
                    stmt.body, curr, target_node, before_lineno
                )
                if b_found is not None:
                    return curr, b_found, False
                e_state, e_found, e_term = cls._walk_const_state(
                    stmt.orelse, curr, target_node, before_lineno
                )
                if e_found is not None:
                    return curr, e_found, False
                if b_term and e_term:
                    return cls._join_const_states(b_state, e_state), None, True
                if b_term:
                    curr = e_state
                elif e_term:
                    curr = b_state
                else:
                    curr = cls._join_const_states(b_state, e_state)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                entry = dict(curr)
                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    for name in cls._extract_target_names(stmt.target):
                        entry[name] = False
                b_state, b_found, _ = cls._walk_const_state(stmt.body, entry, None, None)
                loop_entry = cls._join_const_states(entry, b_state)
                if target_node is not None:
                    _, found_in_body, _ = cls._walk_const_state(
                        stmt.body, loop_entry, target_node, None
                    )
                    if found_in_body is not None:
                        return curr, found_in_body, False
                    _, found_in_else, _ = cls._walk_const_state(
                        stmt.orelse, loop_entry, target_node, None
                    )
                    if found_in_else is not None:
                        return curr, found_in_else, False
                e_state, _, _ = cls._walk_const_state(stmt.orelse, loop_entry, None, None)
                curr = cls._join_const_states(loop_entry, e_state)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if target_node is not None and cls._contains_node(
                        item.context_expr, target_node
                    ):
                        return curr, dict(curr), False
                    if item.optional_vars is not None:
                        for name in cls._extract_target_names(item.optional_vars):
                            curr[name] = False
                b_state, b_found, b_term = cls._walk_const_state(
                    stmt.body, curr, target_node, before_lineno
                )
                if b_found is not None:
                    return curr, b_found, False
                curr = b_state
                if b_term:
                    return curr, None, True
            elif isinstance(stmt, ast.Try):
                handler_entry = dict(curr)
                b_state, b_found, b_term = cls._walk_const_state(
                    stmt.body, curr, target_node, before_lineno
                )
                if b_found is not None:
                    return curr, b_found, False
                # Any statement in try body may have run before raising
                for k in set(handler_entry) | set(b_state):
                    handler_entry[k] = handler_entry.get(k, False) and b_state.get(k, False)
                exit_states: list[dict[str, bool]] = []
                if not b_term:
                    if stmt.orelse:
                        o_state, o_found, o_term = cls._walk_const_state(
                            stmt.orelse, b_state, target_node, before_lineno
                        )
                        if o_found is not None:
                            return curr, o_found, False
                        if not o_term:
                            exit_states.append(o_state)
                    else:
                        exit_states.append(b_state)
                for handler in stmt.handlers:
                    h_entry = dict(handler_entry)
                    if handler.name:
                        h_entry[handler.name] = False
                    h_state, h_found, h_term = cls._walk_const_state(
                        handler.body, h_entry, target_node, before_lineno
                    )
                    if h_found is not None:
                        return curr, h_found, False
                    if not h_term:
                        exit_states.append(h_state)
                if exit_states:
                    joined = exit_states[0]
                    for es in exit_states[1:]:
                        joined = cls._join_const_states(joined, es)
                    curr = joined
                if stmt.finalbody:
                    f_state, f_found, f_term = cls._walk_const_state(
                        stmt.finalbody, curr, target_node, before_lineno
                    )
                    if f_found is not None:
                        return curr, f_found, False
                    curr = f_state
                    if f_term:
                        return curr, None, True
                elif not exit_states:
                    return curr, None, True
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            elif isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                if target_node is not None and cls._contains_node(stmt, target_node):
                    return curr, dict(curr), False
                return curr, None, True
            elif target_node is not None and cls._contains_node(stmt, target_node):
                return curr, dict(curr), False

        return curr, None, False

    @classmethod
    def trace_assignment_in_body(
        cls,
        name: str,
        body: list[ast.stmt],
        before_lineno: int,
    ) -> ast.expr | None:
        """Find the latest unconditional assignment to `name` before `before_lineno`.

        Returns None if the variable may hold a different value across branches.
        """
        missing = object()

        def _walk(stmts: list[ast.stmt], current: ast.expr | object | None) -> tuple[Any, bool]:
            cur: Any = current
            for stmt in stmts:
                lineno = getattr(stmt, "lineno", 0)
                if lineno >= before_lineno:
                    return cur, True

                if isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name) and target.id == name:
                            cur = stmt.value
                elif isinstance(stmt, ast.AnnAssign):
                    if isinstance(stmt.target, ast.Name) and stmt.target.id == name:
                        if stmt.value is not None:
                            cur = stmt.value
                elif isinstance(stmt, ast.AugAssign):
                    if isinstance(stmt.target, ast.Name) and stmt.target.id == name:
                        if isinstance(cur, ast.expr):
                            cur = ast.BinOp(left=cur, op=stmt.op, right=stmt.value)
                        else:
                            cur = missing
                elif isinstance(stmt, ast.If):
                    b_val, b_stop = _walk(stmt.body, cur)
                    if b_stop:
                        return b_val, True
                    e_val, e_stop = _walk(stmt.orelse, cur)
                    if e_stop:
                        return e_val, True
                    if b_val is e_val:
                        cur = b_val
                    else:
                        cur = missing
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    w_val, w_stop = _walk(stmt.body, cur)
                    if w_stop:
                        return w_val, True
                    cur = w_val
                elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                    l_val, l_stop = _walk(stmt.body, cur)
                    if l_stop:
                        return l_val, True
                    if l_val is not cur:
                        cur = missing
                elif isinstance(stmt, ast.Try):
                    t_val, t_stop = _walk(stmt.body, cur)
                    if t_stop:
                        return t_val, True
                    results = [t_val]
                    for handler in stmt.handlers:
                        h_val, h_stop = _walk(handler.body, cur)
                        if h_stop:
                            return h_val, True
                        results.append(h_val)
                    if stmt.orelse:
                        o_val, o_stop = _walk(stmt.orelse, t_val)
                        if o_stop:
                            return o_val, True
                        results.append(o_val)
                    first = results[0]
                    cur = first if all(r is first for r in results[1:]) else missing
                    if stmt.finalbody:
                        f_val, f_stop = _walk(stmt.finalbody, cur)
                        if f_stop:
                            return f_val, True
                        cur = f_val
            return cur, False

        result, _ = _walk(body, None)
        if result is missing or not isinstance(result, ast.expr):
            return None
        return result

    @classmethod
    def trace_all_assignments_in_scope(
        cls,
        name: str,
        scope: ast.AST | None,
        before_lineno: int,
    ) -> list[ast.expr]:
        """Collect all expressions assigned or augmented to `name` before `before_lineno`."""
        if scope is None:
            return []
        body = getattr(scope, "body", [])
        if not isinstance(body, list):
            return []

        all_stmts = cls._flatten_statements_before(body, before_lineno)
        assigned: list[ast.expr] = []

        for stmt in all_stmts:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id == name:
                        assigned.append(stmt.value)
            elif isinstance(stmt, ast.AnnAssign):
                if isinstance(stmt.target, ast.Name) and stmt.target.id == name:
                    if stmt.value is not None:
                        assigned.append(stmt.value)
            elif isinstance(stmt, ast.AugAssign):
                if isinstance(stmt.target, ast.Name) and stmt.target.id == name:
                    assigned.append(stmt.value)

        return assigned

    @staticmethod
    def is_dynamic(
        node: ast.AST | None,
        scope: ast.FunctionDef | ast.AsyncFunctionDef | ast.Module | None = None,
        visited_names: set[str] | None = None,
    ) -> bool:
        """Check if an expression is dynamic (untrusted or non-constant).

        Args:
            node: Expression AST node to check.
            scope: Enclosing function or module AST.
            visited_names: Cycle detection guard.

        Returns:
            True if dynamic/untrusted, False if verified constant.
        """
        if node is None:
            return False

        if FlowAnalyzer.is_constant(node):
            return False

        if visited_names is None:
            visited_names = set()

        if isinstance(node, ast.Name):
            name = node.id
            if name in visited_names:
                return True
            visited_names.add(name)

            # Check if name is parameter of function scope
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if FlowAnalyzer.is_parameter(name, scope):
                    return True

            # Branch-aware constant-state check in scope body if available
            body = getattr(scope, "body", []) if scope else []
            if isinstance(body, list) and body:
                initial_state = {p: False for p in FlowAnalyzer._all_parameter_names(scope)}
                node_lineno = getattr(node, "lineno", None)
                exit_state, found_state, _ = FlowAnalyzer._walk_const_state(
                    body, initial_state, node, node_lineno
                )
                active_state = found_state if found_state is not None else exit_state
                if name in active_state:
                    return not active_state[name]

            # Variable not traced to unconditional constant assignment -> consider dynamic
            return True

        if isinstance(node, ast.JoinedStr):
            for val in node.values:
                if isinstance(val, ast.FormattedValue):
                    if FlowAnalyzer.is_dynamic(val.value, scope, visited_names):
                        return True
                elif not isinstance(val, ast.Constant):
                    return True
            return False

        if isinstance(node, ast.BinOp):
            return FlowAnalyzer.is_dynamic(
                node.left, scope, visited_names
            ) or FlowAnalyzer.is_dynamic(node.right, scope, visited_names)

        if isinstance(node, ast.Call):
            # Function calls (e.g. req.get(), os.getenv()) produce dynamic values
            return True

        if isinstance(node, (ast.Attribute, ast.Subscript)):
            # Attribute/index access (e.g. data['param'], obj.val) are dynamic unless on constant
            return True

        return True
