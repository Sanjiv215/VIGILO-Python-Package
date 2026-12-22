"""Unit tests for AST local data-flow analysis."""

import ast
import unittest

from vigilo.flow import FlowAnalyzer


class TestFlowAnalyzer(unittest.TestCase):
    def test_is_constant_literals(self) -> None:
        tree = ast.parse("x = 'hello'; y = 123; z = True; n = None; l = [1, 2]; d = {'k': 'v'}")
        for stmt in tree.body:
            assert isinstance(stmt, ast.Assign)
            self.assertTrue(
                FlowAnalyzer.is_constant(stmt.value),
                f"Failed for {ast.dump(stmt.value)}",
            )

    def test_is_constant_fstrings(self) -> None:
        # Constant f-string (literal inner values)
        tree1 = ast.parse('f"count: {10}"')
        expr1 = tree1.body[0].value  # type: ignore[attr-defined]
        self.assertTrue(FlowAnalyzer.is_constant(expr1))

        # Dynamic f-string (variable inner value)
        tree2 = ast.parse('f"user: {username}"')
        expr2 = tree2.body[0].value  # type: ignore[attr-defined]
        self.assertFalse(FlowAnalyzer.is_constant(expr2))

    def test_is_constant_binop(self) -> None:
        tree = ast.parse('"SELECT * FROM " + "users"')
        expr = tree.body[0].value  # type: ignore[attr-defined]
        self.assertTrue(FlowAnalyzer.is_constant(expr))
        self.assertEqual(FlowAnalyzer.get_constant_value(expr), "SELECT * FROM users")

    def test_is_parameter(self) -> None:
        code = "def handler(req, id: int, *args, **kwargs): pass"
        tree = ast.parse(code)
        func = tree.body[0]
        assert isinstance(func, ast.FunctionDef)

        self.assertTrue(FlowAnalyzer.is_parameter("req", func))
        self.assertTrue(FlowAnalyzer.is_parameter("id", func))
        self.assertTrue(FlowAnalyzer.is_parameter("args", func))
        self.assertTrue(FlowAnalyzer.is_parameter("kwargs", func))
        self.assertFalse(FlowAnalyzer.is_parameter("other", func))

    def test_trace_assignment_and_is_dynamic(self) -> None:
        code = """
def test_func(user_input):
    safe_var = "SELECT 1"
    dynamic_var = user_input
    alias_var = dynamic_var
    eval(safe_var)
    eval(dynamic_var)
    eval(alias_var)
"""
        tree = ast.parse(code)
        func = tree.body[0]
        assert isinstance(func, ast.FunctionDef)

        # safe_var is constant
        safe_call = func.body[3].value  # type: ignore[attr-defined]
        self.assertFalse(FlowAnalyzer.is_dynamic(safe_call.args[0], func))

        # dynamic_var is from parameter
        dyn_call = func.body[4].value  # type: ignore[attr-defined]
        self.assertTrue(FlowAnalyzer.is_dynamic(dyn_call.args[0], func))

        # alias_var traces to dynamic_var which traces to user_input parameter
        alias_call = func.body[5].value  # type: ignore[attr-defined]
        self.assertTrue(FlowAnalyzer.is_dynamic(alias_call.args[0], func))

    def test_branch_local_constant_does_not_mask_dynamic_path(self) -> None:
        cases = [
            # Dynamic before conditional constant override
            """
def f(cond, user_input):
    cmd = user_input
    if cond:
        cmd = "safe"
    eval(cmd)
""",
            # Constant in if, dynamic in else
            """
def f(cond, user_input):
    if cond:
        cmd = "safe"
    else:
        cmd = user_input
    eval(cmd)
""",
            # Dynamic in if, constant in else
            """
def f(cond, user_input):
    if cond:
        cmd = user_input
    else:
        cmd = "safe"
    eval(cmd)
""",
            # Dynamic assigned only in branch after constant
            """
def f(cond, user_input):
    cmd = "safe"
    if cond:
        cmd = user_input
    eval(cmd)
""",
        ]
        for code in cases:
            tree = ast.parse(code)
            func = tree.body[0]
            assert isinstance(func, ast.FunctionDef)
            eval_call = func.body[-1].value  # type: ignore[attr-defined]
            self.assertTrue(FlowAnalyzer.is_dynamic(eval_call.args[0], func), code)

    def test_both_branches_constant_stays_constant(self) -> None:
        code = """
def f(cond):
    if cond:
        cmd = "1 + 1"
    else:
        cmd = "2 + 2"
    eval(cmd)
"""
        tree = ast.parse(code)
        func = tree.body[0]
        assert isinstance(func, ast.FunctionDef)
        eval_call = func.body[-1].value  # type: ignore[attr-defined]
        self.assertFalse(FlowAnalyzer.is_dynamic(eval_call.args[0], func))

    def test_early_return_branch_preserves_safe_fallthrough(self) -> None:
        code = """
def f(cond, user_input):
    cmd = "safe"
    if cond:
        cmd = user_input
        return cmd
    eval(cmd)
"""
        tree = ast.parse(code)
        func = tree.body[0]
        assert isinstance(func, ast.FunctionDef)
        eval_call = func.body[-1].value  # type: ignore[attr-defined]
        self.assertFalse(FlowAnalyzer.is_dynamic(eval_call.args[0], func))

    def test_augassign_preserves_prior_dynamic_taint(self) -> None:
        dyn_code = """
def f(user_input):
    cmd = user_input
    cmd += " --flag"
    eval(cmd)
"""
        tree = ast.parse(dyn_code)
        func = tree.body[0]
        assert isinstance(func, ast.FunctionDef)
        eval_call = func.body[-1].value  # type: ignore[attr-defined]
        self.assertTrue(FlowAnalyzer.is_dynamic(eval_call.args[0], func))

        # trace_assignment_in_body preserves prior expression in BinOp
        traced = FlowAnalyzer.trace_assignment_in_body("cmd", func.body, eval_call.lineno)
        self.assertIsInstance(traced, ast.BinOp)

        # Unbound augassign must also stay dynamic
        unbound_code = """
def f():
    cmd += " --flag"
    eval(cmd)
"""
        utree = ast.parse(unbound_code)
        ufunc = utree.body[0]
        assert isinstance(ufunc, ast.FunctionDef)
        ueval = ufunc.body[-1].value  # type: ignore[attr-defined]
        self.assertTrue(FlowAnalyzer.is_dynamic(ueval.args[0], ufunc))

    def test_augassign_all_constant_stays_constant(self) -> None:
        code = """
def f():
    cmd = "1 + "
    cmd += "2"
    eval(cmd)
"""
        tree = ast.parse(code)
        func = tree.body[0]
        assert isinstance(func, ast.FunctionDef)
        eval_call = func.body[-1].value  # type: ignore[attr-defined]
        self.assertFalse(FlowAnalyzer.is_dynamic(eval_call.args[0], func))


if __name__ == "__main__":
    unittest.main()
