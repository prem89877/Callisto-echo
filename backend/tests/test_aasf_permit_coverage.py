"""Code scan: every side-effect entrypoint in ``app/`` sits behind an AASF PERMIT decision.

Static (AST) check, no database. It finds the places that hand a request to an executor, sandbox,
provider adapter or the NEIA browser bridge, and requires that the enclosing function

1. calls the AASF policy decision point (``authorize`` / ``self._evaluate``),
2. compares the result with ``DecisionStatus.PERMIT``, and
3. does both *before* the executor call.

``KNOWN_UNGUARDED`` lists entrypoints that have no permit check of their own. The list must match
exactly, so a new unguarded path fails this test, and a path that gets guarded must be removed.
"""

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"
RECEIVERS = {"executor", "sandbox", "adapter", "bridge", "port", "_bridge", "_port", "_executor"}
AUTHORIZE_CALLS = {"authorize", "_evaluate", "authorization_engine"}

# Reached only through a gated gateway (see test below), so no permit check of their own.
DELEGATED = {"app/cims/tool_gateway.py::CIMSExecutor.__call__"}
# NEIABridge.execute checks an injected AASF permit callback (fail closed when absent) before it
# sends action.execute; the order is verified below by its own test.
PERMIT_CALLBACK = {"app/neia/bridge.py::NEIABridge.execute"}
KNOWN_UNGUARDED: set[str] = set()


def _functions(tree: ast.AST):
    """Yield (qualified name, node) for every function, nested ones included."""

    def walk(node: ast.AST, prefix: str):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                yield from walk(child, f"{prefix}{child.name}.")
            elif isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                yield f"{prefix}{child.name}", child
                yield from walk(child, f"{prefix}{child.name}.")
            else:
                yield from walk(child, prefix)

    yield from walk(tree, "")


def _own_nodes(function: ast.AST):
    """Nodes of ``function`` excluding nested function bodies (they are scanned on their own)."""
    stack = list(ast.iter_child_nodes(function))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            stack.extend(ast.iter_child_nodes(node))


def _receiver_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _is_sink(call: ast.Call) -> bool:
    func = call.func
    if isinstance(func, ast.Attribute):
        if func.attr == "execute" and _receiver_name(func.value) in RECEIVERS:
            return True
        if func.attr in {"executor", "_executor"}:  # self.executor(...)
            return True
    if isinstance(func, ast.Attribute) and func.attr == "_call":
        return any(
            isinstance(arg, ast.Constant) and arg.value == "action.execute" for arg in call.args
        )
    return False


def _scan() -> dict[str, dict[str, int | None]]:
    """qualified function -> {sink, authorize, permit} first line numbers."""
    found: dict[str, dict[str, int | None]] = {}
    for path in sorted(APP.rglob("*.py")):
        tree = ast.parse(path.read_text())
        relative = f"app/{path.relative_to(APP).as_posix()}"
        for name, function in _functions(tree):
            lines: dict[str, int | None] = {"sink": None, "authorize": None, "permit": None}
            for node in _own_nodes(function):
                line = getattr(node, "lineno", None)
                if line is None:
                    continue
                if isinstance(node, ast.Call):
                    if _is_sink(node):
                        lines["sink"] = min(line, lines["sink"] or line)
                    callee = node.func
                    called = callee.id if isinstance(callee, ast.Name) else None
                    called = called or (callee.attr if isinstance(callee, ast.Attribute) else None)
                    if called in AUTHORIZE_CALLS:
                        lines["authorize"] = min(line, lines["authorize"] or line)
                if (
                    isinstance(node, ast.Attribute)
                    and node.attr == "PERMIT"
                    and _receiver_name(node.value) == "DecisionStatus"
                ):
                    lines["permit"] = min(line, lines["permit"] or line)
            if lines["sink"] is not None:
                found[f"{relative}::{name}"] = lines
    return found


def test_scan_finds_the_known_side_effect_entrypoints() -> None:
    sinks = set(_scan())
    assert any(key.startswith("app/aasf/integrations.py::") for key in sinks)
    assert any(key.startswith("app/aisl/tool_security.py::") for key in sinks)
    assert any(key.startswith("app/aisl/execution_isolation.py::") for key in sinks)
    assert DELEGATED <= sinks
    assert PERMIT_CALLBACK <= sinks


def test_every_executor_call_is_preceded_by_authorize_and_a_permit_check() -> None:
    unguarded = []
    for key, lines in _scan().items():
        if key in DELEGATED or key in PERMIT_CALLBACK:
            continue
        authorize, permit, sink = lines["authorize"], lines["permit"], lines["sink"]
        guarded = (
            authorize is not None
            and permit is not None
            and sink is not None
            and authorize < permit < sink
        )
        if not guarded:
            unguarded.append(key)
    assert set(unguarded) == KNOWN_UNGUARDED, sorted(unguarded)


def test_delegated_provider_executor_is_only_reachable_through_the_tool_gateway() -> None:
    users = []
    for path in sorted(APP.rglob("*.py")):
        relative = f"app/{path.relative_to(APP).as_posix()}"
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _receiver_name(node.func) == "CIMSExecutor":
                users.append(relative)
    assert users == [], f"CIMSExecutor instantiated outside the gateway wiring: {users}"


def test_neia_bridge_execute_has_no_caller_inside_the_backend() -> None:
    callers = []
    for path in sorted(APP.rglob("*.py")):
        relative = f"app/{path.relative_to(APP).as_posix()}"
        tree = ast.parse(path.read_text())
        for _name, function in _functions(tree):
            for node in _own_nodes(function):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "execute"
                    and _receiver_name(node.func.value) in {"bridge", "_bridge", "port", "_port"}
                ):
                    callers.append(relative)
    assert callers == [], f"NEIA action transport called without a permit: {callers}"


def test_neia_bridge_execute_checks_the_permit_callback_before_sending() -> None:
    tree = ast.parse((APP / "neia" / "bridge.py").read_text())
    execute = dict(_functions(tree))["NEIABridge.execute"]
    permit = [
        n.lineno
        for n in _own_nodes(execute)
        if isinstance(n, ast.Attribute) and n.attr == "_permit_check"
    ]
    send = [n.lineno for n in _own_nodes(execute) if isinstance(n, ast.Call) and _is_sink(n)]
    assert permit and send and min(permit) < min(send)
