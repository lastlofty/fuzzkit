"""Generate readable Atheris harness source files from candidates."""

from __future__ import annotations

from collections import OrderedDict

from fuzzkit.analyze.candidates import Candidate, ParamInfo, TypeSpec

CONTAINER_ITEMS = 8
INNER_LEAF_BYTES = 32
TOP_LEVEL_LEAF_BYTES = 64
NONNEG_INT_MAX = 16

# Parameter names that usually carry a non-negative length/index/version. The
# generated harness feeds these a small non-negative range instead of signed
# bytes to avoid out-of-domain false positives (e.g. negative start_pos).
_NONNEG_NAME_HINTS = (
    "len",
    "size",
    "count",
    "num",
    "index",
    "idx",
    "limit",
    "maximum",
    "minimum",
    "max",
    "min",
    "offset",
    "start",
    "pos",
    "version",
    "major",
    "minor",
    "micro",
    "depth",
    "level",
    "width",
    "height",
    "capacity",
    "port",
    "amount",
    "step",
)

# Import target symbols and runtime modules under private names so a target
# called ``main``, ``sys``, ``atheris``, ``asyncio``, ``TestOneInput`` or
# ``EXPECTED_EXCEPTIONS`` cannot shadow the harness's own bindings.
_TARGET = "_fuzzkit_target"
_ATHERIS = "_fuzzkit_atheris"
_ABC = "_fuzzkit_abc"
_SYS = "_fuzzkit_sys"
_ASYNCIO = "_fuzzkit_asyncio"
_EXPECTED = "_FuzzkitExpectedExceptions"


def _escape_docstring(text: str) -> str:
    """Make *text* safe to embed inside a triple-double-quoted docstring."""
    return text.replace("\\", "\\\\").replace('"""', '\\"\\"\\"')


def _uses_int(spec: TypeSpec) -> bool:
    return spec.kind in {"int", "uint"} or any(_uses_int(arg) for arg in spec.args)


def _as_nonneg(spec: TypeSpec) -> TypeSpec:
    if spec.kind == "int":
        return TypeSpec("uint")
    if spec.args:
        return TypeSpec(spec.kind, tuple(_as_nonneg(arg) for arg in spec.args))
    return spec


def _param_nonneg(param: ParamInfo) -> bool:
    if param.default_nonneg is not None:
        return param.default_nonneg
    name = param.name.lower()
    return any(hint in name for hint in _NONNEG_NAME_HINTS)


class _Helpers:
    """Collects container helper functions in dependency order."""

    def __init__(self) -> None:
        self._code: "OrderedDict[str, str]" = OrderedDict()

    def expr(self, spec: TypeSpec) -> str:
        """Python expression that consumes one value of *spec* from ``fdp``."""
        kind = spec.kind
        if kind == "bytes":
            return f"fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, {INNER_LEAF_BYTES}))"
        if kind == "bytearray":
            return f"bytearray(fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, {INNER_LEAF_BYTES})))"
        if kind == "memoryview":
            return f"memoryview(fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, {INNER_LEAF_BYTES})))"
        if kind == "str":
            return (
                f"fdp.ConsumeUnicodeNoSurrogates("
                f"fdp.ConsumeIntInRange(0, {INNER_LEAF_BYTES}))"
            )
        if kind == "int":
            # A single byte is the two's-complement range [-128, 127]. Keeping
            # ints small avoids spending the whole budget in loops driven by
            # huge length/index/limit arguments.
            return "fdp.ConsumeInt(1)"
        if kind == "uint":
            return f"fdp.ConsumeIntInRange(0, {NONNEG_INT_MAX})"
        if kind == "float":
            return "fdp.ConsumeFloat()"
        if kind == "bool":
            return "fdp.ConsumeBool()"
        helper = self._helper(spec)
        return f"{helper}(fdp)"

    def _register(self, name: str, code: str) -> str:
        if name not in self._code:
            self._code[name] = code
        return name

    def _helper(self, spec: TypeSpec) -> str:
        kind = spec.kind
        name = f"_consume_{spec.tag()}"
        if kind == "list":
            elem = self.expr(spec.args[0])
            code = (
                f"def {name}(fdp):\n"
                f"    return [\n"
                f"        {elem}\n"
                f"        for _ in range(fdp.ConsumeIntInRange(0, {CONTAINER_ITEMS}))\n"
                f"    ]\n"
            )
            return self._register(name, code)
        if kind in {"set", "frozenset"}:
            elem = self.expr(spec.args[0])
            literal = (
                "{\n"
                f"        {elem}\n"
                f"        for _ in range(fdp.ConsumeIntInRange(0, {CONTAINER_ITEMS}))\n"
                "    }"
            )
            if kind == "frozenset":
                literal = f"frozenset({literal})"
            code = f"def {name}(fdp):\n    return {literal}\n"
            return self._register(name, code)
        if kind == "tuple_var":
            elem = self.expr(spec.args[0])
            code = (
                f"def {name}(fdp):\n"
                f"    return tuple(\n"
                f"        {elem}\n"
                f"        for _ in range(fdp.ConsumeIntInRange(0, {CONTAINER_ITEMS}))\n"
                f"    )\n"
            )
            return self._register(name, code)
        if kind == "tuple":
            if not spec.args:
                code = f"def {name}(fdp):\n    return ()\n"
            else:
                items = "".join(f"        {self.expr(arg)},\n" for arg in spec.args)
                code = f"def {name}(fdp):\n    return (\n{items}    )\n"
            return self._register(name, code)
        if kind == "dict":
            key_expr = self.expr(spec.args[0])
            value_expr = self.expr(spec.args[1])
            code = (
                f"def {name}(fdp):\n"
                f"    result = {{}}\n"
                f"    for _ in range(fdp.ConsumeIntInRange(0, {CONTAINER_ITEMS})):\n"
                f"        key = {key_expr}\n"
                f"        result[key] = {value_expr}\n"
                f"    return result\n"
            )
            return self._register(name, code)
        if kind == "optional":
            inner = self.expr(spec.args[0])
            code = (
                f"def {name}(fdp):\n"
                f"    if fdp.ConsumeBool():\n"
                f"        return {inner}\n"
                f"    return None\n"
            )
            return self._register(name, code)
        if kind == "union":
            # Choose a branch uniformly with one bounded integer. Evaluate the
            # branches lazily so only the selected branch consumes input.
            branches = [self.expr(arg) for arg in spec.args]
            body = [f"    choice = fdp.ConsumeIntInRange(0, {len(branches) - 1})"]
            for index, branch in enumerate(branches):
                keyword = "if" if index == 0 else "elif"
                body.append(f"    {keyword} choice == {index}:")
                body.append(f"        return {branch}")
            body.append("    raise AssertionError('unreachable')")
            code = f"def {name}(fdp):\n" + "\n".join(body) + "\n"
            return self._register(name, code)
        raise ValueError(f"Unsupported type kind: {kind}")

    def render(self) -> str:
        return "\n\n\n".join(self._code.values())


def generate_harness(candidate: Candidate, *, header_note: str | None = None) -> str:
    """Return the source code of an Atheris harness for *candidate*."""
    helpers = _Helpers()
    args: list[str] = []
    call_args: list[str] = []
    param_lines: list[str] = []
    fuzzed = candidate.fuzzed_params
    single = len(fuzzed) == 1
    for index, param in enumerate(fuzzed):
        assert param.type is not None
        var = f"arg{index}"
        expr_spec = _as_nonneg(param.type) if _param_nonneg(param) else param.type
        if single and param.type.kind == "bytes":
            expression = "data"
        elif single and param.type.kind == "bytearray":
            expression = "bytearray(data)"
        elif single and param.type.kind == "memoryview":
            expression = "memoryview(data)"
        elif single and param.type.kind == "str":
            expression = f"fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())"
        else:
            expression = helpers.expr(expr_spec)
        param_lines.append(f"    {var} = {expression}")
        if param.kind == "posonly":
            call_args.append(var)
        elif param.kind == "kwonly" or candidate.needs_keywords:
            call_args.append(f"{param.name}={var}")
        else:
            call_args.append(var)
        args.append(var)

    if candidate.mode == "method":
        assert candidate.class_name
        call = f"{_TARGET}().{candidate.function_name}({', '.join(call_args)})"
    elif candidate.mode in {"staticmethod", "classmethod"}:
        call = f"{_TARGET}.{candidate.function_name}({', '.join(call_args)})"
    else:
        call = f"{_TARGET}({', '.join(call_args)})"
    if candidate.is_async:
        call = f"{_ASYNCIO}.run({call})"

    harness_symbol = (
        candidate.function_name if candidate.mode == "function" else candidate.class_name
    )
    assert harness_symbol
    imports_by_module: dict[str, list[str]] = {
        candidate.module: [f"{harness_symbol} as {_TARGET}"]
    }
    exception_aliases: list[str] = []
    for index, exc_name in enumerate(dict.fromkeys(candidate.expected_exceptions)):
        if exc_name.startswith("builtins."):
            # Built-ins are already available in the harness namespace.
            exception_aliases.append(exc_name.split(".", 1)[1])
            continue
        alias = f"_FuzzkitExpected{index}"
        exception_aliases.append(alias)
        if ":" in exc_name:
            exc_module, exc_local = exc_name.split(":", 1)
        else:
            exc_module, exc_local = candidate.module, exc_name
        imports_by_module.setdefault(exc_module, []).append(f"{exc_local} as {alias}")
    import_lines: list[str] = []
    for module_name, parts in imports_by_module.items():
        if len(parts) == 1:
            import_lines.append(f"    from {module_name} import {parts[0]}")
        else:
            import_lines.append(f"    from {module_name} import (")
            import_lines.extend(f"        {part}," for part in parts)
            import_lines.append("    )")

    # Build the docstring separately so arbitrary user notes cannot terminate it.
    doc_lines = [
        f'"""Atheris harness for ``{_escape_docstring(candidate.entry)}``.',
        "",
        "Generated by `fuzzkit init`. Edit freely: this file belongs to you and",
        "is only overwritten when you pass --force to `fuzzkit init`.",
    ]
    if header_note:
        doc_lines.append("")
        doc_lines.append(_escape_docstring(header_note))
    doc_lines.append('"""')

    has_int = any(param.type is not None and _uses_int(param.type) for param in fuzzed)
    lines: list[str] = list(doc_lines)
    lines.append("")
    if candidate.is_async:
        lines.append(f"import asyncio as {_ASYNCIO}")
    lines.append(f"import collections.abc as {_ABC}")
    lines.append(f"import sys as {_SYS}")
    lines.append("")
    lines.append(f"import atheris as {_ATHERIS}")
    lines.append("")
    lines.append("# Instrument the imported project modules for coverage-guided fuzzing.")
    lines.append(f"with {_ATHERIS}.instrument_imports():")
    lines.extend(import_lines)
    if exception_aliases:
        lines.append("")
        lines.append(f"{_EXPECTED} = ({', '.join(exception_aliases)},)")
    helper_code = helpers.render()
    if helper_code:
        lines.append("")
        lines.append("")
        lines.append(helper_code)
    lines.append("")
    lines.append("")
    lines.append("def TestOneInput(data: bytes) -> None:")
    lines.append(f"    fdp = {_ATHERIS}.FuzzedDataProvider(data)")
    if has_int:
        lines.append(
            "    # Integers use ConsumeInt(1) ([-128, 127]); non-negative lengths,"
        )
        lines.append("    # indices and versions use a 0..16 range. Edit the bounds.")
    lines.extend(param_lines)
    # Iterators and generators are lazy: calling a function that returns one
    # does not run its body. Exhaust the result so the target really executes.
    body_indent = "        " if exception_aliases else "    "
    if exception_aliases:
        lines.append("    try:")
    lines.append(f"{body_indent}result = {call}")
    lines.append(f"{body_indent}if isinstance(result, {_ABC}.Iterator):")
    lines.append(f"{body_indent}    for _fuzzkit_item in result:")
    lines.append(f"{body_indent}        pass")
    if exception_aliases:
        lines.append(f"    except {_EXPECTED}:")
        lines.append("        # Expected validation error, not a crash.")
        lines.append("        pass")
    lines.append("")
    lines.append("")
    lines.append("def main() -> None:")
    lines.append(f"    {_ATHERIS}.Setup({_SYS}.argv, TestOneInput)")
    lines.append(f"    {_ATHERIS}.Fuzz()")
    lines.append("")
    lines.append("")
    lines.append('if __name__ == "__main__":')
    lines.append("    main()")
    lines.append("")
    return "\n".join(lines)
