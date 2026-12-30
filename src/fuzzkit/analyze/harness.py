"""Generate readable Atheris harness source files from candidates."""

from __future__ import annotations

from collections import OrderedDict

from fuzzkit.analyze.candidates import Candidate, TypeSpec

CONTAINER_ITEMS = 8
INNER_LEAF_BYTES = 32
TOP_LEVEL_LEAF_BYTES = 64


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
            return "fdp.ConsumeInt(4)"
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
        raise ValueError(f"Unsupported type kind: {kind}")

    def render(self) -> str:
        return "\n\n".join(self._code.values())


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
        if single and param.type.kind == "bytes":
            expression = "data"
        elif single and param.type.kind == "bytearray":
            expression = "bytearray(data)"
        elif single and param.type.kind == "memoryview":
            expression = "memoryview(data)"
        elif single and param.type.kind == "str":
            expression = "fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())"
        else:
            expression = helpers.expr(param.type)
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
        call = f"{candidate.class_name}().{candidate.function_name}({', '.join(call_args)})"
    elif candidate.mode in {"staticmethod", "classmethod"}:
        call = f"{candidate.class_name}.{candidate.function_name}({', '.join(call_args)})"
    else:
        call = f"{candidate.function_name}({', '.join(call_args)})"
    if candidate.is_async:
        call = f"asyncio.run({call})"

    imports = [candidate.function_name if candidate.mode == "function" else candidate.class_name]
    imports += [e for e in candidate.expected_exceptions if e not in imports]
    import_line = f"from {candidate.module} import {', '.join(str(i) for i in imports)}"

    lines: list[str] = []
    lines.append(f'"""Atheris harness for ``{candidate.entry}``.')
    lines.append("")
    lines.append("Generated by `fuzzkit init`. Edit freely: this file belongs to you and")
    lines.append("is only overwritten when you pass --force to `fuzzkit init`.")
    if header_note:
        lines.append("")
        lines.append(header_note)
    lines.append('"""')
    lines.append("")
    if candidate.is_async:
        lines.append("import asyncio")
    lines.append("import sys")
    lines.append("")
    lines.append("import atheris")
    lines.append("")
    lines.append("# Instrument the imported project modules for coverage-guided fuzzing.")
    lines.append("with atheris.instrument_imports():")
    lines.append(f"    {import_line}")
    lines.append("")
    if candidate.expected_exceptions:
        lines.append(f"EXPECTED_EXCEPTIONS = ({', '.join(candidate.expected_exceptions)},)")
        lines.append("")
    helper_code = helpers.render()
    if helper_code:
        lines.append(helper_code)
        lines.append("")
        lines.append("")
    lines.append("def TestOneInput(data: bytes) -> None:")
    lines.append("    fdp = atheris.FuzzedDataProvider(data)")
    lines.extend(param_lines)
    if candidate.expected_exceptions:
        lines.append("    try:")
        lines.append(f"        {call}")
        lines.append("    except EXPECTED_EXCEPTIONS:")
        lines.append("        # Expected validation error, not a crash.")
        lines.append("        pass")
    else:
        lines.append(f"    {call}")
    lines.append("")
    lines.append("")
    lines.append("def main() -> None:")
    lines.append("    atheris.Setup(sys.argv, TestOneInput)")
    lines.append("    atheris.Fuzz()")
    lines.append("")
    lines.append("")
    lines.append('if __name__ == "__main__":')
    lines.append("    main()")
    lines.append("")
    return "\n".join(lines)
