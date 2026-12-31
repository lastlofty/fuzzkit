import textwrap
from pathlib import Path

from fuzzkit.analyze.candidates import ParamInfo, TypeSpec, discover
from fuzzkit.analyze.harness import generate_harness


def _by_name(root: Path) -> dict:
    candidates, _ = discover(root)
    return {c.function_name: c for c in candidates}


def test_single_bytes_harness(sample_project: Path):
    source = generate_harness(_by_name(sample_project)["decode"])
    assert "from mylib.codec import (" in source
    assert "decode as _fuzzkit_target," in source
    assert "CodecError as _FuzzkitExpected0," in source
    assert "with _fuzzkit_atheris.instrument_imports():" in source
    assert "_FuzzkitExpectedExceptions = (_FuzzkitExpected0,)" in source
    assert "arg0 = data" in source
    assert (
        "    try:\n        result = _fuzzkit_target(arg0)\n"
        "        if isinstance(result, _fuzzkit_abc.Iterator):\n"
        "            _fuzzkit_items = 0\n"
        "            for _fuzzkit_item in result:\n"
        "                _fuzzkit_items += 1\n"
        "                if _fuzzkit_items >= 256:\n"
        "                    break\n"
        "    except _FuzzkitExpectedExceptions:"
    ) in source
    assert "_fuzzkit_atheris.Setup(_fuzzkit_sys.argv, TestOneInput)" in source
    assert "_fuzzkit_atheris.Fuzz()" in source
    assert 'if __name__ == "__main__":' in source
    compile(source, "harness.py", "exec")


def test_single_bytes_harness_without_expected_exceptions(tmp_path: Path):
    (tmp_path / "mod.py").write_text("def helper(value: int) -> int:\n    return value * 2\n")
    source = generate_harness(_by_name(tmp_path)["helper"])
    assert "from mod import helper as _fuzzkit_target" in source
    assert "EXPECTED_EXCEPTIONS" not in source
    assert "    arg0 = fdp.ConsumeInt(1)\n    result = _fuzzkit_target(arg0)" in source
    assert "non-negative lengths," in source
    assert "Edit the bounds." in source
    compile(source, "harness.py", "exec")


def test_integer_harness_with_module_exceptions(sample_project: Path):
    # Every function in a module that defines an exception class catches it.
    source = generate_harness(_by_name(sample_project)["helper"])
    assert "from mylib.codec import (" in source
    assert "helper as _fuzzkit_target," in source
    assert "CodecError as _FuzzkitExpected0," in source
    assert "    arg0 = fdp.ConsumeIntInRange(0, 16)" in source
    assert (
        "    try:\n        result = _fuzzkit_target(arg0)\n"
        "        if isinstance(result, _fuzzkit_abc.Iterator):\n"
        "            _fuzzkit_items = 0\n"
        "            for _fuzzkit_item in result:\n"
        "                _fuzzkit_items += 1\n"
        "                if _fuzzkit_items >= 256:\n"
        "                    break\n"
        "    except _FuzzkitExpectedExceptions:"
    ) in source
    compile(source, "harness.py", "exec")


def test_single_str_uses_whole_input(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(text: str) -> int:\n    if text == 'boom':\n        raise ValueError\n    return len(text)\n"
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    assert "arg0 = fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes())" in source
    compile(source, "harness.py", "exec")


def test_containers_generate_helpers(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            from typing import Optional

            def parse(
                mapping: dict[str, int],
                flag: Optional[bytes] = None,
                items: list[int] = None,
                pair: tuple[bytes, str] = None,
            ) -> int:
                if flag == b"boom":
                    raise ValueError("flag")
                return len(mapping) + len(items or ()) + len(pair or ())

            def parse_rest(rest: tuple[int, ...], tags: set[str]) -> int:
                return len(rest) + len(tags)
            '''
        )
    )
    candidates = _by_name(tmp_path)
    source = generate_harness(candidates["parse"])
    compile(source, "harness.py", "exec")
    assert "def _consume_dict_of_str_to_int(fdp):" in source
    assert "def _consume_optional_of_bytes(fdp):" in source
    assert "def _consume_list_of_int(fdp):" in source
    assert "def _consume_tuple2_of_bytes_and_str(fdp):" in source
    assert "arg0 = _consume_dict_of_str_to_int(fdp)" in source
    assert "arg1 = _consume_optional_of_bytes(fdp)" in source
    assert "arg2 = _consume_list_of_int(fdp)" in source
    assert "arg3 = _consume_tuple2_of_bytes_and_str(fdp)" in source
    assert "EXPECTED_EXCEPTIONS" not in source

    source_rest = generate_harness(candidates["parse_rest"])
    compile(source_rest, "harness.py", "exec")
    assert "def _consume_tuple_var_of_int(fdp):" in source_rest
    assert "def _consume_set_of_str(fdp):" in source_rest
    assert "arg0 = _consume_tuple_var_of_int(fdp)" in source_rest
    assert "arg1 = _consume_set_of_str(fdp)" in source_rest


def test_nested_containers_are_ordered(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(values: list[list[bytes]]) -> int:\n    return len(values)\n"
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    compile(source, "harness.py", "exec")
    outer = source.index("def _consume_list_of_list_of_bytes(fdp):")
    inner = source.index("def _consume_list_of_bytes(fdp):")
    assert inner < outer  # helper defined before use


def test_set_dict_optional_and_scalars(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            from typing import Optional

            def parse(
                values: set[int],
                ratio: float,
                enabled: bool,
                maybe: Optional[dict[bytes, list[str]]] = None,
            ) -> int:
                return len(values)
            '''
        )
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    compile(source, "harness.py", "exec")
    assert "fdp.ConsumeFloat()" in source
    assert "fdp.ConsumeBool()" in source
    assert "def _consume_set_of_int(fdp):" in source
    assert "def _consume_optional_of_dict_of_bytes_to_list_of_str(fdp):" in source
    assert "def _consume_dict_of_bytes_to_list_of_str(fdp):" in source


def test_kwonly_arguments_are_passed_by_keyword(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(data: bytes, *, limit: int = 4) -> int:\n    return len(data) + limit\n"
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    compile(source, "harness.py", "exec")
    assert "    arg1 = fdp.ConsumeIntInRange(0, 16)" in source
    assert "_fuzzkit_target(arg0, limit=arg1)" in source


def test_method_and_static_harness_calls(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            class Codec:
                def decode(self, data: bytes) -> str:
                    return data.decode()

                @staticmethod
                def parse(data: bytes) -> int:
                    return len(data)

                @classmethod
                def build(cls, data: bytes) -> bytes:
                    return data
            '''
        )
    )
    candidates = _by_name(tmp_path)
    method = generate_harness(candidates["decode"])
    assert "from mod import Codec as _fuzzkit_target\n" in method
    assert "_fuzzkit_target().decode(arg0)" in method
    compile(method, "harness.py", "exec")
    static = generate_harness(candidates["parse"])
    assert "_fuzzkit_target.parse(arg0)" in static
    assert "from mod import Codec as _fuzzkit_target\n" in static
    compile(static, "harness.py", "exec")
    klass = generate_harness(candidates["build"])
    assert "_fuzzkit_target.build(arg0)" in klass
    compile(klass, "harness.py", "exec")


def test_async_function_and_method_harnesses(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            class Codec:
                async def decode(self, data: bytes) -> str:
                    return data.decode()

            class Worker:
                @staticmethod
                async def parse(data: bytes) -> int:
                    return len(data)

            async def fetch(data: bytes) -> bytes:
                return data
            '''
        )
    )
    candidates = _by_name(tmp_path)
    fetch = generate_harness(candidates["fetch"])
    assert (
        "import asyncio as _fuzzkit_asyncio\n"
        "import collections.abc as _fuzzkit_abc\n"
        "import sys as _fuzzkit_sys"
    ) in fetch
    assert "    result = _fuzzkit_asyncio.run(_fuzzkit_target(arg0))" in fetch
    compile(fetch, "harness.py", "exec")

    method = generate_harness(candidates["decode"])
    assert "_fuzzkit_asyncio.run(_fuzzkit_target().decode(arg0))" in method
    compile(method, "harness.py", "exec")

    static = generate_harness(candidates["parse"])
    assert "_fuzzkit_asyncio.run(_fuzzkit_target.parse(arg0))" in static
    compile(static, "harness.py", "exec")


def test_async_harness_keeps_expected_exceptions(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            class FetchError(ValueError):
                pass

            async def fetch(data: bytes) -> bytes:
                if data == b"boom":
                    raise FetchError("boom")
                return data
            '''
        )
    )
    source = generate_harness(_by_name(tmp_path)["fetch"])
    assert "from mod import (" in source
    assert "fetch as _fuzzkit_target," in source
    assert "FetchError as _FuzzkitExpected0," in source
    assert "_FuzzkitExpectedExceptions = (_FuzzkitExpected0,)" in source
    assert (
        "    try:\n        result = _fuzzkit_asyncio.run(_fuzzkit_target(arg0))\n"
        "        if isinstance(result, _fuzzkit_abc.Iterator):\n"
        "            _fuzzkit_items = 0\n"
        "            for _fuzzkit_item in result:\n"
        "                _fuzzkit_items += 1\n"
        "                if _fuzzkit_items >= 256:\n"
        "                    break\n"
        "        if isinstance(result, _fuzzkit_abc.AsyncIterator):\n"
        "            _fuzzkit_asyncio.run(_fuzzkit_drain_async(result))\n"
        "    except _FuzzkitExpectedExceptions:"
    ) in source
    compile(source, "harness.py", "exec")


def test_async_harness_runs_coroutine_and_catches_expected_errors(tmp_path: Path, monkeypatch):
    import contextlib
    import sys
    import types

    (tmp_path / "async_mod.py").write_text(
        textwrap.dedent(
            '''\
            class AsyncBoom(ValueError):
                pass

            async def parse(data: bytes) -> int:
                if data == b"x":
                    raise AsyncBoom("x")
                return len(data)
            '''
        )
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    fake_atheris = types.ModuleType("atheris")
    fake_atheris.instrument_imports = contextlib.nullcontext  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = lambda data: data  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "async_mod", raising=False)
    namespace: dict = {"__name__": "async_harness_under_test"}
    exec(compile(source, "harness.py", "exec"), namespace)
    # Returns normally: proves asyncio.run actually awaited the coroutine.
    namespace["TestOneInput"](b"abc")
    # Expected validation error propagates from the coroutine and is caught.
    namespace["TestOneInput"](b"x")
    monkeypatch.delitem(sys.modules, "async_mod", raising=False)


def test_header_note_is_embedded(tmp_path: Path):
    (tmp_path / "mod.py").write_text("def parse(data: bytes) -> int:\n    return len(data)\n")
    source = generate_harness(_by_name(tmp_path)["parse"], header_note="Custom note\nsecond line")
    assert "Custom note\nsecond line" in source
    assert source.startswith('"""Atheris harness for ``mod:parse``.')


def test_harness_accepts_hand_built_candidate():
    from fuzzkit.analyze.candidates import Candidate

    candidate = Candidate(
        name="parse-data",
        qualname="parse",
        module="pkg.mod",
        file="pkg/mod.py",
        lineno=1,
        params=[ParamInfo("data", TypeSpec("bytes"))],
    )
    source = generate_harness(candidate)
    assert "from pkg.mod import parse as _fuzzkit_target" in source
    assert "_fuzzkit_target(arg0)" in source
    compile(source, "harness.py", "exec")


def test_skipped_positional_uses_keyword_arguments(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def parse_kw(data: bytes, mode: object = None, verbose: bool = False) -> int:
                return len(data) + int(verbose)

            def parse_mixed(
                data: bytes, /, extra: bytes, mode: object = None, flag: bool = False
            ) -> int:
                return len(data) + len(extra) + int(flag)
            '''
        ),
        encoding="utf-8",
    )
    candidates = _by_name(tmp_path)
    source = generate_harness(candidates["parse_kw"])
    compile(source, "harness.py", "exec")
    assert "arg0 = fdp.ConsumeBytes(" in source
    assert "_fuzzkit_target(data=arg0, verbose=arg1)" in source

    source = generate_harness(candidates["parse_mixed"])
    compile(source, "harness.py", "exec")
    assert "_fuzzkit_target(arg0, extra=arg1, flag=arg2)" in source


def test_bytearray_memoryview_frozenset_and_empty_tuple(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def parse_views(
                data: bytearray, view: memoryview, tags: frozenset[str]
            ) -> int:
                return len(data) + len(view) + len(tags)

            def parse_one(data: memoryview) -> int:
                return len(data)

            def parse_tuple(empty: tuple[()], extra: str, flag: bool = False) -> int:
                return len(empty) + len(extra) + int(flag)
            '''
        ),
        encoding="utf-8",
    )
    candidates = _by_name(tmp_path)
    source = generate_harness(candidates["parse_views"])
    compile(source, "harness.py", "exec")
    assert "def _consume_frozenset_of_str(fdp):" in source
    assert "return frozenset({" in source
    assert "arg0 = bytearray(fdp.ConsumeBytes(" in source
    assert "arg1 = memoryview(fdp.ConsumeBytes(" in source
    assert "arg2 = _consume_frozenset_of_str(fdp)" in source
    assert "_fuzzkit_target(arg0, arg1, arg2)" in source

    source = generate_harness(candidates["parse_one"])
    compile(source, "harness.py", "exec")
    assert "arg0 = memoryview(data)" in source
    assert "_fuzzkit_target(arg0)" in source

    source = generate_harness(candidates["parse_tuple"])
    compile(source, "harness.py", "exec")
    assert "def _consume_tuple(fdp):" in source
    assert "return ()" in source
    assert "arg0 = _consume_tuple(fdp)" in source


def test_harness_aliases_target_names_that_collide_with_harness_globals(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            class EXPECTED_EXCEPTIONS(ValueError):
                pass

            def main(data: bytes) -> int:
                if data == b"x":
                    raise EXPECTED_EXCEPTIONS("x")
                return len(data)

            def sys(data: bytes) -> int:
                return len(data)

            def atheris(data: bytes) -> int:
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates = _by_name(tmp_path)
    main_harness = generate_harness(candidates["main"])
    assert "main as _fuzzkit_target," in main_harness
    assert "EXPECTED_EXCEPTIONS as _FuzzkitExpected0," in main_harness
    assert "def main() -> None:" in main_harness
    compile(main_harness, "harness.py", "exec")
    atheris_harness = generate_harness(candidates["atheris"])
    sys_harness = generate_harness(candidates["sys"])
    assert "atheris as _fuzzkit_target," in atheris_harness
    assert "sys as _fuzzkit_target," in sys_harness
    for candidate in candidates.values():
        compile(generate_harness(candidate), "harness.py", "exec")


def test_harness_does_not_shadow_harness_main_when_target_is_main(tmp_path: Path, monkeypatch):
    import contextlib
    import sys
    import types

    (tmp_path / "mod.py").write_text(
        "def main(data: bytes) -> int:\n    return len(data)\n", encoding="utf-8"
    )
    source = generate_harness(_by_name(tmp_path)["main"])
    fake_atheris = types.ModuleType("atheris")
    fake_atheris.instrument_imports = contextlib.nullcontext  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = lambda data: data  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "mod", raising=False)
    namespace: dict = {"__name__": "harness_under_test"}
    exec(compile(source, "harness.py", "exec"), namespace)
    assert callable(namespace["main"])
    namespace["TestOneInput"](b"abc")
    monkeypatch.delitem(sys.modules, "mod", raising=False)


def test_harness_header_note_cannot_break_docstring(tmp_path: Path):
    import ast

    (tmp_path / "mod.py").write_text(
        "def parse(data: bytes) -> int:\n    return len(data)\n", encoding="utf-8"
    )
    note = 'ends with """ and a backslash \\'
    source = generate_harness(_by_name(tmp_path)["parse"], header_note=note)
    ast.parse(source)
    compile(source, "harness.py", "exec")
    assert "Atheris harness for" in source


def test_generated_int_bounds_are_small_and_documented(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def parse(
                data: bytes,
                value: int,
                count: int,
                origin: tuple[int, int] = (1, 0),
            ) -> int:
                return len(data) + value + count
            '''
        ),
        encoding="utf-8",
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    assert "arg1 = fdp.ConsumeInt(1)" in source  # signed, no name/default hint
    assert "arg2 = fdp.ConsumeIntInRange(0, 16)" in source  # "count" hint
    assert "def _consume_tuple2_of_uint_and_uint(fdp):" in source
    assert "arg3 = _consume_tuple2_of_uint_and_uint(fdp)" in source
    assert "fdp.ConsumeIntInRange(0, 16)," in source  # non-negative tuple default
    assert "ConsumeInt(4)" not in source
    assert "edit the bounds" in source.lower()
    compile(source, "harness.py", "exec")


def test_negative_default_keeps_signed_int(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(data: bytes, delta: int = -1) -> int:\n    return len(data) + delta\n",
        encoding="utf-8",
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    assert "arg1 = fdp.ConsumeInt(1)" in source
    assert "ConsumeIntInRange(0, 16)" not in source


def test_union_harness_selects_branches_and_runs(tmp_path: Path, monkeypatch):
    import contextlib
    import sys
    import types

    (tmp_path / "union_mod.py").write_text(
        textwrap.dedent(
            '''\
            seen = []

            def parse(data: str | bytes) -> int:
                seen.append(type(data))
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidate = _by_name(tmp_path)["parse"]
    assert candidate.params[0].type is not None
    assert candidate.params[0].type.kind == "union"
    source = generate_harness(candidate)
    assert "def _consume_union_of_str_or_bytes(fdp):" in source
    assert "choice = fdp.ConsumeIntInRange(0, 1)" in source
    compile(source, "harness.py", "exec")

    branches: list[int] = []

    class FakeFDP:
        def __init__(self, data: bytes) -> None:
            self.data = data

        def ConsumeIntInRange(self, low: int, high: int) -> int:
            assert low == 0
            if high == 1:
                return branches.pop(0)
            return 0

        def ConsumeUnicodeNoSurrogates(self, size: int) -> str:
            return "héllo"

        def ConsumeBytes(self, size: int) -> bytes:
            return b"\x00\xff"

    fake_atheris = types.ModuleType("atheris")
    fake_atheris.instrument_imports = contextlib.nullcontext  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = FakeFDP  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "union_mod", raising=False)
    namespace: dict = {"__name__": "union_harness_under_test"}
    exec(compile(source, "harness.py", "exec"), namespace)
    branches[:] = [0]
    namespace["TestOneInput"](b"")
    branches[:] = [1]
    namespace["TestOneInput"](b"")
    module = sys.modules["union_mod"]
    assert module.seen == [str, bytes]  # type: ignore[attr-defined]
    monkeypatch.delitem(sys.modules, "union_mod", raising=False)


def test_harness_exhausts_returned_iterator(tmp_path: Path, monkeypatch):
    import contextlib
    import sys
    import types

    (tmp_path / "iter_mod.py").write_text(
        textwrap.dedent(
            '''\
            seen = []

            def _generate(data: bytes):
                for byte in data:
                    seen.append(byte)
                    yield byte

            def tokenize(data: bytes) -> object:
                return _generate(data)
            '''
        ),
        encoding="utf-8",
    )
    candidate = _by_name(tmp_path)["tokenize"]
    source = generate_harness(candidate)
    assert "for _fuzzkit_item in result:" in source
    compile(source, "harness.py", "exec")

    fake_atheris = types.ModuleType("atheris")
    fake_atheris.instrument_imports = contextlib.nullcontext  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = lambda data: data  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "iter_mod", raising=False)
    namespace: dict = {"__name__": "iter_harness_under_test"}
    exec(compile(source, "harness.py", "exec"), namespace)
    namespace["TestOneInput"](b"abc")
    module = sys.modules["iter_mod"]
    assert module.seen == [97, 98, 99]  # type: ignore[attr-defined]
    monkeypatch.delitem(sys.modules, "iter_mod", raising=False)


def test_harness_catches_builtin_expected_exceptions(tmp_path: Path, monkeypatch):
    import contextlib
    import sys
    import types

    (tmp_path / "builtin_err_mod.py").write_text(
        textwrap.dedent(
            '''\
            def parse(data: bytes) -> int:
                raise ValueError("bad input")
            '''
        ),
        encoding="utf-8",
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    assert "_FuzzkitExpectedExceptions = (ValueError,)" in source
    assert "ValueError as" not in source
    compile(source, "harness.py", "exec")

    fake_atheris = types.ModuleType("atheris")
    fake_atheris.instrument_imports = contextlib.nullcontext  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = lambda data: data  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "builtin_err_mod", raising=False)
    namespace: dict = {"__name__": "builtin_err_harness_under_test"}
    exec(compile(source, "harness.py", "exec"), namespace)
    namespace["TestOneInput"](b"abc")  # must not raise
    monkeypatch.delitem(sys.modules, "builtin_err_mod", raising=False)


def test_harness_imports_foreign_expected_exceptions(tmp_path: Path, monkeypatch):
    import contextlib
    import sys
    import types

    pkg = tmp_path / "extpkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "errors.py").write_text(
        "class DomainError(ValueError):\n    pass\n", encoding="utf-8"
    )
    (pkg / "impl.py").write_text(
        "from .errors import DomainError\n\n"
        "def parse_impl(data: bytes) -> int:\n"
        "    if not data:\n"
        "        raise DomainError('empty')\n"
        "    return len(data)\n",
        encoding="utf-8",
    )
    (pkg / "api.py").write_text(
        "from .impl import parse_impl\n\n"
        "def parse(data: bytes) -> int:\n"
        "    return parse_impl(data)\n",
        encoding="utf-8",
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    assert "from extpkg.errors import DomainError as _FuzzkitExpected0" in source
    assert "_FuzzkitExpectedExceptions = (_FuzzkitExpected0,)" in source
    compile(source, "harness.py", "exec")

    fake_atheris = types.ModuleType("atheris")
    fake_atheris.instrument_imports = contextlib.nullcontext  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = lambda data: data  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    monkeypatch.syspath_prepend(str(tmp_path))
    for name in ("extpkg", "extpkg.errors", "extpkg.impl", "extpkg.api"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    namespace: dict = {"__name__": "foreign_exc_harness_under_test"}
    exec(compile(source, "harness.py", "exec"), namespace)
    namespace["TestOneInput"](b"")
    namespace["TestOneInput"](b"abc")
    for name in ("extpkg", "extpkg.errors", "extpkg.impl", "extpkg.api"):
        monkeypatch.delitem(sys.modules, name, raising=False)


def test_harness_bounds_infinite_iterator_and_drains_async_iterator(
    tmp_path: Path, monkeypatch
):
    import contextlib
    import sys
    import types

    (tmp_path / "iter_bound_mod.py").write_text(
        textwrap.dedent(
            '''\
            seen = []
            last = None


            class Counter:
                def __init__(self) -> None:
                    self.n = 0

                def __iter__(self):
                    return self

                def __next__(self) -> int:
                    self.n += 1
                    return self.n


            def infinite(data: bytes) -> object:
                global last
                last = Counter()
                return last


            async def _agen():
                value = 0
                while True:
                    value += 1
                    seen.append(value)
                    yield value


            async def stream(data: bytes) -> object:
                return _agen()
            '''
        ),
        encoding="utf-8",
    )
    fake_atheris = types.ModuleType("atheris")
    fake_atheris.instrument_imports = contextlib.nullcontext  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = lambda data: data  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    monkeypatch.syspath_prepend(str(tmp_path))
    candidates = _by_name(tmp_path)
    assert candidates["infinite"].is_async is False
    assert candidates["stream"].is_async is True

    source = generate_harness(candidates["infinite"])
    assert "_fuzzkit_items >= 256" in source
    namespace: dict = {"__name__": "iter_bound_harness_under_test"}
    monkeypatch.delitem(sys.modules, "iter_bound_mod", raising=False)
    exec(compile(source, "harness.py", "exec"), namespace)
    namespace["TestOneInput"](b"x")
    module = sys.modules["iter_bound_mod"]
    assert module.last.n == 256  # type: ignore[attr-defined]

    source = generate_harness(candidates["stream"])
    assert "async def _fuzzkit_drain_async(iterator):" in source
    assert "isinstance(result, _fuzzkit_abc.AsyncIterator)" in source
    assert "_fuzzkit_asyncio.run(_fuzzkit_drain_async(result))" in source
    namespace = {"__name__": "async_iter_harness_under_test"}
    monkeypatch.delitem(sys.modules, "iter_bound_mod", raising=False)
    exec(compile(source, "harness.py", "exec"), namespace)
    namespace["TestOneInput"](b"x")
    module = sys.modules["iter_bound_mod"]
    assert max(module.seen) == 256  # type: ignore[attr-defined]


def test_nonneg_name_hints_match_whole_tokens(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def parse(report: int, purpose: int, start_pos: int, min_len: int) -> int:
                return report + purpose + start_pos + min_len
            '''
        ),
        encoding="utf-8",
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    assert "    arg0 = fdp.ConsumeInt(1)" in source  # report: not "port"
    assert "    arg1 = fdp.ConsumeInt(1)" in source  # purpose: not "pos"
    assert "    arg2 = fdp.ConsumeIntInRange(0, 16)" in source  # start_pos
    assert "    arg3 = fdp.ConsumeIntInRange(0, 16)" in source  # min_len
    compile(source, "harness.py", "exec")


def test_negative_unary_default_overrides_name_hint(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(data: bytes, offset: int = -1) -> int:\n"
        "    return len(data) + offset\n",
        encoding="utf-8",
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    assert "    arg1 = fdp.ConsumeInt(1)" in source
    assert "ConsumeIntInRange(0, 16)" not in source


def _fake_atheris_for_http(monkeypatch, tmp_path: Path):
    import contextlib
    import sys
    import types

    class FakeFDP:
        def __init__(self, data: bytes) -> None:
            self.data = data

        def ConsumeIntInRange(self, low: int, high: int) -> int:
            return low

        def ConsumeBool(self) -> bool:
            return False

        def ConsumeUnicodeNoSurrogates(self, size: int) -> str:
            return "x"

        def ConsumeBytes(self, size: int) -> bytes:
            return self.data

    fake_atheris = types.ModuleType("atheris")
    fake_atheris.instrument_imports = contextlib.nullcontext  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = FakeFDP  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    monkeypatch.syspath_prepend(str(tmp_path))
    return sys, types


def test_http_asgi_harness_invokes_app_and_propagates_errors(tmp_path: Path, monkeypatch):
    import pytest

    sys, types = _fake_atheris_for_http(monkeypatch, tmp_path)

    class FakeFastAPI:
        def __init__(self, *args, **kwargs):
            self.requests = []
            self.fail = False

        async def __call__(self, scope, receive, send):
            body = b""
            while True:
                message = await receive()
                if message["type"] == "http.request":
                    body += message.get("body", b"")
                    if not message.get("more_body", False):
                        break
            self.requests.append((scope, body))
            if self.fail:
                raise RuntimeError("view bug")
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

    stub = types.ModuleType("fastapi")
    stub.FastAPI = FakeFastAPI  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fastapi", stub)
    (tmp_path / "asgi_web.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n", encoding="utf-8"
    )

    candidates, _ = discover(tmp_path)
    app = next(c for c in candidates if c.kind == "http")
    source = generate_harness(app)
    assert "import asyncio as _fuzzkit_asyncio" in source
    assert "async def _fuzzkit_call_asgi(" in source
    assert "from asgi_web import app as _fuzzkit_target" in source
    compile(source, "harness.py", "exec")

    sys.modules.pop("asgi_web", None)
    namespace: dict = {"__name__": "asgi_harness_under_test"}
    exec(compile(source, "harness.py", "exec"), namespace)
    namespace["TestOneInput"](b"POSTDATA")
    module = sys.modules["asgi_web"]
    assert len(module.app.requests) == 1
    scope, body = module.app.requests[0]
    assert scope["type"] == "http"
    assert scope["method"] == "GET"
    assert scope["path"] == "/"
    assert scope["query_string"] == b""
    assert scope["app"] is module.app
    assert body == b"POSTDATA"

    module.app.fail = True
    with pytest.raises(RuntimeError, match="view bug"):
        namespace["TestOneInput"](b"x")
    sys.modules.pop("asgi_web", None)


def test_http_wsgi_harness_invokes_app_and_propagates_errors(tmp_path: Path, monkeypatch):
    import pytest

    sys, types = _fake_atheris_for_http(monkeypatch, tmp_path)

    class FakeFlask:
        def __init__(self, *args, **kwargs):
            self.config = {}
            self.requests = []
            self.fail = False

        def __call__(self, environ, start_response):
            self.requests.append(environ)
            if self.fail:
                raise RuntimeError("view bug")
            self.body = environ["wsgi.input"].read()
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [self.body]

    stub = types.ModuleType("flask")
    stub.Flask = FakeFlask  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "flask", stub)
    (tmp_path / "wsgi_web.py").write_text(
        "from flask import Flask\n\napplication = Flask(__name__)\n", encoding="utf-8"
    )

    candidates, _ = discover(tmp_path)
    app = next(c for c in candidates if c.kind == "http")
    source = generate_harness(app)
    assert "import io as _fuzzkit_io" in source
    assert "def _fuzzkit_call_wsgi(" in source
    assert "from wsgi_web import application as _fuzzkit_target" in source
    compile(source, "harness.py", "exec")

    sys.modules.pop("wsgi_web", None)
    namespace: dict = {"__name__": "wsgi_harness_under_test"}
    exec(compile(source, "harness.py", "exec"), namespace)
    module = sys.modules["wsgi_web"]
    assert module.application.config["PROPAGATE_EXCEPTIONS"] is True
    namespace["TestOneInput"](b"BODYDATA")
    assert len(module.application.requests) == 1
    environ = module.application.requests[0]
    assert environ["REQUEST_METHOD"] == "GET"
    assert environ["PATH_INFO"] == "/"
    assert environ["QUERY_STRING"] == ""
    assert environ["CONTENT_LENGTH"] == "8"
    assert module.application.body == b"BODYDATA"

    module.application.fail = True
    with pytest.raises(RuntimeError, match="view bug"):
        namespace["TestOneInput"](b"x")
    sys.modules.pop("wsgi_web", None)
