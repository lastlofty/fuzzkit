import textwrap
from pathlib import Path

from fuzzkit.analyze.candidates import ParamInfo, TypeSpec, discover
from fuzzkit.analyze.harness import generate_harness


def _by_name(root: Path) -> dict:
    candidates, _ = discover(root)
    return {c.function_name: c for c in candidates}


def test_single_bytes_harness(sample_project: Path):
    source = generate_harness(_by_name(sample_project)["decode"])
    assert "from mylib.codec import decode as _fuzzkit_target, CodecError as _FuzzkitExpected0" in source
    assert "with _fuzzkit_atheris.instrument_imports():" in source
    assert "_FuzzkitExpectedExceptions = (_FuzzkitExpected0,)" in source
    assert "arg0 = data" in source
    assert "    try:\n        _fuzzkit_target(arg0)\n    except _FuzzkitExpectedExceptions:" in source
    assert "_fuzzkit_atheris.Setup(_fuzzkit_sys.argv, TestOneInput)" in source
    assert "_fuzzkit_atheris.Fuzz()" in source
    assert 'if __name__ == "__main__":' in source
    compile(source, "harness.py", "exec")


def test_single_bytes_harness_without_expected_exceptions(tmp_path: Path):
    (tmp_path / "mod.py").write_text("def helper(value: int) -> int:\n    return value * 2\n")
    source = generate_harness(_by_name(tmp_path)["helper"])
    assert "from mod import helper as _fuzzkit_target" in source
    assert "EXPECTED_EXCEPTIONS" not in source
    assert "    arg0 = fdp.ConsumeInt(1)\n    _fuzzkit_target(arg0)" in source
    compile(source, "harness.py", "exec")


def test_integer_harness_with_module_exceptions(sample_project: Path):
    # Every function in a module that defines an exception class catches it.
    source = generate_harness(_by_name(sample_project)["helper"])
    assert "from mylib.codec import helper as _fuzzkit_target, CodecError as _FuzzkitExpected0" in source
    assert "    arg0 = fdp.ConsumeInt(1)" in source
    assert "    try:\n        _fuzzkit_target(arg0)\n    except _FuzzkitExpectedExceptions:" in source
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
    assert "    arg1 = fdp.ConsumeInt(1)" in source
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
    assert "import asyncio as _fuzzkit_asyncio\nimport sys as _fuzzkit_sys" in fetch
    assert "    _fuzzkit_asyncio.run(_fuzzkit_target(arg0))" in fetch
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
    assert "from mod import fetch as _fuzzkit_target, FetchError as _FuzzkitExpected0" in source
    assert "_FuzzkitExpectedExceptions = (_FuzzkitExpected0,)" in source
    assert "    try:\n        _fuzzkit_asyncio.run(_fuzzkit_target(arg0))\n    except _FuzzkitExpectedExceptions:" in source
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
    assert "from mod import main as _fuzzkit_target" in main_harness
    assert "EXPECTED_EXCEPTIONS as _FuzzkitExpected0" in main_harness
    assert "def main() -> None:" in main_harness
    compile(main_harness, "harness.py", "exec")
    assert "from mod import sys as _fuzzkit_target" in generate_harness(candidates["sys"])
    assert "from mod import atheris as _fuzzkit_target" in generate_harness(candidates["atheris"])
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
            def parse(data: bytes, start: int, limit: int | None = None) -> int:
                return len(data) + start
            '''
        ),
        encoding="utf-8",
    )
    source = generate_harness(_by_name(tmp_path)["parse"])
    assert "fdp.ConsumeInt(1)" in source
    assert "ConsumeInt(4)" not in source
    assert "edit the bounds" in source.lower()
    compile(source, "harness.py", "exec")
