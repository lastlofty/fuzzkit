import ast
import textwrap
from pathlib import Path

import pytest

from fuzzkit.analyze.candidates import (
    Candidate,
    ParamInfo,
    TypeSpec,
    assign_unique_names,
    collect_test_references,
    discover,
    iter_python_files,
    module_name_for,
    resolve_annotation,
)


def _spec(expr: str, aliases: dict[str, str] | None = None) -> TypeSpec | None:
    node = ast.parse(expr, mode="eval").body
    return resolve_annotation(node, aliases or {})


ALIASES = {
    "Optional": "typing.Optional",
    "Union": "typing.Union",
    "List": "typing.List",
    "Dict": "typing.Dict",
    "Set": "typing.Set",
    "Tuple": "typing.Tuple",
    "Sequence": "collections.abc.Sequence",
    "Mapping": "collections.abc.Mapping",
    "Final": "typing.Final",
}


@pytest.mark.parametrize(
    ("expr", "kind", "described"),
    [
        ("bytes", "bytes", "bytes"),
        ("bytearray", "bytearray", "bytearray"),
        ("memoryview", "memoryview", "memoryview"),
        ("str", "str", "str"),
        ("int", "int", "int"),
        ("float", "float", "float"),
        ("bool", "bool", "bool"),
        ("list[bytes]", "list", "list[bytes]"),
        ("List[int]", "list", "list[int]"),
        ("list", "list", "list[str]"),
        ("Sequence[bytes]", "list", "list[bytes]"),
        ("set[int]", "set", "set[int]"),
        ("frozenset[str]", "frozenset", "frozenset[str]"),
        ("Set[bytes]", "set", "set[bytes]"),
        ("tuple[int, str]", "tuple", "tuple[int, str]"),
        ("Tuple[int, ...]", "tuple_var", "tuple[int, ...]"),
        ("tuple", "tuple_var", "tuple[str, ...]"),
        ("dict[str, int]", "dict", "dict[str, int]"),
        ("Dict[bytes, list[str]]", "dict", "dict[bytes, list[str]]"),
        ("Mapping[str, float]", "dict", "dict[str, float]"),
        ("dict", "dict", "dict[str, str]"),
        ("dict[tuple[int, ...], int]", "dict", "dict[tuple[int, ...], int]"),
        ("Optional[int]", "optional", "optional[int]"),
        ("int | None", "optional", "optional[int]"),
        ("None | str", "optional", "optional[str]"),
        ("Optional[Optional[bytes]]", "optional", "optional[bytes]"),
        ("Union[int, None]", "optional", "optional[int]"),
        ("int | str", "union", "int | str"),
        ("Union[int, str]", "union", "int | str"),
        ("Union[int, str, None]", "optional", "optional[int | str]"),
        ("str | bytes | None", "optional", "optional[str | bytes]"),
        ("Union[int, int, None]", "optional", "optional[int]"),
        ("int | int", "int", "int"),
        ("int | Optional[str]", "optional", "optional[int | str]"),
        ("Optional[int | bytes] | str", "optional", "optional[int | bytes | str]"),
        ("Final[int]", "int", "int"),
        ('"list[bytes]"', "list", "list[bytes]"),
        ("'Optional[int]'", "optional", "optional[int]"),
    ],
)
def test_resolve_annotation_ok(expr: str, kind: str, described: str):
    spec = _spec(expr, ALIASES)
    assert spec is not None
    assert spec.kind == kind
    assert spec.describe() == described


@pytest.mark.parametrize(
    "expr",
    [
        "dict[list[int], int]",
        "dict[tuple[tuple[int, ...], ...], int]",
        "set[list[int]]",
        "tuple[list[int], ...]",
        "tuple[int, list[int]]",
        "SomethingElse",
        "Any",
        "Literal['a']",
        "Callable[[int], str]",
        "typing.NoSuchThing",
        '"not valid python !!"',
    ],
)
def test_resolve_annotation_unsupported(expr: str):
    assert _spec(expr, {**ALIASES, "Any": "typing.Any", "Literal": "typing.Literal", "Callable": "typing.Callable"}) is None


def test_resolve_none_node():
    assert resolve_annotation(None, {}) is None
    node = ast.parse("None", mode="eval").body
    spec = resolve_annotation(node, {})
    assert spec is not None and spec.kind == "none"


def test_typespec_helpers():
    list_of_optional = TypeSpec("list", (TypeSpec("optional", (TypeSpec("int"),)),))
    assert list_of_optional.depth() == 2
    assert list_of_optional.leaf_count() == 1
    assert list_of_optional.is_hashable() is False
    assert list_of_optional.tag() == "list_of_optional_of_int"
    assert TypeSpec("tuple", (TypeSpec("int"), TypeSpec("str"))).is_hashable() is True
    assert TypeSpec("tuple_var", (TypeSpec("list", (TypeSpec("int"),)),)).is_hashable() is False
    assert TypeSpec("dict", (TypeSpec("str"), TypeSpec("int"))).tag() == "dict_of_str_to_int"
    union = TypeSpec("union", (TypeSpec("str"), TypeSpec("bytes")))
    assert union.describe() == "str | bytes"
    assert union.tag() == "union_of_str_or_bytes"
    assert union.is_scalar is True
    assert union.depth() == 0
    assert union.is_hashable() is True
    assert TypeSpec("union", (TypeSpec("str"), TypeSpec("list", (TypeSpec("int"),)))).is_scalar is False
    assert (
        TypeSpec("union", (TypeSpec("str"), TypeSpec("list", (TypeSpec("int"),)))).is_hashable()
        is False
    )


def test_iter_python_files_filters(sample_project: Path):
    files = [p.relative_to(sample_project).as_posix() for p in iter_python_files(sample_project)]
    assert files == ["src/mylib/__init__.py", "src/mylib/codec.py"]
    # non-package directories and cache dirs are skipped
    bad = sample_project / "my-tool" / "x.py"
    bad.parent.mkdir()
    bad.write_text("def f(x: bytes): pass\n")
    hidden = sample_project / ".hidden" / "y.py"
    hidden.parent.mkdir()
    hidden.write_text("def g(x: bytes): pass\n")
    nested = [p.relative_to(sample_project).as_posix() for p in iter_python_files(sample_project)]
    assert "my-tool/x.py" not in nested
    assert ".hidden/y.py" not in nested


def test_module_name_for(sample_project: Path):
    assert module_name_for(sample_project, sample_project / "src/mylib/codec.py") == "mylib.codec"
    assert module_name_for(sample_project, sample_project / "src/mylib/__init__.py") == "mylib"
    flat = sample_project / "flatpkg" / "mod.py"
    flat.parent.mkdir()
    flat.write_text("")
    # src/ exists, but this file is not under src/, so keep the full path
    assert module_name_for(sample_project, flat) == "flatpkg.mod"


def test_discover_sample(sample_project: Path):
    candidates, excluded = discover(sample_project, include_excluded=True)
    assert [c.qualname for c in candidates] == ["decode", "helper", "fetch"]

    decode = candidates[0]
    assert decode.module == "mylib.codec"
    assert decode.entry == "mylib.codec:decode"
    assert decode.file == "src/mylib/codec.py"
    assert decode.mode == "function"
    assert decode.expected_exceptions == ["CodecError"]
    assert decode.signature == "data: bytes"
    assert "public API" in decode.reasons
    assert "in __all__" in decode.reasons
    assert "called from tests" in decode.reasons
    assert "scalar arguments" in decode.reasons
    assert decode.score > candidates[1].score
    assert decode.branches >= 2
    assert decode.function_name == "decode"
    payload = decode.to_dict()
    assert payload["entry"] == "mylib.codec:decode"
    assert payload["params"][0] == {"name": "data", "type": "bytes", "kind": "positional", "fuzzed": True}

    helper = candidates[1]
    assert helper.expected_exceptions == ["CodecError"]
    assert helper.params[0].has_default is True
    assert helper.is_async is False
    assert "called from tests" not in helper.reasons  # not referenced in test_codec.py

    fetch = candidates[2]
    assert fetch.entry == "mylib.codec:fetch"
    assert fetch.is_async is True
    assert fetch.to_dict()["is_async"] is True

    reasons = {e.qualname: e.reason for e in excluded}
    assert reasons["_private_parse"] == "private"
    assert "io/network/db" in reasons["reads_file"]
    assert "open" in reasons["reads_file"]
    assert reasons["no_annotation"] == "unannotated parameter 'data'"
    assert "too many parameters" in reasons["fanned"]


def test_discover_handles_syntax_errors_and_skips_broken(tmp_path: Path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "bad.py").write_text("def broken(:\n")
    (pkg / "good.py").write_text(
        "def parse(data: bytes) -> int:\n    return len(data)\n"
    )
    candidates, _ = discover(tmp_path)
    assert [c.entry for c in candidates] == ["pkg.good:parse"]


def test_candidate_parameter_kinds_and_types(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            from __future__ import annotations
            from typing import Optional

            def complex_sig(a: bytes, b: int = 3, *, c: Optional[str] = None, d: float = 1.0) -> None:
                pass
            '''
        ),
        encoding="utf-8",
    )
    candidates, _excluded = discover(tmp_path, include_excluded=True)
    assert [c.qualname for c in candidates] == ["complex_sig"]
    params = candidates[0].params
    assert [(p.name, p.kind, p.type.describe() if p.type else None, p.has_default) for p in params] == [
        ("a", "positional", "bytes", False),
        ("b", "positional", "int", True),
        ("c", "kwonly", "optional[str]", True),
        ("d", "kwonly", "float", True),
    ]


def test_unsupported_parameter_with_default_is_skipped(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def parse(data: bytes, file: object = None, verbose: bool = False) -> int:
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, _ = discover(tmp_path)
    assert len(candidates) == 1
    assert [p.name for p in candidates[0].params] == ["data", "verbose"]


def test_required_unsupported_parameter_excluded(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        "def parse(data: bytes, cfg: CustomConfig) -> int:\n    return len(data)\n",
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert candidates == []
    assert excluded[0].reason == "unsupported type for parameter 'cfg'"


def test_no_arguments_and_varargs_excluded(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def constant() -> int:
                return 4
            def variadic(data: bytes, *rest) -> int:
                return len(data)
            def kwargs(data: bytes, **kw) -> int:
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    _, excluded = discover(tmp_path, include_excluded=True)
    reasons = {e.qualname: e.reason for e in excluded}
    assert reasons["constant"] == "no fuzzable parameters"
    assert reasons["variadic"] == "uses *args/**kwargs"
    assert reasons["kwargs"] == "uses *args/**kwargs"


def test_decorators_and_generators(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            import functools

            def passthrough(fn):
                return fn

            @passthrough
            def wrapped(data: bytes) -> bytes:
                return data

            @functools.lru_cache
            def cached(data: bytes) -> int:
                return len(data)

            def gen(data: bytes):
                for b in data:
                    yield b
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert [c.qualname for c in candidates] == ["cached"]
    reasons = {e.qualname: e.reason for e in excluded}
    assert reasons["wrapped"] == "decorated with @passthrough"
    assert reasons["gen"] == "generator function"


def test_io_network_detection(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            import socket
            import os
            import subprocess

            def net(data: bytes) -> int:
                s = socket.socket()
                return len(data)

            def sub(data: bytes) -> int:
                subprocess.run(["ls"])
                return len(data)

            def env(data: bytes) -> int:
                os.system("echo hi")
                return len(data)

            def imports_os_but_pure(data: bytes) -> int:
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert [c.qualname for c in candidates] == ["imports_os_but_pure"]
    reasons = {e.qualname: e.reason for e in excluded}
    assert "io/network/db" in reasons["net"]
    assert "io/network/db" in reasons["sub"]
    assert "os.system" in reasons["env"]


def test_class_methods_and_instantiation(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            from dataclasses import dataclass

            class Codec:
                def __init__(self, prefix: str = "x"):
                    self.prefix = prefix

                def decode(self, data: bytes) -> str:
                    return data.decode()

                @staticmethod
                def parse(data: bytes) -> int:
                    return len(data)

                @classmethod
                def build(cls, data: bytes) -> bytes:
                    return data

                @property
                def size(self) -> int:
                    return 0

                def _hidden(self, data: bytes) -> bytes:
                    return data

            class NeedsArg:
                def __init__(self, seed: int):
                    self.seed = seed

                def run(self, data: bytes) -> bytes:
                    return data

            class Inherited(list):
                def run(self, data: bytes) -> bytes:
                    return data

            @dataclass
            class Point:
                x: int

                def parse(self, data: bytes) -> bytes:
                    return data

            @dataclass
            class Config:
                x: int = 1

                def parse(self, data: bytes) -> bytes:
                    return data
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    entries = {c.entry: c for c in candidates}
    assert "mod:Codec.decode" in entries
    assert entries["mod:Codec.decode"].mode == "method"
    assert entries["mod:Codec.decode"].class_name == "Codec"
    assert entries["mod:Codec.decode"].function_name == "decode"
    assert "mod:Codec.parse" in entries
    assert entries["mod:Codec.parse"].mode == "staticmethod"
    assert "mod:Codec.build" in entries
    assert entries["mod:Codec.build"].mode == "classmethod"
    assert "mod:Config.parse" in entries
    assert entries["mod:Config.parse"].mode == "method"

    reasons = {e.qualname: e.reason for e in excluded}
    assert reasons["Codec.size"] == "decorated with @property"
    assert reasons["Codec._hidden"] == "private"
    assert "NeedsArg is not trivially constructible" in reasons["NeedsArg.run"]
    assert "Inherited is not trivially constructible" in reasons["Inherited.run"]
    assert "Point is not trivially constructible" in reasons["Point.parse"]


def test_entrypoint_and_test_reference_scoring(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        textwrap.dedent(
            '''\
            [project]
            name = "demo"
            version = "0.1.0"

            [project.scripts]
            demo = "demo.cli:main"
            '''
        ),
        encoding="utf-8",
    )
    pkg = tmp_path / "demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text(
        "def main(data: bytes) -> int:\n    return len(data)\n"
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_cli.py").write_text(
        "from demo.cli import main\n\ndef test_main():\n    main(b'x')\n"
    )
    candidates, _ = discover(tmp_path)
    assert [c.entry for c in candidates] == ["demo.cli:main"]
    assert "declared entrypoint" in candidates[0].reasons
    assert "called from tests" in candidates[0].reasons
    assert collect_test_references(tmp_path) == {"main"}


def test_scoring_prefers_parsers(tmp_path: Path):
    (tmp_path / "parser.py").write_text(
        textwrap.dedent(
            '''\
            def parse(data: bytes) -> int:
                if not data:
                    return 0
                if data[0] == 1:
                    return 1
                return len(data)

            def zzz(data: bytes) -> int:
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, _ = discover(tmp_path)
    assert [c.qualname for c in candidates] == ["parse", "zzz"]
    assert candidates[0].score > candidates[1].score


def test_assign_unique_names():
    def make(qualname, module, name, class_name=None):
        return Candidate(
            name=name,
            qualname=qualname,
            module=module,
            file="x.py",
            lineno=1,
            params=[ParamInfo("data", TypeSpec("bytes"))],
            class_name=class_name,
        )

    a = make("parse", "pkg.one", "parse")
    b = make("parse", "pkg.two", "parse")
    c = make("parse", "pkg.three.parse", "parse")
    d = make("Class.run_thing", "pkg.four", "run_thing", class_name="Class")
    chosen = assign_unique_names([a, b, c, d], limit=4)
    assert [x.name for x in chosen] == ["parse", "two-parse", "parse-parse", "Class-run-thing"]
    limited = assign_unique_names([make("parse", "pkg.one", "parse")], limit=0)
    assert len(limited) == 1


def test_needs_keywords_after_skipped_positional(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def parse(data: bytes, mode: object = None, verbose: bool = False) -> int:
                return len(data) + int(verbose)

            def posonly(data: bytes, /, extra: bytes) -> int:
                return len(data) + len(extra)

            def skip_posonly(first: object = None, /, data: bytes = b"") -> int:
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    by_name = {c.function_name: c for c in candidates}
    assert set(by_name) == {"parse", "posonly"}
    assert by_name["parse"].needs_keywords is True
    assert [(p.name, p.kind) for p in by_name["parse"].params] == [
        ("data", "positional"),
        ("verbose", "positional"),
    ]
    assert by_name["posonly"].needs_keywords is False
    assert [(p.name, p.kind) for p in by_name["posonly"].params] == [
        ("data", "posonly"),
        ("extra", "positional"),
    ]
    reasons = {e.qualname: e.reason for e in excluded}
    assert "positional-only" in reasons["skip_posonly"]


def test_exception_index_resolves_reexports_and_subclasses(tmp_path: Path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "errors.py").write_text(
        textwrap.dedent(
            '''\
            class ParseError(ValueError):
                pass

            class NotAnError:
                pass
            '''
        ),
        encoding="utf-8",
    )
    (pkg / "handler.py").write_text(
        textwrap.dedent(
            '''\
            from .errors import ParseError
            from .errors import ParseError as AliasedError

            class WrappedError(ParseError):
                pass

            class FakeError(NotAnError):
                pass

            def parse(data: bytes) -> bytes:
                if data == b"x":
                    raise ParseError("bad")
                return data

            def parse_fake(data: bytes) -> bytes:
                if data == b"x":
                    raise FakeError()
                return data
            '''
        ),
        encoding="utf-8",
    )
    (pkg / "reexport.py").write_text(
        textwrap.dedent(
            '''\
            from .errors import ParseError as PublicParseError

            def run(data: bytes) -> bytes:
                if data == b"x":
                    raise PublicParseError("bad")
                return data
            '''
        ),
        encoding="utf-8",
    )
    candidates, _ = discover(tmp_path)
    by_qual = {c.qualname: c for c in candidates}
    assert set(by_qual) == {"parse", "parse_fake", "run"}
    expected = ["WrappedError", "ParseError", "AliasedError"]
    assert by_qual["parse"].expected_exceptions == expected
    assert by_qual["parse_fake"].expected_exceptions == expected
    assert "FakeError" not in by_qual["parse_fake"].expected_exceptions
    assert by_qual["run"].expected_exceptions == ["PublicParseError"]


def test_type_aliases_annotated_and_new_kinds(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            from typing import Annotated, TypeAlias
            from typing_extensions import Annotated as Ann

            Payload = bytes
            Table = dict
            type Names = list[str]
            Config: TypeAlias = dict[str, int]
            Empty = tuple[()]

            def parse_aliases(a: Table[str, int], b: Names, c: Config, d: Empty) -> None:
                pass

            def parse_annotated(a: Annotated[bytes, "meta"], b: Ann[int, object()]) -> None:
                pass

            def parse_scalars(a: Payload, b: bytearray, c: memoryview, d: frozenset[str]) -> None:
                pass
            '''
        ),
        encoding="utf-8",
    )
    candidates, _ = discover(tmp_path)
    by_name = {c.function_name: c for c in candidates}
    assert set(by_name) == {"parse_aliases", "parse_annotated", "parse_scalars"}
    assert [p.type.describe() for p in by_name["parse_aliases"].params] == [
        "dict[str, int]",
        "list[str]",
        "dict[str, int]",
        "tuple[()]",
    ]
    assert [p.type.describe() for p in by_name["parse_annotated"].params] == ["bytes", "int"]
    assert [p.type.describe() for p in by_name["parse_scalars"].params] == [
        "bytes",
        "bytearray",
        "memoryview",
        "frozenset[str]",
    ]


def test_recursive_type_alias_is_rejected(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            Loop = "Loop"
            Tree = list["Tree"]

            def parse_loop(data: Loop) -> None:
                pass

            def parse_tree(data: Tree) -> None:
                pass

            def parse_ok(data: bytes) -> None:
                pass
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert [c.qualname for c in candidates] == ["parse_ok"]
    reasons = {e.qualname: e.reason for e in excluded}
    assert "unsupported type" in reasons["parse_loop"]
    assert "unsupported type" in reasons["parse_tree"]


def test_io_detection_with_aliases_and_nested_functions(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            import os as operating_system
            from subprocess import run as spawn
            from urllib.request import urlopen as fetch_url
            from urllib.parse import urlparse
            import pathlib

            def aliased_shell(data: bytes) -> int:
                operating_system.system("echo hi")
                return len(data)

            def aliased_subprocess(data: bytes) -> int:
                spawn(["true"])
                return len(data)

            def aliased_url(data: bytes) -> int:
                fetch_url("https://example.com")
                return len(data)

            def nested_open(data: bytes) -> int:
                def inner() -> None:
                    open("secret.txt")
                inner()
                return len(data)

            def path_call(data: bytes) -> int:
                return len(pathlib.Path("x").read_text())

            def harmless_urlparse(data: bytes) -> int:
                urlparse("https://example.com")
                return len(data)

            class Handler:
                def execute(self, data: bytes) -> int:
                    return len(data)

                def parse(self, data: bytes) -> int:
                    return self.execute(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert {c.qualname for c in candidates} == {
        "harmless_urlparse",
        "Handler.execute",
        "Handler.parse",
    }
    reasons = {e.qualname: e.reason for e in excluded}
    for name in ("aliased_shell", "aliased_subprocess", "aliased_url", "nested_open", "path_call"):
        assert "io/network/db" in reasons[name], name
    assert "os.system" in reasons["aliased_shell"]
    assert "read_text" in reasons["path_call"]


def test_dataclass_field_variants_and_class_bases(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            from dataclasses import dataclass, field
            from dataclasses import dataclass as dc
            from typing import ClassVar, Generic, Protocol, TypeVar

            @dataclass
            class NeedsField:
                x: int = field()
                def parse(self, data: bytes) -> int:
                    return len(data)

            @dataclass
            class HasFieldDefault:
                x: int = field(default=1)
                def parse(self, data: bytes) -> int:
                    return len(data)

            @dataclass
            class HasFactory:
                x: list[int] = field(default_factory=list)
                def parse(self, data: bytes) -> int:
                    return len(data)

            @dataclass
            class HasClassVar:
                x: ClassVar[int]
                def parse(self, data: bytes) -> int:
                    return len(data)

            @dataclass(init=False)
            class InitFalse:
                x: int
                def parse(self, data: bytes) -> int:
                    return len(data)

            @dc
            class AliasedDC:
                x: int
                def parse(self, data: bytes) -> int:
                    return len(data)

            class WithNew:
                def __new__(cls, x: int):
                    return super().__new__(cls)
                def parse(self, data: bytes) -> int:
                    return len(data)

            class GoodNew:
                def __new__(cls):
                    return super().__new__(cls)
                def parse(self, data: bytes) -> int:
                    return len(data)

            class MyProto(Protocol):
                def parse(self, data: bytes) -> int: ...

            class PlainBase:
                pass

            class GoodChild(PlainBase):
                def parse(self, data: bytes) -> int:
                    return len(data)

            class NeedsArgBase:
                def __init__(self, x: int):
                    self.x = x

            class BadChild(NeedsArgBase):
                def parse(self, data: bytes) -> int:
                    return len(data)

            T = TypeVar("T")
            class GenericBox(Generic[T]):
                def parse(self, data: bytes) -> int:
                    return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    allowed = {
        "HasFieldDefault.parse",
        "HasFactory.parse",
        "HasClassVar.parse",
        "InitFalse.parse",
        "GoodNew.parse",
        "GoodChild.parse",
        "GenericBox.parse",
    }
    blocked = {
        "NeedsField.parse",
        "AliasedDC.parse",
        "WithNew.parse",
        "MyProto.parse",
        "BadChild.parse",
    }
    assert {c.qualname for c in candidates} == allowed
    reasons = {e.qualname: e.reason for e in excluded}
    for name in blocked:
        assert "is not trivially constructible" in reasons[name], name


def test_conditional_and_duplicate_definitions(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            import sys

            def parse(data: bytes) -> int:
                return len(data)

            if sys.version_info >= (3, 0):
                def version_only(data: bytes) -> int:
                    return len(data)

            if True:
                def parse(data: bytes) -> int:
                    return len(data)

            if False:
                def never_defined(data: bytes) -> int:
                    return len(data)

            try:
                def fallback(data: bytes) -> int:
                    return len(data)
            except ImportError:
                def fallback(data: bytes) -> int:
                    return 0
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert [c.qualname for c in candidates] == ["parse", "fallback"]
    assert excluded == []


def test_bom_and_pep263_encodings(tmp_path: Path):
    (tmp_path / "bom.py").write_bytes(
        "\ufeffdef bom_parse(data: bytes) -> int:\n    return len(data)\n".encode("utf-8")
    )
    (tmp_path / "latin.py").write_bytes(
        b"# -*- coding: latin-1 -*-\n# caf\xe9\ndef latin_parse(data: bytes) -> int:\n    return len(data)\n"
    )
    candidates, _ = discover(tmp_path)
    assert sorted(c.qualname for c in candidates) == ["bom_parse", "latin_parse"]


def test_assign_unique_names_case_insensitive():
    def make(qualname, module, name):
        return Candidate(
            name=name,
            qualname=qualname,
            module=module,
            file="x.py",
            lineno=1,
            params=[ParamInfo("data", TypeSpec("bytes"))],
        )

    chosen = assign_unique_names(
        [make("Parse", "pkg.one", "Parse"), make("parse", "pkg.two", "parse"), make("PARSE", "pkg.three", "PARSE")],
        limit=3,
    )
    names = [c.name for c in chosen]
    assert len({n.casefold() for n in names}) == 3
    assert names[0] == "Parse"
    assert names[1] == "two-parse"
    assert names[2] == "three-PARSE"


def test_io_detection_self_attribute_chains_and_os_open(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            import os
            import io

            class Store:
                def __init__(self):
                    self.db = object()
                    self.handlers = [object()]

                def execute(self, data: bytes) -> int:
                    return len(data)

                def parse(self, data: bytes) -> int:
                    self.db.execute(data)
                    self.handlers[0].execute(data)
                    return self.execute(data)

            def os_open(data: bytes) -> int:
                fd = os.open("secret", 0)
                return len(data) + fd

            def io_open(data: bytes) -> int:
                handle = io.open("secret")
                return len(data) + (1 if handle else 0)

            def module_open(data: bytes) -> int:
                import builtins
                builtins.open("secret")
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert {c.qualname for c in candidates} == {"Store.execute", "Store.parse"}
    reasons = {e.qualname: e.reason for e in excluded}
    for name in ("os_open", "io_open", "module_open"):
        assert "io/network/db" in reasons[name], name
    assert "os.open" in reasons["os_open"]
    assert "io.open" in reasons["io_open"]
    assert "open" in reasons["module_open"]


def test_nested_local_imports_do_not_leak_across_scopes(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            import os
            import subprocess

            def harmless(data: bytes) -> int:
                def helper():
                    from subprocess import run as spawn
                spawn(["true"])
                return len(data)

            def still_catches_os(data: bytes) -> int:
                def helper():
                    from safe import run as os
                os.system("echo hi")
                return len(data)

            def local_io(data: bytes) -> int:
                from subprocess import run
                run(["true"])
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert {c.qualname for c in candidates} == {"harmless"}
    reasons = {e.qualname: e.reason for e in excluded}
    assert "os.system" in reasons["still_catches_os"]
    assert "subprocess.run" in reasons["local_io"]


def test_analyzer_ignores_symlinked_sources_and_tests(tmp_path: Path):
    project = tmp_path / "project"
    project.mkdir()
    outside_mod = tmp_path / "outside_mod.py"
    outside_mod.write_text("def parse(data: bytes) -> int:\n    return len(data)\n")
    (project / "linked_mod.py").symlink_to(outside_mod)

    tests = project / "tests"
    tests.mkdir()
    outside_test = tmp_path / "test_outside.py"
    outside_test.write_text("parse(b'secret-literal')\n")
    (tests / "test_linked.py").symlink_to(outside_test)

    assert iter_python_files(project) == []
    assert discover(project)[0] == []
    assert collect_test_references(project) == set()


def test_expected_exceptions_include_raised_and_documented_builtins(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def raised(data: bytes) -> int:
                if not data:
                    raise ValueError("empty")
                if data == b"t":
                    raise TypeError("bad type")
                return len(data)

            def documented(data: bytes) -> int:
                """Parse data.

                :param data: input
                :raises ValueError: when data is invalid
                """
                return len(data)

            def google_style(data: bytes) -> int:
                """Parse data.

                Raises:
                    ValueError: when data is invalid
                    OverflowError: when data is too large
                """
                return len(data)

            def numpy_style(data: bytes) -> int:
                """Parse data.

                Raises
                ------
                TypeError
                    when data is not bytes
                """
                return len(data)

            def bug_like(data: bytes) -> int:
                if data == b"x":
                    raise IndexError("bug")
                raise AssertionError("internal invariant")
            '''
        ),
        encoding="utf-8",
    )
    candidates, _ = discover(tmp_path)
    by_qual = {c.qualname: c for c in candidates}
    assert by_qual["raised"].expected_exceptions == [
        "builtins.ValueError",
        "builtins.TypeError",
    ]
    assert by_qual["documented"].expected_exceptions == ["builtins.ValueError"]
    assert by_qual["google_style"].expected_exceptions == [
        "builtins.ValueError",
        "builtins.OverflowError",
    ]
    assert by_qual["numpy_style"].expected_exceptions == ["builtins.TypeError"]
    assert by_qual["bug_like"].expected_exceptions == []


def test_io_detection_follows_local_and_imported_helper_calls(tmp_path: Path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "helpers.py").write_text(
        textwrap.dedent(
            '''\
            import argparse

            def read_config(name: str) -> str:
                with open(name) as fh:
                    return fh.read()

            def parse_cli(argv: list[str]) -> int:
                parser = argparse.ArgumentParser()
                parser.add_argument("value")
                return len(parser.parse_args(argv).value)
            '''
        ),
        encoding="utf-8",
    )
    (pkg / "api.py").write_text(
        textwrap.dedent(
            '''\
            from .helpers import read_config
            from . import helpers

            def load(name: str) -> str:
                return read_config(name)

            def load_via_module(name: str) -> str:
                return helpers.read_config(name)

            def cli(argv: list[str]) -> int:
                return helpers.parse_cli(argv)

            def pure(data: bytes) -> int:
                return len(data)

            def exits(data: bytes) -> int:
                import sys
                if not data:
                    sys.exit(1)
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert [c.qualname for c in candidates] == ["pure"]
    reasons = {e.qualname: e.reason for e in excluded}
    assert "uses io/network/db" in reasons["load"]
    assert "read_config" in reasons["load"]
    assert "read_config" in reasons["load_via_module"]
    assert "parse_cli" in reasons["cli"]
    assert "argparse" in reasons["cli"]
    assert "exit" in reasons["exits"]


def test_io_detection_handles_recursive_helper_cycles(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def a(data: bytes) -> int:
                if not data:
                    return b(data)
                return len(data)

            def b(data: bytes) -> int:
                if not data:
                    return a(data)
                return 0

            def writer(data: bytes) -> int:
                return c(data)

            def c(data: bytes) -> int:
                with open("x", "wb") as fh:
                    fh.write(data)
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert {c.qualname for c in candidates} == {"a", "b"}
    reasons = {e.qualname: e.reason for e in excluded}
    assert "c -> open" in reasons["writer"]
    assert "open" in reasons["c"]


def test_expected_exceptions_include_foreign_root_exception_classes(tmp_path: Path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "errors.py").write_text(
        textwrap.dedent(
            '''\
            class BaseError(ValueError):
                pass

            class SubError(BaseError):
                pass

            class Helper:
                pass
            '''
        ),
        encoding="utf-8",
    )
    (pkg / "parser.py").write_text(
        textwrap.dedent(
            '''\
            from .errors import BaseError, SubError

            def parse_impl(data: bytes) -> int:
                if not data:
                    raise SubError("empty")
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    (pkg / "api.py").write_text(
        textwrap.dedent(
            '''\
            from .parser import parse_impl

            def parse(data: bytes) -> int:
                return parse_impl(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, _ = discover(tmp_path)
    by_key = {(c.module, c.qualname): c for c in candidates}
    # The parser module imports both classes directly.
    assert by_key[("pkg.parser", "parse_impl")].expected_exceptions == [
        "BaseError",
        "SubError",
    ]
    # The API module reaches pkg.errors transitively and gets only the root
    # public exception class (SubError is covered by its base).
    assert by_key[("pkg.api", "parse")].expected_exceptions == ["pkg.errors:BaseError"]


def test_discovers_http_app_targets(tmp_path: Path):
    web = tmp_path / "web"
    web.mkdir()
    (web / "__init__.py").write_text("", encoding="utf-8")
    (web / "api.py").write_text(
        textwrap.dedent(
            '''\
            from fastapi import FastAPI
            from starlette.applications import Starlette

            app = FastAPI(title="demo")
            api: Starlette = Starlette()

            def helper(x: int) -> int:
                return x + 1

            def _private_app() -> None:
                hidden = FastAPI()
                _ = hidden
            '''
        ),
        encoding="utf-8",
    )
    (web / "flask_app.py").write_text(
        textwrap.dedent(
            '''\
            from flask import Flask as F

            application = F(__name__)
            _internal = F(__name__)

            def make_app():
                local = F(__name__)
                return local
            '''
        ),
        encoding="utf-8",
    )
    (web / "not_web.py").write_text(
        "class FastAPI:\n    pass\n\napp = FastAPI()\n", encoding="utf-8"
    )
    candidates, _ = discover(tmp_path)
    http = {c.entry: c for c in candidates if c.kind == "http"}
    assert set(http) == {
        "web.api:app",
        "web.api:api",
        "web.flask_app:application",
    }
    assert http["web.api:app"].framework == "asgi"
    assert http["web.api:app"].mode == "http"
    assert http["web.api:api"].framework == "asgi"
    assert http["web.flask_app:application"].framework == "wsgi"
    assert "FastAPI" in http["web.api:app"].reasons[0]
    assert "Flask" in http["web.flask_app:application"].reasons[0]
    assert "web.api:helper" in {c.entry for c in candidates}


def test_io_detection_cycle_does_not_memoize_truncated_negative(tmp_path: Path):
    # Definition order matters if cycle-truncated negatives are memoized:
    # ``a`` calls ``b`` before opening a file, ``b`` calls back into ``a``.
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def a(x: int) -> int:
                b(x)
                return len(open("f").read())

            def b(x: int) -> int:
                return a(x) + 1
            '''
        ),
        encoding="utf-8",
    )
    candidates, excluded = discover(tmp_path, include_excluded=True)
    assert candidates == []
    reasons = {e.qualname: e.reason for e in excluded}
    assert "open" in reasons["a"]
    assert "open" in reasons["b"]


def test_guarded_imports_are_not_used_for_foreign_exceptions(tmp_path: Path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "heavy.py").write_text(
        textwrap.dedent(
            '''\
            import definitely_missing_dependency_xyz

            class HeavyError(ValueError):
                pass
            '''
        ),
        encoding="utf-8",
    )
    (pkg / "mod.py").write_text(
        textwrap.dedent(
            '''\
            try:
                from .heavy import HeavyError
            except ImportError:  # pragma: no cover
                HeavyError = ValueError

            def parse(data: bytes) -> int:
                if not data:
                    raise HeavyError("bad")
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    candidates, _ = discover(tmp_path)
    parse = next(c for c in candidates if c.qualname == "parse")
    assert all("heavy" not in exc for exc in parse.expected_exceptions)


def test_unused_foreign_exceptions_are_not_swallowed(tmp_path: Path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "errors.py").write_text(
        textwrap.dedent(
            '''\
            class InternalInvariantError(ValueError):
                pass

            class UnusedParseError(ValueError):
                pass
            '''
        ),
        encoding="utf-8",
    )
    (pkg / "helper.py").write_text(
        textwrap.dedent(
            '''\
            from .errors import InternalInvariantError

            _last = None


            def transform(data: bytes) -> bytes:
                global _last
                _last = data
                return data[::-1]
            '''
        ),
        encoding="utf-8",
    )
    (pkg / "mod.py").write_text(
        textwrap.dedent(
            '''\
            from .helper import transform


            def parse(data: bytes) -> int:
                return len(transform(data))
            '''
        ),
        encoding="utf-8",
    )
    candidates, _ = discover(tmp_path)
    parse = next(c for c in candidates if c.module == "pkg.mod" and c.qualname == "parse")
    assert parse.expected_exceptions == []


def test_docstring_exception_parser_stops_at_next_section(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def numpy_doc(data: bytes) -> int:
                """Parse data.

                Raises
                ------
                ValueError
                    when data is invalid.

                Notes
                -----
                TypeError is raised only on internal bugs and is not documented
                as part of the input contract.
                """
                return len(data)

            def numpy_colon(data: bytes) -> int:
                """Parse data.

                Raises:
                ------
                OverflowError
                    when data is too large.
                """
                return len(data)
            '''
        ),
        encoding="utf-8",
    )
    by_qual = {c.qualname: c for c in discover(tmp_path)[0]}
    assert by_qual["numpy_doc"].expected_exceptions == ["builtins.ValueError"]
    assert by_qual["numpy_colon"].expected_exceptions == ["builtins.OverflowError"]


def test_codec_parameter_gets_expected_encoding_errors(tmp_path: Path):
    (tmp_path / "mod.py").write_text(
        textwrap.dedent(
            '''\
            def decode(raw: bytes, encoding: str = "utf-8") -> str:
                return raw.decode(encoding + "\\x00")
            '''
        ),
        encoding="utf-8",
    )
    candidate = discover(tmp_path)[0][0]
    assert candidate.expected_exceptions == [
        "builtins.LookupError",
        "builtins.ValueError",
    ]
