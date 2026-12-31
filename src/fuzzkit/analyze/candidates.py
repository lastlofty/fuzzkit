"""Static discovery and scoring of fuzzable functions.

The analyzer only parses source (``ast``); it never imports or executes the
target project.  A candidate is a public synchronous function (or a method on
a trivially constructible class) whose required parameters have annotations
that we know how to feed from a ``FuzzedDataProvider``.
"""

from __future__ import annotations

import ast
import builtins
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

# --------------------------------------------------------------------------
# Types
# --------------------------------------------------------------------------

MAX_CONTAINER_DEPTH = 3
MAX_FUZZED_PARAMS = 4


@dataclass(frozen=True)
class TypeSpec:
    """A simplified, fuzzable type."""

    kind: str  # bytes, str, int, float, bool, list, set, tuple, tuple_var, dict, optional
    args: tuple["TypeSpec", ...] = ()

    def describe(self) -> str:
        if self.kind == "list":
            return f"list[{self.args[0].describe()}]"
        if self.kind in {"set", "frozenset"}:
            return f"{self.kind}[{self.args[0].describe()}]"
        if self.kind == "tuple":
            if not self.args:
                return "tuple[()]"
            return "tuple[" + ", ".join(a.describe() for a in self.args) + "]"
        if self.kind == "tuple_var":
            return f"tuple[{self.args[0].describe()}, ...]"
        if self.kind == "dict":
            return f"dict[{self.args[0].describe()}, {self.args[1].describe()}]"
        if self.kind == "optional":
            return f"optional[{self.args[0].describe()}]"
        if self.kind == "union":
            return " | ".join(a.describe() for a in self.args)
        return self.kind

    @property
    def is_scalar(self) -> bool:
        if self.kind == "union":
            return all(a.is_scalar for a in self.args)
        return self.kind in {"bytes", "str", "int", "float", "bool"}

    def leaf_count(self) -> int:
        if not self.args:
            return 1
        return sum(a.leaf_count() for a in self.args)

    def depth(self) -> int:
        if not self.args:
            return 0
        if self.kind == "union":
            return max(a.depth() for a in self.args)
        return 1 + max(a.depth() for a in self.args)

    def is_hashable(self) -> bool:
        if self.kind in {"bytes", "str", "int", "float", "bool"}:
            return True
        if self.kind in {"tuple", "union"}:
            return all(a.is_hashable() for a in self.args)
        if self.kind in {"tuple_var", "optional", "frozenset"}:
            return self.args[0].is_hashable()
        return False

    def tag(self) -> str:
        if not self.args:
            return self.kind
        if self.kind in {"list", "set", "frozenset"}:
            return f"{self.kind}_of_{self.args[0].tag()}"
        if self.kind == "tuple_var":
            return f"tuple_var_of_{self.args[0].tag()}"
        if self.kind == "tuple":
            # Include the arity so nested tuples cannot collide, e.g.
            # tuple[tuple[int], str, bytes] vs tuple[tuple[int, str], bytes].
            return f"tuple{len(self.args)}_of_" + "_and_".join(a.tag() for a in self.args)
        if self.kind == "dict":
            return f"dict_of_{self.args[0].tag()}_to_{self.args[1].tag()}"
        if self.kind == "optional":
            return f"optional_of_{self.args[0].tag()}"
        if self.kind == "union":
            return "union_of_" + "_or_".join(a.tag() for a in self.args)
        return self.kind


_BUILTIN_CANON = {
    "bytes": "builtins.bytes",
    "bytearray": "builtins.bytearray",
    "memoryview": "builtins.memoryview",
    "str": "builtins.str",
    "int": "builtins.int",
    "float": "builtins.float",
    "bool": "builtins.bool",
    "dict": "builtins.dict",
    "list": "builtins.list",
    "set": "builtins.set",
    "frozenset": "builtins.frozenset",
    "tuple": "builtins.tuple",
}

_BYTES_NAMES = {"builtins.bytes"}
_BYTEARRAY_NAMES = {"builtins.bytearray"}
_MEMORYVIEW_NAMES = {"builtins.memoryview"}
_STR_NAMES = {"builtins.str"}
_INT_NAMES = {"builtins.int"}
_FLOAT_NAMES = {"builtins.float"}
_BOOL_NAMES = {"builtins.bool"}

_LIST_NAMES = {
    "builtins.list",
    "typing.List",
    "typing.Sequence",
    "typing.MutableSequence",
    "typing.Iterable",
    "typing.Collection",
    "collections.abc.Sequence",
    "collections.abc.MutableSequence",
    "collections.abc.Iterable",
    "collections.abc.Collection",
}
_SET_NAMES = {
    "builtins.set",
    "typing.Set",
    "typing.AbstractSet",
    "collections.abc.Set",
    "collections.abc.MutableSet",
}
_FROZENSET_NAMES = {
    "builtins.frozenset",
    "typing.FrozenSet",
}
_DICT_NAMES = {
    "builtins.dict",
    "typing.Dict",
    "typing.Mapping",
    "typing.MutableMapping",
    "typing.DefaultDict",
    "collections.abc.Mapping",
    "collections.abc.MutableMapping",
}
_TUPLE_NAMES = {"builtins.tuple", "typing.Tuple"}
_NONE_NAMES = {"builtins.None", "types.NoneType", "typing.None"}

_OPTIONAL_NAMES = {"typing.Optional"}
_UNION_NAMES = {"typing.Union", "types.UnionType"}
_ANNOTATED_NAMES = {"typing.Annotated", "typing_extensions.Annotated"}
_FINAL_NAMES = {"typing.Final", "typing_extensions.Final"}


def _make_union(items: Iterable[TypeSpec]) -> TypeSpec | None:
    """Build a fuzzable type for a union annotation.

    ``Optional[T]``/``T | None`` becomes ``optional[T]``. Unions of several
    different types (``str | bytes``, ``Sequence[str] | None``) become a
    ``union[...]`` node whose branches are selected by the harness. Duplicate
    branches are collapsed; a union of only ``None`` is unsupported.
    """
    non_none: list[TypeSpec] = []
    has_none = False

    def add(item: TypeSpec) -> None:
        nonlocal has_none
        if item.kind == "none":
            has_none = True
        elif item.kind == "optional":
            has_none = True
            add(item.args[0])
        elif item.kind == "union":
            for branch in item.args:
                add(branch)
        else:
            non_none.append(item)

    for item in items:
        add(item)
    unique = list(dict.fromkeys(non_none))
    if not unique:
        return None
    if len(unique) == 1:
        inner = unique[0]
        return TypeSpec("optional", (inner,)) if has_none else inner
    union = TypeSpec("union", tuple(unique))
    return TypeSpec("optional", (union,)) if has_none else union


def _resolve_dotted(node: ast.AST, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        if node.id in aliases:
            return aliases[node.id]
        if node.id in _BUILTIN_CANON:
            return _BUILTIN_CANON[node.id]
        return node.id
    if isinstance(node, ast.Attribute):
        base = _resolve_dotted(node.value, aliases)
        if base is None:
            return None
        return f"{base}.{node.attr}"
    return None


def _from_canonical(
    name: str, args: tuple[TypeSpec, ...], aliases: dict[str, str], depth: int
) -> TypeSpec | None:
    if name in _BYTES_NAMES:
        return TypeSpec("bytes")
    if name in _BYTEARRAY_NAMES:
        return TypeSpec("bytearray")
    if name in _MEMORYVIEW_NAMES:
        return TypeSpec("memoryview")
    if name in _STR_NAMES:
        return TypeSpec("str")
    if name in _INT_NAMES:
        return TypeSpec("int")
    if name in _FLOAT_NAMES:
        return TypeSpec("float")
    if name in _BOOL_NAMES:
        return TypeSpec("bool")
    if name in _ANNOTATED_NAMES:
        # ``Annotated[T, metadata...]`` is handled in resolve_annotation.
        return None
    if name in _FINAL_NAMES:
        return args[0] if len(args) == 1 else None
    if name in _OPTIONAL_NAMES:
        if len(args) != 1:
            return None
        return _make_union([args[0], TypeSpec("none")])
    if name in _UNION_NAMES:
        return _make_union(args) if args else None
    if name in _DICT_NAMES:
        if not args:
            key, value = TypeSpec("str"), TypeSpec("str")
        elif len(args) == 2:
            key, value = args
        else:
            return None
        if not key.is_hashable():
            return None
        if key.depth() > 1:  # keep keys simple
            return None
        return TypeSpec("dict", (key, value))
    if name in _LIST_NAMES:
        if not args:
            return TypeSpec("list", (TypeSpec("str"),))
        if len(args) != 1:
            return None
        return TypeSpec("list", (args[0],))
    if name in _SET_NAMES:
        if not args:
            elem = TypeSpec("str")
        elif len(args) == 1:
            elem = args[0]
        else:
            return None
        if not elem.is_hashable():
            return None
        return TypeSpec("set", (elem,))
    if name in _FROZENSET_NAMES:
        if not args:
            elem = TypeSpec("str")
        elif len(args) == 1:
            elem = args[0]
        else:
            return None
        if not elem.is_hashable():
            return None
        return TypeSpec("frozenset", (elem,))
    if name in _TUPLE_NAMES:
        if not args:
            return TypeSpec("tuple_var", (TypeSpec("str"),))
        if len(args) == 2 and args[1].kind == "ellipsis":
            if not args[0].is_hashable():
                return None
            return TypeSpec("tuple_var", (args[0],))
        if any(a.kind == "ellipsis" for a in args):
            return None
        if not all(a.is_hashable() for a in args):
            return None
        return TypeSpec("tuple", tuple(args))
    return None


def _is_none_node(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and node.value is None:
        return True
    if isinstance(node, ast.Name) and node.id == "None":
        return True
    return False


def resolve_annotation(
    node: ast.AST | None,
    aliases: dict[str, str],
    depth: int = 0,
    type_aliases: dict[str, ast.expr] | None = None,
    _seen: frozenset[str] = frozenset(),
) -> TypeSpec | None:
    """Turn an annotation AST node into a :class:`TypeSpec` (or ``None``)."""
    if node is None or depth > 6:
        return None
    if isinstance(node, ast.Constant):
        if node.value is None:
            return TypeSpec("none")
        if isinstance(node.value, str):
            try:
                inner = ast.parse(node.value, mode="eval").body
            except SyntaxError:
                return None
            return resolve_annotation(inner, aliases, depth + 1, type_aliases, _seen)
        return None
    if isinstance(node, (ast.Name, ast.Attribute)):
        if isinstance(node, ast.Name) and type_aliases and node.id in type_aliases:
            if node.id in _seen:
                return None
            return resolve_annotation(
                type_aliases[node.id], aliases, depth + 1, type_aliases, _seen | {node.id}
            )
        canon = _resolve_dotted(node, aliases)
        if canon is None:
            return None
        if canon in _NONE_NAMES:
            return TypeSpec("none")
        return _from_canonical(canon, (), aliases, depth)
    if isinstance(node, ast.Subscript):
        if (
            isinstance(node.value, ast.Name)
            and type_aliases
            and node.value.id in type_aliases
        ):
            # Parameterised alias, e.g. ``Table = dict; x: Table[str, int]``.
            alias = node.value.id
            if alias in _seen:
                return None
            substituted = ast.Subscript(value=type_aliases[alias], slice=node.slice)
            return resolve_annotation(
                substituted, aliases, depth + 1, type_aliases, _seen | {alias}
            )
        canon = _resolve_dotted(node.value, aliases)
        if canon is None:
            return None
        slice_node = node.slice
        raw_args = list(slice_node.elts) if isinstance(slice_node, ast.Tuple) else [slice_node]
        if canon in _ANNOTATED_NAMES:
            # typing.Annotated[T, metadata, ...]: only the first argument is a
            # type; metadata is arbitrary and must not be resolved.
            if len(raw_args) < 2:
                return None
            return resolve_annotation(raw_args[0], aliases, depth + 1, type_aliases, _seen)
        if canon in _TUPLE_NAMES and isinstance(slice_node, ast.Tuple) and not slice_node.elts:
            # tuple[()] is the empty tuple type, not tuple[str, ...].
            return TypeSpec("tuple", ())
        args: list[TypeSpec] = []
        for raw in raw_args:
            if isinstance(raw, ast.Constant) and raw.value is Ellipsis:
                args.append(TypeSpec("ellipsis"))
                continue
            t = resolve_annotation(raw, aliases, depth + 1, type_aliases, _seen)
            if t is None:
                return None
            args.append(t)
        return _from_canonical(canon, tuple(args), aliases, depth)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = resolve_annotation(node.left, aliases, depth + 1, type_aliases, _seen)
        right = resolve_annotation(node.right, aliases, depth + 1, type_aliases, _seen)
        if left is None or right is None:
            return None
        return _make_union([left, right])
    return None


# --------------------------------------------------------------------------
# Candidates
# --------------------------------------------------------------------------


@dataclass
class ParamInfo:
    name: str
    type: TypeSpec | None
    kind: str = "positional"  # "positional" | "kwonly"
    has_default: bool = False
    fuzzed: bool = True
    # For parameters with a literal default: True if the default is a
    # non-negative integer (or tuple of them), False if negative, None unknown.
    default_nonneg: bool | None = None


@dataclass
class Candidate:
    name: str
    qualname: str
    module: str
    file: str  # relative to project root, POSIX
    lineno: int
    params: list[ParamInfo]
    mode: str = "function"  # function | staticmethod | classmethod | method
    class_name: str | None = None
    expected_exceptions: list[str] = field(default_factory=list)
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)
    branches: int = 0
    file_size: int = 0
    docstring: str | None = None
    is_async: bool = False
    kind: str = "function"  # "function" | "http"
    framework: str | None = None  # "asgi" | "wsgi" for HTTP targets
    # True when a positional parameter was left at its default and later
    # parameters must therefore be passed by keyword to avoid shifting slots.
    needs_keywords: bool = False

    @property
    def entry(self) -> str:
        return f"{self.module}:{self.qualname}"

    @property
    def function_name(self) -> str:
        return self.qualname.rsplit(".", 1)[-1]

    @property
    def fuzzed_params(self) -> list[ParamInfo]:
        return [p for p in self.params if p.fuzzed]

    @property
    def signature(self) -> str:
        parts = []
        for p in self.fuzzed_params:
            assert p.type is not None
            parts.append(f"{p.name}: {p.type.describe()}")
        return ", ".join(parts)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "entry": self.entry,
            "file": self.file,
            "lineno": self.lineno,
            "params": [
                {
                    "name": p.name,
                    "type": p.type.describe() if p.type else None,
                    "kind": p.kind,
                    "fuzzed": p.fuzzed,
                }
                for p in self.params
            ],
            "score": round(self.score, 2),
            "branches": self.branches,
            "reasons": list(self.reasons),
            "is_async": self.is_async,
            "kind": self.kind,
            "framework": self.framework,
        }


@dataclass
class Excluded:
    """A function that was considered but not offered as a target."""

    module: str
    qualname: str
    file: str
    lineno: int
    reason: str
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)


SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
    "node_modules",
    "build",
    "dist",
    ".fuzzkit",
    "site-packages",
    ".eggs",
    "htmlcov",
    ".idea",
    ".vscode",
    ".ipynb_checkpoints",
}
SKIP_TOP_DIRS = {"tests", "test", "docs", "doc", "examples", "example", "benchmarks", "scripts"}
SKIP_FILES = {"setup.py", "conftest.py", "__main__.py"}

ALLOWED_DECORATORS = {
    "staticmethod",
    "classmethod",
    "functools.lru_cache",
    "functools.cache",
}
CACHED_DECORATORS = {"functools.lru_cache", "functools.cache"}
DATACLASS_DECORATORS = {"dataclass", "dataclasses.dataclass"}

NAME_HINTS = (
    "parse",
    "decode",
    "encode",
    "validate",
    "verify",
    "load",
    "loads",
    "dump",
    "dumps",
    "serialize",
    "deserialize",
    "marshal",
    "unmarshal",
    "from_",
    "read",
    "normalize",
    "tokenize",
    "sanitize",
    "check",
    "extract",
    "compile",
    "format",
    "transform",
    "process",
    "split",
    "unescape",
    "escape",
    "unquote",
    "quote",
    "coerce",
    "convert",
    "scan",
    "lex",
    "match",
)
MODULE_HINTS = (
    "pars",
    "valid",
    "codec",
    "serial",
    "format",
    "convert",
    "encod",
    "decod",
    "protocol",
    "parser",
    "lexer",
    "token",
)

_DANGEROUS_ATTRS = {
    "open",
    "read_text",
    "write_text",
    "read_bytes",
    "write_bytes",
    "unlink",
    "mkdir",
    "makedirs",
    "rmtree",
    "copyfile",
    "copytree",
    "urlopen",
    "urlretrieve",
    "create_connection",
    "create_server",
    "connect",
    "read_sql",
    "execute",
    "executemany",
    "load_dotenv",
    "parse_args",
    "exit",
}
_DANGEROUS_BUILTINS = {"open", "input", "exec", "eval", "compile", "breakpoint"}
_DANGEROUS_ROOTS = {
    "argparse",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "urllib3",
    "subprocess",
    "sqlite3",
    "psycopg2",
    "psycopg",
    "pymysql",
    "MySQLdb",
    "redis",
    "pymongo",
    "boto3",
    "botocore",
    "shutil",
    "http.client",
    "http.server",
    "ftplib",
    "smtplib",
    "telnetlib",
    "tempfile",
    "paramiko",
    "websocket",
    "websockets",
}
_OS_DANGEROUS = {
    "system",
    "popen",
    "remove",
    "unlink",
    "rmdir",
    "rename",
    "replace",
    "makedirs",
    "mkdir",
    "open",
    "fdopen",
    "read",
    "write",
    "listdir",
    "scandir",
    "stat",
    "lstat",
    "access",
    "chmod",
    "chown",
    "symlink",
    "link",
    "truncate",
    "fork",
    "execv",
    "spawnv",
}


def iter_python_files(root: Path) -> list[Path]:
    """Return importable-looking Python files in deterministic order."""
    root = root.resolve()
    found: list[Path] = []
    for path in sorted(root.rglob("*.py")):
        if path.is_symlink():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        parts = rel.parts
        if any(part in SKIP_DIRS or part.startswith(".") for part in parts[:-1]):
            continue
        if parts[0] in SKIP_TOP_DIRS:
            continue
        if path.name in SKIP_FILES or path.name.startswith("test_") or path.name == "tests.py":
            continue
        # Directories with dashes/spaces are not importable packages.
        if not all(part.isidentifier() for part in parts[:-1]):
            continue
        found.append(path)
    return found


def module_name_for(root: Path, path: Path) -> str | None:
    root = root.resolve()
    try:
        rel = path.resolve().relative_to(root)
    except ValueError:
        return None
    parts = list(rel.parts)
    if len(parts) > 1 and parts[0] == "src" and (root / "src").is_dir():
        parts = parts[1:]
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = parts[-1][:-3]
    if not parts or not all(p.isidentifier() for p in parts):
        return None
    return ".".join(parts)


def _apply_import(
    node: ast.Import | ast.ImportFrom,
    aliases: dict[str, str],
    package_parts: list[str],
) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            if alias.asname:
                aliases[alias.asname] = alias.name
            else:
                # ``import a.b`` binds ``a``
                top = alias.name.split(".")[0]
                aliases.setdefault(top, top)
        return
    if node.level:
        if node.level > len(package_parts):
            return
        base_parts = package_parts[: len(package_parts) - (node.level - 1)]
        if node.module:
            base_parts = base_parts + node.module.split(".")
        base = ".".join(base_parts)
    else:
        base = node.module or ""
    for alias in node.names:
        if alias.name == "*":
            continue
        canonical = f"{base}.{alias.name}" if base else alias.name
        aliases[alias.asname or alias.name] = canonical


def _collect_aliases(
    tree: ast.Module, module: str | None = None, is_package: bool = False
) -> dict[str, str]:
    """Map module-level names to canonical dotted names, including relative imports.

    Only imports executed in module scope (including top-level ``if``/``try``
    blocks) are collected; imports inside functions or classes belong to those
    local scopes and must not overwrite module aliases.
    """
    aliases: dict[str, str] = {}
    package_parts: list[str] = []
    if module:
        parts = module.split(".")
        package_parts = parts if is_package else parts[:-1]
    for node in _own_nodes(tree.body):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _apply_import(node, aliases, package_parts)
    return aliases


def _collect_type_aliases(tree: ast.Module, aliases: dict[str, str]) -> dict[str, ast.expr]:
    """Collect module-level type aliases (``Payload = bytes``, ``type T = ...``)."""
    result: dict[str, ast.expr] = {}
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            result[stmt.targets[0].id] = stmt.value
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.value is not None
        ):
            ann = _resolve_dotted(stmt.annotation, aliases)
            if ann in {"typing.TypeAlias", "typing_extensions.TypeAlias"}:
                result[stmt.target.id] = stmt.value
        elif hasattr(ast, "TypeAlias") and isinstance(stmt, ast.TypeAlias):
            if isinstance(stmt.name, ast.Name):
                result[stmt.name.id] = stmt.value
    return result


def _collect_all(tree: ast.Module) -> set[str]:
    names: set[str] = set()
    for node in tree.body:
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        if value is None:
            continue
        if any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            if isinstance(value, (ast.List, ast.Tuple)):
                for elt in value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        names.add(elt.value)
    return names


def _decorator_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parts = [node.attr]
        cur = node.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return "<unknown>"


def _resolve_decorator(node: ast.AST, aliases: dict[str, str]) -> str:
    """Canonical decorator name (``@ft.lru_cache`` -> ``functools.lru_cache``)."""
    if isinstance(node, ast.Call):
        node = node.func
    resolved = _resolve_dotted(node, aliases) or _decorator_name(node)
    if resolved.startswith("builtins."):
        resolved = resolved[len("builtins.") :]
    return resolved


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _collect_entrypoints(root: Path) -> set[str]:
    """``module:function`` entries declared in pyproject.toml."""
    entries: set[str] = set()
    pyproject = root / "pyproject.toml"
    if not pyproject.exists():
        return entries
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, OSError):
        return entries
    tables = []
    project = data.get("project", {})
    if isinstance(project, dict):
        for key in ("scripts", "gui-scripts"):
            if isinstance(project.get(key), dict):
                tables.append(project[key])
        eps = project.get("entry-points", {})
        if isinstance(eps, dict):
            for group, value in eps.items():
                if group.startswith("console_scripts") and isinstance(value, dict):
                    tables.append(value)
    poetry = data.get("tool", {}).get("poetry", {})
    if isinstance(poetry, dict) and isinstance(poetry.get("scripts"), dict):
        tables.append(poetry["scripts"])
    for table in tables:
        for _name, target in table.items():
            if not isinstance(target, str):
                continue
            if ":" in target:
                mod, func = target.split(":", 1)
                entries.add(f"{mod.strip()}:{func.strip()}")
            elif "." in target:
                mod, _, func = target.rpartition(".")
                entries.add(f"{mod}:{func}")
    return entries


def collect_test_references(root: Path) -> set[str]:
    """Names of functions called from test files (``tests/**/test_*.py``)."""
    names: set[str] = set()
    for path in root.rglob("*.py"):
        if path.is_symlink():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        is_test = path.name.startswith("test_") or path.name.endswith("_test.py")
        in_tests_dir = bool(rel.parts) and rel.parts[0] in {"tests", "test"}
        if not (is_test or (in_tests_dir and path.name != "conftest.py")):
            continue
        if path.name == "conftest.py":
            continue
        try:
            tree = ast.parse(path.read_bytes(), filename=str(path))
        except (SyntaxError, UnicodeDecodeError, OSError, ValueError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    names.add(func.id)
                elif isinstance(func, ast.Attribute):
                    names.add(func.attr)
    return names


def _own_nodes(body: list[ast.stmt]) -> Iterable[ast.AST]:
    """Walk statements without descending into nested functions/classes."""
    stack: list[ast.AST] = list(reversed(body))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        children = list(ast.iter_child_nodes(node))
        stack.extend(reversed(children))


def _is_self_receiver(node: ast.AST) -> bool:
    """Whether *node* is ``self``/``cls`` or an attribute/subscript chain off it."""
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return isinstance(node, ast.Name) and node.id in {"self", "cls"}


def _dangerous_call(node: ast.Call, aliases: dict[str, str]) -> str | None:
    func = node.func
    resolved: str | None
    if isinstance(func, ast.Name):
        resolved = aliases.get(func.id, func.id)
    elif isinstance(func, ast.Attribute):
        resolved = _resolve_dotted(func, aliases)
    else:
        resolved = None
    if resolved:
        if resolved.startswith("builtins."):
            resolved = resolved[len("builtins.") :]
        if resolved in _DANGEROUS_BUILTINS:
            return resolved
        if resolved in {"io.open", "io.FileIO", "io.open_code"}:
            return resolved
        if resolved.startswith("urllib."):
            attr = resolved.rsplit(".", 1)[-1]
            if resolved.startswith("urllib.request") or attr in {"urlopen", "urlretrieve"}:
                return resolved
        else:
            for root in sorted(_DANGEROUS_ROOTS):
                if resolved == root or resolved.startswith(root + "."):
                    return resolved
            parts = resolved.split(".")
            if parts[0] == "os" and len(parts) >= 2 and parts[1] in _OS_DANGEROUS:
                return f"os.{parts[1]}"
    if isinstance(func, ast.Attribute) and func.attr in _DANGEROUS_ATTRS:
        if not _is_self_receiver(func.value):
            return func.attr
    return None


class _IOAnalyzer:
    """Detect IO/network/DB/CLI usage directly or through local helper calls.

    Calls to functions defined in the same module (or imported from another
    project module) are followed with cycle protection, so a public ``main``
    that delegates to a helper opening files or building an argparse parser is
    excluded even though the dangerous call is not in its own body.
    """

    def __init__(self, modules: list["_ParsedModule"]):
        self._modules = {pm.module: pm for pm in modules}
        # (module, qualname) -> (defining module, function node)
        self._functions: dict[
            tuple[str, str],
            tuple["_ParsedModule", ast.FunctionDef | ast.AsyncFunctionDef],
        ] = {}
        for pm in modules:
            for stmt in _iter_top_level_defs(pm.tree.body):
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._functions[(pm.module, stmt.name)] = (pm, stmt)
                elif isinstance(stmt, ast.ClassDef):
                    for item in stmt.body:
                        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            self._functions[(pm.module, f"{stmt.name}.{item.name}")] = (
                                pm,
                                item,
                            )
        self._memo: dict[tuple[str, str], str | None] = {}
        self._active: set[tuple[str, str]] = set()
        self._cycle_hit = False

    def find_in_function(
        self,
        module: str | None,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        qualname: str,
        *,
        aliases: dict[str, str] | None = None,
        is_package: bool | None = None,
    ) -> str | None:
        key = (module or "", qualname)
        if module is not None and key in self._memo:
            return self._memo[key]
        if key in self._active:
            # A cycle was cut short; ancestors must not memoize a ``None``
            # result computed from this incomplete traversal (the cycle may
            # hide an IO call reachable through the other entry point).
            self._cycle_hit = True
            return None
        top_level = not self._active
        if top_level:
            self._cycle_hit = False
        self._active.add(key)
        try:
            pm = self._modules.get(module or "")
            result = self._scan(
                node,
                aliases if aliases is not None else (pm.aliases if pm else {}),
                module=module,
                is_package=(
                    is_package
                    if is_package is not None
                    else bool(pm and pm.path.name == "__init__.py")
                ),
            )
        finally:
            self._active.discard(key)
        if module is not None and (result is not None or not self._cycle_hit):
            # Positive results are always valid; negative results are only
            # memoized when the traversal did not hit a cycle.
            self._memo[key] = result
        return result

    def _scan(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        aliases: dict[str, str],
        *,
        module: str | None,
        is_package: bool,
    ) -> str | None:
        package_parts: list[str] = []
        if module:
            parts = module.split(".")
            package_parts = parts if is_package else parts[:-1]
        hit: str | None = None

        def walk_scope(nodes: list[ast.stmt], base_aliases: dict[str, str]) -> None:
            nonlocal hit
            if hit is not None:
                return
            scope_aliases = dict(base_aliases)
            for sub in _own_nodes(nodes):
                if isinstance(sub, (ast.Import, ast.ImportFrom)):
                    _apply_import(sub, scope_aliases, package_parts)

            def visit(current: ast.AST) -> None:
                nonlocal hit
                if hit is not None:
                    return
                if isinstance(current, ast.Call):
                    found = _dangerous_call(current, scope_aliases)
                    if found:
                        hit = found
                        return
                    target = self._resolve_call(module, current.func, scope_aliases)
                    if target is not None:
                        target_pm, target_node, target_qualname = target
                        nested = self.find_in_function(
                            target_pm.module, target_node, target_qualname
                        )
                        if nested:
                            hit = f"{target_qualname} -> {nested}"
                            return
                if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    # Decorators and defaults run in the enclosing scope.
                    for dec in current.decorator_list:
                        visit(dec)
                    for default in list(current.args.defaults) + [
                        d for d in current.args.kw_defaults if d is not None
                    ]:
                        visit(default)
                    walk_scope(current.body, scope_aliases)
                    return
                if isinstance(current, ast.ClassDef):
                    for dec in current.decorator_list:
                        visit(dec)
                    for base in current.bases:
                        visit(base)
                    walk_scope(current.body, scope_aliases)
                    return
                if isinstance(current, ast.Lambda):
                    visit(current.body)
                    return
                for child in ast.iter_child_nodes(current):
                    visit(child)

            for sub in nodes:
                visit(sub)

        walk_scope(node.body, aliases)
        return hit

    def _resolve_call(
        self, current_module: str | None, func: ast.AST, aliases: dict[str, str]
    ) -> tuple["_ParsedModule", ast.FunctionDef | ast.AsyncFunctionDef, str] | None:
        canonical: str | None = None
        if isinstance(func, ast.Name):
            if func.id in aliases:
                canonical = aliases[func.id]
            else:
                target = self._functions.get((current_module or "", func.id))
                if target is None:
                    return None
                return target[0], target[1], func.id
        elif isinstance(func, ast.Attribute):
            canonical = _resolve_dotted(func, aliases)
        if not canonical:
            return None
        parts = canonical.split(".")
        for index in range(len(parts) - 1, 0, -1):
            module_name = ".".join(parts[:index])
            if module_name not in self._modules:
                continue
            qualname = ".".join(parts[index:])
            target = self._functions.get((module_name, qualname))
            if target is not None:
                return target[0], target[1], qualname
            return None
        return None


def _find_io_access(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    aliases: dict[str, str],
    *,
    module: str | None = None,
    is_package: bool = False,
) -> str | None:
    """Direct IO check used when no project-wide index is available."""
    return _IOAnalyzer([]).find_in_function(
        module, node, "<direct>", aliases=aliases, is_package=is_package
    )


# Built-in exceptions that commonly signal rejected/invalid input. Explicit
# ``raise ValueError(...)`` or a documented ``:raises ValueError:`` makes the
# harness treat it as an expected validation error instead of a crash. Other
# built-ins (KeyError, IndexError, AssertionError, ...) usually indicate real
# bugs, so they are deliberately not included.
_EXPECTED_BUILTIN_ERRORS = frozenset(
    {
        "ValueError",
        "TypeError",
        "OverflowError",
        "UnicodeDecodeError",
        "UnicodeEncodeError",
    }
)


def _leaf_kinds(spec: TypeSpec) -> set[str]:
    if not spec.args:
        return {spec.kind}
    result: set[str] = set()
    for arg in spec.args:
        result |= _leaf_kinds(arg)
    return result


def _has_text_bytes_union(spec: TypeSpec) -> bool:
    """True for ``str | bytes``-style annotations (text APIs accepting bytes)."""
    kinds = _leaf_kinds(spec)
    return "str" in kinds and bool(kinds & {"bytes", "bytearray"})


def _builtin_error_name(name: str) -> str | None:
    if name in _EXPECTED_BUILTIN_ERRORS:
        return name
    if name.startswith("builtins."):
        bare = name[len("builtins.") :]
        if bare in _EXPECTED_BUILTIN_ERRORS:
            return bare
    return None


def _raised_builtin_exceptions(
    node: ast.FunctionDef | ast.AsyncFunctionDef, aliases: dict[str, str]
) -> list[str]:
    found: list[str] = []
    for sub in _own_nodes(node.body):
        if not isinstance(sub, ast.Raise) or sub.exc is None:
            continue
        target = sub.exc.func if isinstance(sub.exc, ast.Call) else sub.exc
        resolved: str | None = None
        if isinstance(target, ast.Name):
            resolved = aliases.get(target.id, target.id)
        elif isinstance(target, ast.Attribute):
            resolved = _resolve_dotted(target, aliases)
        name = _builtin_error_name(resolved or "")
        if name and name not in found:
            found.append(name)
    return found


def _is_underline(text: str) -> bool:
    return len(text) >= 3 and set(text) <= set("=-~^\"'`#*+_:.")


def _documented_exception_names(doc: str) -> list[str]:
    """Exception names from Sphinx, Google and NumPy docstring sections."""
    names: list[str] = []
    lines = doc.splitlines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        match = re.match(r":raises?\s+([^:]+):", stripped)
        if match:
            for item in match.group(1).split(","):
                name = item.strip().split()[0] if item.strip() else ""
                if re.fullmatch(r"[A-Za-z_][\w.]*", name):
                    names.append(name)
            continue
        if stripped.rstrip(":").lower() != "raises":
            continue
        base_indent = len(line) - len(line.lstrip())
        next_line = lines[index + 1].strip() if index + 1 < len(lines) else ""
        if _is_underline(next_line):
            # NumPy style: ``Raises`` / ``------`` / ``ValueError`` entries.
            for pos in range(index + 2, len(lines)):
                entry = lines[pos]
                if not entry.strip():
                    continue
                indent = len(entry) - len(entry.lstrip())
                if indent < base_indent:
                    break
                if indent == base_indent:
                    following = (
                        lines[pos + 1].strip() if pos + 1 < len(lines) else ""
                    )
                    if _is_underline(following):
                        # Next section heading (e.g. ``Notes`` / ``-----``).
                        break
                    item = re.match(r"([A-Za-z_][\w.]*)", entry.strip())
                    if item:
                        names.append(item.group(1))
        elif stripped.lower() == "raises:":
            # Google style: ``Raises:`` followed by indented ``Name: reason``.
            entry_indent: int | None = None
            for entry in lines[index + 1 :]:
                if not entry.strip():
                    continue
                indent = len(entry) - len(entry.lstrip())
                if indent <= base_indent:
                    break
                if entry_indent is None:
                    entry_indent = indent
                if indent == entry_indent:
                    item = re.match(r"([A-Za-z_][\w.]*)\s*:", entry.strip())
                    if item:
                        names.append(item.group(1))
    return names


def _documented_builtin_exceptions(doc: str) -> list[str]:
    found: list[str] = []
    for raw in _documented_exception_names(doc):
        name = _builtin_error_name(raw)
        if name and name not in found:
            found.append(name)
    return found


def _count_branches(node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    counter = 0
    for sub in _own_nodes(node.body):
        if isinstance(
            sub,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.Try,
                ast.With,
                ast.AsyncWith,
                ast.BoolOp,
                ast.IfExp,
                ast.comprehension,
            ),
        ):
            counter += 1
        elif hasattr(ast, "match_case") and isinstance(sub, ast.match_case):
            counter += 2
    return counter


def _is_generator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for sub in _own_nodes(node.body):
        if isinstance(sub, (ast.Yield, ast.YieldFrom)):
            return True
    return False


_SAFE_BASES = {
    "object",
    "typing.Generic",
    "abc.ABC",
}


def _base_expr(node: ast.expr) -> ast.expr:
    """Unwrap a generic base ``Base[T]`` to ``Base``."""
    return node.value if isinstance(node, ast.Subscript) else node


def _dataclass_generates_init(cls: ast.ClassDef, aliases: dict[str, str]) -> bool:
    for dec in cls.decorator_list:
        if _resolve_decorator(dec, aliases) not in DATACLASS_DECORATORS:
            continue
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg == "init" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    return False
        return True
    return False


def _dataclass_field_has_default(item: ast.AnnAssign, aliases: dict[str, str]) -> bool:
    value = item.value
    if value is None:
        return False
    if isinstance(value, ast.Call):
        func = _resolve_dotted(value.func, aliases) or ""
        if func == "dataclasses.field" or func == "field" or func.endswith(".field"):
            for kw in value.keywords:
                if kw.arg in {"default", "default_factory"}:
                    return True
                if kw.arg == "init" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    return True  # excluded from the generated __init__
            return False
    return True


def _is_classvar(item: ast.AnnAssign, aliases: dict[str, str]) -> bool:
    ann = item.annotation
    base = _resolve_dotted(ann.value if isinstance(ann, ast.Subscript) else ann, aliases)
    return base in {"typing.ClassVar", "typing_extensions.ClassVar"}


def _required_init_args(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    a = fn.args
    positional = list(a.posonlyargs) + list(a.args)
    if positional:
        positional = positional[1:]  # drop self / cls
    defaults = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
    required = [p.arg for p, d in zip(positional, defaults) if d is None]
    required += [p.arg for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]
    return required


def _class_is_instantiable(
    cls: ast.ClassDef,
    aliases: dict[str, str],
    local_classes: dict[str, ast.ClassDef] | None = None,
    _seen: frozenset[str] = frozenset(),
) -> tuple[bool, str]:
    """Can ``Cls()`` be called with no arguments (best effort, static)?"""
    local_classes = local_classes or {}
    is_dataclass = _dataclass_generates_init(cls, aliases)

    init: ast.FunctionDef | None = None
    new: ast.FunctionDef | None = None
    for item in cls.body:
        if isinstance(item, ast.FunctionDef):
            if item.name == "__init__" and init is None:
                init = item
            elif item.name == "__new__" and new is None:
                new = item

    if is_dataclass and init is None:
        required_fields = []
        for item in cls.body:
            if not (isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)):
                continue
            if _is_classvar(item, aliases):
                continue
            if not _dataclass_field_has_default(item, aliases):
                required_fields.append(item.target.id)
        if required_fields:
            return False, f"dataclass requires fields: {', '.join(required_fields)}"
        # Inherited dataclass fields become part of the generated __init__.
        for base in cls.bases:
            base_name = _dotted(_base_expr(base)) or ""
            base_cls = local_classes.get(base_name)
            if base_cls is not None and _dataclass_generates_init(base_cls, aliases):
                ok, why = _class_is_instantiable(
                    base_cls, aliases, local_classes, _seen | {cls.name}
                )
                if not ok:
                    return ok, why
        return True, ""

    if init is not None:
        required = _required_init_args(init)
        if required:
            return False, f"__init__ requires arguments: {', '.join(required)}"
        return True, ""
    if new is not None:
        required = _required_init_args(new)
        if required:
            return False, f"__new__ requires arguments: {', '.join(required)}"
        return True, ""

    # No own __init__/__new__: the class is constructible if every base is
    # known to be constructible without arguments as well.
    for base in cls.bases:
        plain_base = _base_expr(base)
        raw_name = _dotted(plain_base) or ""
        resolved = _resolve_dotted(plain_base, aliases) or raw_name
        if resolved in _SAFE_BASES:
            continue
        base_cls = local_classes.get(raw_name)
        if base_cls is not None:
            if base_cls.name in _seen or base_cls is cls:
                return False, "class inherits __init__ from a base class"
            ok, why = _class_is_instantiable(
                base_cls, aliases, local_classes, _seen | {cls.name}
            )
            if ok:
                continue
            return False, f"class {cls.name} inherits an unusable base {base_cls.name} ({why})"
        return False, "class inherits __init__ from a base class"
    return True, ""


def _literal_int(node: ast.expr) -> int | None:
    """Return the integer value of a literal (including unary +/-)."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        return None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        inner = _literal_int(node.operand)
        if inner is None:
            return None
        return -inner if isinstance(node.op, ast.USub) else inner
    return None


def _default_nonneg(node: ast.expr | None) -> bool | None:
    """Whether a literal default value is a non-negative int/sequence of ints."""
    if node is None:
        return None
    literal = _literal_int(node)
    if literal is not None:
        return literal >= 0
    if isinstance(node, (ast.Tuple, ast.List)) and node.elts:
        flags = [_default_nonneg(item) for item in node.elts]
        if any(flag is False for flag in flags):
            return False
        if all(flag is True for flag in flags):
            return True
    return None


def _analyze_function(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    module: str,
    file_rel: str,
    class_name: str | None,
    class_node: ast.ClassDef | None,
    aliases: dict[str, str],
    all_names: set[str],
    entrypoints: set[str],
    test_calls: set[str],
    expected_exceptions: list[str],
    file_size: int,
    type_aliases: dict[str, ast.expr] | None = None,
    local_classes: dict[str, ast.ClassDef] | None = None,
    io_analyzer: "_IOAnalyzer | None" = None,
) -> tuple[Candidate | None, Excluded | None]:
    qualname = f"{class_name}.{node.name}" if class_name else node.name

    def exclude(reason: str) -> tuple[None, Excluded]:
        return None, Excluded(module, qualname, file_rel, node.lineno, reason)

    if node.name.startswith("_"):
        return exclude("private")
    if _is_generator(node):  # type: ignore[arg-type]
        return exclude("generator function")
    is_async = isinstance(node, ast.AsyncFunctionDef)

    mode = "function"
    cached = False
    for dec in node.decorator_list:
        dname = _decorator_name(dec)
        resolved_dec = _resolve_decorator(dec, aliases)
        if class_node is not None and resolved_dec in {"staticmethod", "classmethod"}:
            mode = resolved_dec
            continue
        if resolved_dec in ALLOWED_DECORATORS:
            if resolved_dec in CACHED_DECORATORS:
                cached = True
            continue
        return exclude(f"decorated with @{dname}")
    if class_node is not None and mode == "function":
        mode = "method"

    if class_node is not None and mode == "method":
        ok, why = _class_is_instantiable(class_node, aliases, local_classes)
        if not ok:
            return exclude(f"class {class_name} is not trivially constructible ({why})")

    args = node.args
    if args.vararg or args.kwarg:
        return exclude("uses *args/**kwargs")
    positional = list(args.posonlyargs) + list(args.args)
    pos_kinds = ["posonly"] * len(args.posonlyargs) + ["positional"] * len(args.args)
    if class_node is not None and mode in {"method", "classmethod"} and positional:
        positional = positional[1:]
        pos_kinds = pos_kinds[1:]
    pos_defaults: list[ast.expr | None] = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)

    params: list[ParamInfo] = []
    unsupported: str | None = None
    skipped_positional = False
    for arg, kind, default in zip(positional, pos_kinds, pos_defaults):
        has_default = default is not None
        spec = (
            resolve_annotation(arg.annotation, aliases, type_aliases=type_aliases)
            if arg.annotation is not None
            else None
        )
        if spec is not None and spec.kind != "none":
            params.append(
                ParamInfo(arg.arg, spec, kind, has_default, True, _default_nonneg(default))
            )
            continue
        if not has_default:
            if arg.annotation is None:
                unsupported = f"unannotated parameter {arg.arg!r}"
            else:
                unsupported = f"unsupported type for parameter {arg.arg!r}"
            break
        if kind == "posonly":
            # A skipped positional-only parameter cannot be bypassed with a keyword.
            unsupported = (
                f"positional-only parameter {arg.arg!r} with a default cannot be skipped"
            )
            break
        # Leave this positional-or-keyword parameter at its default.  The
        # harness passes any later parameters by keyword so nothing shifts.
        skipped_positional = True
    if unsupported is None:
        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            has_default = default is not None
            spec = (
                resolve_annotation(arg.annotation, aliases, type_aliases=type_aliases)
                if arg.annotation is not None
                else None
            )
            if spec is not None and spec.kind != "none":
                params.append(
                    ParamInfo(
                        arg.arg, spec, "kwonly", has_default, True, _default_nonneg(default)
                    )
                )
                continue
            if not has_default:
                if arg.annotation is None:
                    unsupported = f"unannotated parameter {arg.arg!r}"
                else:
                    unsupported = f"unsupported type for parameter {arg.arg!r}"
                break
    if unsupported:
        return exclude(unsupported)

    if not params:
        return exclude("no fuzzable parameters")
    if len(params) > MAX_FUZZED_PARAMS:
        return exclude(f"too many parameters ({len(params)} > {MAX_FUZZED_PARAMS})")
    for p in params:
        assert p.type is not None
        if p.type.depth() > MAX_CONTAINER_DEPTH:
            return exclude(f"parameter {p.name!r} is nested too deeply")
    if cached and any(p.type is None or not p.type.is_hashable() for p in params):
        return exclude("lru_cache requires hashable arguments")

    if io_analyzer is not None:
        io_hit = io_analyzer.find_in_function(
            module,
            node,
            qualname,
            aliases=aliases,
            is_package=file_rel.endswith("__init__.py"),
        )
    else:
        io_hit = _find_io_access(
            node,
            aliases,
            module=module,
            is_package=file_rel.endswith("__init__.py"),
        )
    if io_hit:
        return exclude(f"uses io/network/db ({io_hit})")

    expected_exceptions = list(expected_exceptions)
    if any(p.type is not None and _has_text_bytes_union(p.type) for p in params):
        # Bytes passed to a text API (``str | bytes``) are commonly decoded as
        # UTF-8; invalid sequences raising UnicodeDecodeError/UnicodeEncodeError
        # are expected validation errors rather than crashes.
        for name in ("UnicodeDecodeError", "UnicodeEncodeError"):
            marker = f"builtins.{name}"
            if marker not in expected_exceptions:
                expected_exceptions.append(marker)
    if any(
        any(hint in p.name.lower() for hint in ("encoding", "codec", "charset"))
        for p in params
    ):
        # APIs that accept a codec/encoding name validate it at runtime: fuzzed
        # names legitimately raise LookupError (unknown encoding) or ValueError
        # (e.g. "embedded null character") instead of indicating a library bug.
        for name in ("LookupError", "ValueError"):
            marker = f"builtins.{name}"
            if marker not in expected_exceptions:
                expected_exceptions.append(marker)
    docstring = ast.get_docstring(node) or ""
    extra_errors = _raised_builtin_exceptions(node, aliases) + _documented_builtin_exceptions(
        docstring
    )
    for name in extra_errors:
        marker = f"builtins.{name}"
        if marker not in expected_exceptions:
            expected_exceptions.append(marker)

    branches = _count_branches(node)
    score = 0.0
    reasons: list[str] = ["public API"]
    score += 3.0

    if node.name in all_names:
        score += 4.0
        reasons.append("in __all__")
    entry_key = f"{module}:{node.name}" if class_name is None else f"{module}:{qualname}"
    if entry_key in entrypoints or (class_name is None and f"{module}:{node.name}" in entrypoints):
        score += 6.0
        reasons.append("declared entrypoint")
    lower_name = node.name.lower()
    if any(hint in lower_name for hint in NAME_HINTS):
        score += 2.0
        reasons.append("name suggests a parser/validator")
    if any(hint in module.lower() for hint in MODULE_HINTS):
        score += 1.0
        reasons.append("module looks like a parser/codec")
    if node.name in test_calls:
        score += 2.0
        reasons.append("called from tests")
    if all(p.type.is_scalar for p in params if p.type):
        score += 2.0
        reasons.append("scalar arguments")
    elif all(p.type is not None and p.type.depth() <= 1 for p in params):
        score += 1.0
    branch_score = min(3.0, branches * 0.3)
    if branch_score:
        score += branch_score
        reasons.append(f"{branches} branch(es)")
    body_len = (node.end_lineno or node.lineno) - node.lineno
    if body_len <= 80:
        score += 1.0
    elif body_len > 250:
        score -= 1.0
        reasons.append("very long function")
    if expected_exceptions:
        score += 0.5
        reasons.append("defines expected exceptions")

    doc = docstring
    candidate = Candidate(
        name=node.name,
        qualname=qualname,
        module=module,
        file=file_rel,
        lineno=node.lineno,
        params=params,
        mode=mode,
        class_name=class_name,
        expected_exceptions=list(expected_exceptions),
        score=round(score, 2),
        reasons=reasons,
        branches=branches,
        file_size=file_size,
        docstring=doc.splitlines()[0].strip() if doc else None,
        is_async=is_async,
        needs_keywords=skipped_positional,
    )
    return candidate, None


def _iter_top_level_defs(body: list[ast.stmt]) -> Iterable[ast.stmt]:
    for stmt in body:
        if isinstance(stmt, ast.If):
            # Only descend into statically constant branches: platform- or
            # version-gated definitions may not exist at import time.
            if isinstance(stmt.test, ast.Constant):
                branch = stmt.body if stmt.test.value else stmt.orelse
                yield from _iter_top_level_defs(branch)
            continue
        elif isinstance(stmt, ast.Try):
            yield from _iter_top_level_defs(stmt.body)
            yield from _iter_top_level_defs(stmt.orelse)
            yield from _iter_top_level_defs(stmt.finalbody)
            for handler in stmt.handlers:
                yield from _iter_top_level_defs(handler.body)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield stmt


@dataclass
class _ParsedModule:
    path: Path
    module: str
    tree: ast.Module
    aliases: dict[str, str]
    file_rel: str
    file_size: int


def _parse_modules(root: Path) -> list[_ParsedModule]:
    modules: list[_ParsedModule] = []
    for path in iter_python_files(root):
        module = module_name_for(root, path)
        if module is None:
            continue
        try:
            # Passing bytes to ast.parse honours BOMs and PEP 263 cookies.
            source_bytes = path.read_bytes()
            tree = ast.parse(source_bytes, filename=str(path))
        except (SyntaxError, UnicodeDecodeError, ValueError, OSError):
            continue
        aliases = _collect_aliases(
            tree, module=module, is_package=path.name == "__init__.py"
        )
        modules.append(
            _ParsedModule(
                path=path,
                module=module,
                tree=tree,
                aliases=aliases,
                file_rel=path.relative_to(root).as_posix(),
                file_size=len(source_bytes),
            )
        )
    return modules


def _build_exception_index(modules: list[_ParsedModule]):
    """Index project classes and return ``(class_keys, is_exception)``."""
    # qname -> [(resolved base dotted name, defining module), ...]
    raw_bases: dict[str, list[tuple[str, str]]] = {}
    for pm in modules:
        for stmt in pm.tree.body:
            if not isinstance(stmt, ast.ClassDef):
                continue
            bases: list[tuple[str, str]] = []
            for base in stmt.bases:
                resolved = _resolve_dotted(base, pm.aliases)
                if resolved:
                    bases.append((resolved, pm.module))
            raw_bases[f"{pm.module}.{stmt.name}"] = bases
    cache: dict[str, bool] = {}

    def is_exception(qname: str, seen: frozenset[str] = frozenset()) -> bool:
        if qname in cache:
            return cache[qname]
        if qname not in raw_bases:
            last = qname.rsplit(".", 1)[-1]
            obj = getattr(builtins, last, None)
            return isinstance(obj, type) and issubclass(obj, BaseException)
        if qname in seen:
            return False
        result = False
        for resolved, module in raw_bases[qname]:
            base = resolved
            if "." not in base:
                local = f"{module}.{base}"
                if local in raw_bases:
                    base = local
            if is_exception(base, seen | {qname}):
                result = True
                break
        if not seen:
            cache[qname] = result
        return result

    return set(raw_bases), is_exception, raw_bases


def _exception_classes(
    pm: _ParsedModule, class_keys: set[str], is_exception
) -> list[str]:
    names: list[str] = []
    for stmt in pm.tree.body:
        if isinstance(stmt, ast.ClassDef) and not stmt.name.startswith("_"):
            if is_exception(f"{pm.module}.{stmt.name}"):
                names.append(stmt.name)
    # Exception classes imported via ``from ... import Name`` are re-exported
    # by this module; the harness can import the local binding from here too.
    for stmt in pm.tree.body:
        if not isinstance(stmt, ast.ImportFrom):
            continue
        for alias in stmt.names:
            if alias.name == "*":
                continue
            local_name = alias.asname or alias.name
            if local_name.startswith("_") or local_name in names:
                continue
            canonical = pm.aliases.get(local_name)
            if canonical and canonical in class_keys and is_exception(canonical):
                names.append(local_name)
    return names


def _project_bases(qname: str, raw_bases: dict) -> list[str]:
    """Direct project-class bases of *qname* (resolved to module.qname)."""
    result: list[str] = []
    for resolved, module in raw_bases.get(qname, []):
        base = resolved
        if "." not in base:
            local = f"{module}.{base}"
            if local in raw_bases:
                base = local
        if base in raw_bases and base != qname:
            result.append(base)
    return result


def _module_dependencies(pm: _ParsedModule, project_modules: set[str]) -> set[str]:
    """Project modules imported unconditionally at the top level of *pm*.

    Imports inside ``try``/``if`` blocks (optional dependencies, TYPE_CHECKING
    blocks) are deliberately ignored: importing them from a generated harness
    could fail even though the project handles the absence gracefully.
    """
    package_parts: list[str] = []
    if pm.module:
        parts = pm.module.split(".")
        package_parts = parts if pm.path.name == "__init__.py" else parts[:-1]
    deps: set[str] = set()
    for stmt in pm.tree.body:
        names: list[str] = []
        if isinstance(stmt, ast.Import):
            names = [alias.name for alias in stmt.names]
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.level:
                if stmt.level > len(package_parts):
                    continue
                base_parts = package_parts[: len(package_parts) - (stmt.level - 1)]
                if stmt.module:
                    base_parts = base_parts + stmt.module.split(".")
                base = ".".join(base_parts)
            else:
                base = stmt.module or ""
            names = [
                f"{base}.{alias.name}" if base else alias.name
                for alias in stmt.names
                if alias.name != "*"
            ]
        else:
            continue
        for target in names:
            target_parts = target.split(".")
            for index in range(len(target_parts), 0, -1):
                prefix = ".".join(target_parts[:index])
                if prefix in project_modules:
                    deps.add(prefix)
                    break
    deps.discard(pm.module)
    return deps


def _referenced_exception_qnames(
    pm: _ParsedModule, class_keys: set[str], is_exception
) -> set[str]:
    """Project exception classes named anywhere in *pm* (raises, args, bases)."""
    referenced: set[str] = set()
    for node in ast.walk(pm.tree):
        qname: str | None = None
        if isinstance(node, ast.Name):
            qname = pm.aliases.get(node.id)
            if qname is None:
                local = f"{pm.module}.{node.id}"
                if local in class_keys:
                    qname = local
        elif isinstance(node, ast.Attribute):
            qname = _resolve_dotted(node, pm.aliases)
        if qname in class_keys and is_exception(qname):
            referenced.add(qname)
    return referenced


def _foreign_exception_classes(
    pm: _ParsedModule,
    modules_by_name: dict[str, _ParsedModule],
    reachable: set[str],
    referenced: set[str],
    raw_bases: dict,
    class_keys: set[str],
    is_exception,
    local_names: list[str],
) -> list[str]:
    """Referenced exception classes from modules imported (transitively) by *pm*.

    A parser often raises exception classes defined in another module of the
    same project.  Importing the public exception classes that the reachable
    modules actually reference (and that are not already covered locally) lets
    the harness treat those domain errors as expected validation errors
    without swallowing unrelated exception types from the project.
    """
    covered: set[str] = set()
    for name in local_names:
        local_qname = f"{pm.module}.{name}"
        if local_qname in class_keys:
            covered.add(local_qname)
        else:
            canonical = pm.aliases.get(name)
            if canonical and canonical in class_keys:
                covered.add(canonical)
    public_classes: dict[str, tuple[str, str]] = {}
    for module_name in sorted(reachable):
        other = modules_by_name.get(module_name)
        if other is None or other is pm:
            continue
        for stmt in other.tree.body:
            if (
                isinstance(stmt, ast.ClassDef)
                and not stmt.name.startswith("_")
                and f"{other.module}.{stmt.name}" in class_keys
                and is_exception(f"{other.module}.{stmt.name}")
            ):
                public_classes[f"{other.module}.{stmt.name}"] = (other.module, stmt.name)
    candidates = {
        qname
        for qname in public_classes
        if qname in referenced and qname not in covered
    }
    result: list[str] = []
    for qname in sorted(candidates):
        bases = _project_bases(qname, raw_bases)
        if any(base in candidates for base in bases):
            continue  # covered by its included base class
        module_name, name = public_classes[qname]
        result.append(f"{module_name}:{name}")
    return result


# Framework application objects worth fuzzing at the HTTP layer.  Only
# frameworks whose WSGI/ASGI protocol is handled directly by the generated
# harness are listed here; the analyzer never imports the framework.
_HTTP_APP_CONSTRUCTORS = {
    "fastapi.FastAPI": "asgi",
    "fastapi.applications.FastAPI": "asgi",
    "starlette.applications.Starlette": "asgi",
    "flask.Flask": "wsgi",
    "flask.app.Flask": "wsgi",
}
_HTTP_FRAMEWORK_LABELS = {
    "fastapi.FastAPI": "FastAPI",
    "fastapi.applications.FastAPI": "FastAPI",
    "starlette.applications.Starlette": "Starlette",
    "flask.Flask": "Flask",
    "flask.app.Flask": "Flask",
}


def _http_app_candidates(pm: _ParsedModule) -> list[Candidate]:
    """Find module-level ``app = FastAPI()`` / ``Flask(__name__)`` objects."""
    found: list[Candidate] = []
    for stmt in _own_nodes(pm.tree.body):
        value: ast.expr | None
        if isinstance(stmt, ast.Assign):
            targets = [t for t in stmt.targets if isinstance(t, ast.Name)]
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            targets = [stmt.target]
            value = stmt.value
        else:
            continue
        if not targets or not isinstance(value, ast.Call):
            continue
        canonical = _resolve_dotted(value.func, pm.aliases)
        framework = _HTTP_APP_CONSTRUCTORS.get(canonical or "")
        if framework is None or canonical is None:
            continue
        label = _HTTP_FRAMEWORK_LABELS.get(canonical, canonical)
        for target in targets:
            if target.id.startswith("_"):
                continue
            found.append(
                Candidate(
                    name=f"http-{target.id}",
                    qualname=target.id,
                    module=pm.module,
                    file=pm.file_rel,
                    lineno=stmt.lineno,
                    params=[],
                    mode="http",
                    score=95.0,
                    reasons=[
                        f"top-level {label} application",
                        f"HTTP {framework.upper()} request fuzzing",
                    ],
                    file_size=pm.file_size,
                    kind="http",
                    framework=framework,
                )
            )
    return found


def discover(
    root: Path, *, include_excluded: bool = False
) -> tuple[list[Candidate], list[Excluded]]:
    """Find and rank fuzzable candidates in *root*.

    Returns ``(candidates, excluded)`` sorted by descending score.
    """
    root = Path(root).resolve()
    entrypoints = _collect_entrypoints(root)
    test_calls = collect_test_references(root)
    modules = _parse_modules(root)
    io_analyzer = _IOAnalyzer(modules)
    class_keys, is_exception, raw_bases = _build_exception_index(modules)
    modules_by_name = {pm.module: pm for pm in modules}
    project_modules = set(modules_by_name)
    deps = {pm.module: _module_dependencies(pm, project_modules) for pm in modules}
    reachable_cache: dict[str, set[str]] = {}
    referenced_cache: dict[str, set[str]] = {}

    def reachable_from(module_name: str) -> set[str]:
        if module_name in reachable_cache:
            return reachable_cache[module_name]
        seen: set[str] = set()
        stack = list(deps.get(module_name, ()))
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(deps.get(current, ()))
        reachable_cache[module_name] = seen
        return seen

    def referenced_from(module_name: str) -> set[str]:
        if module_name not in referenced_cache:
            target = modules_by_name.get(module_name)
            referenced_cache[module_name] = (
                _referenced_exception_qnames(target, class_keys, is_exception)
                if target is not None
                else set()
            )
        return referenced_cache[module_name]
    candidates: list[Candidate] = []
    excluded: list[Excluded] = []
    seen_keys: set[tuple[str, str]] = set()

    for pm in modules:
        all_names = _collect_all(pm.tree)
        exceptions = _exception_classes(pm, class_keys, is_exception)
        reachable_modules = reachable_from(pm.module)
        referenced_exceptions = set(referenced_from(pm.module))
        for reachable_module in reachable_modules:
            referenced_exceptions |= referenced_from(reachable_module)
        exceptions.extend(
            _foreign_exception_classes(
                pm,
                modules_by_name,
                reachable_modules,
                referenced_exceptions,
                raw_bases,
                class_keys,
                is_exception,
                exceptions,
            )
        )
        type_aliases = _collect_type_aliases(pm.tree, pm.aliases)
        local_classes = {
            stmt.name: stmt
            for stmt in pm.tree.body
            if isinstance(stmt, ast.ClassDef)
        }

        def consider(
            node: ast.FunctionDef | ast.AsyncFunctionDef,
            *,
            class_name: str | None,
            class_node: ast.ClassDef | None,
            pm=pm,
            all_names=all_names,
            exceptions=exceptions,
            type_aliases=type_aliases,
            local_classes=local_classes,
        ) -> None:
            qualname = f"{class_name}.{node.name}" if class_name else node.name
            key = (pm.module, qualname)
            if key in seen_keys:
                return
            cand, exc = _analyze_function(
                node,
                module=pm.module,
                file_rel=pm.file_rel,
                class_name=class_name,
                class_node=class_node,
                aliases=pm.aliases,
                all_names=all_names,
                entrypoints=entrypoints,
                test_calls=test_calls,
                expected_exceptions=exceptions,
                file_size=pm.file_size,
                type_aliases=type_aliases,
                local_classes=local_classes,
                io_analyzer=io_analyzer,
            )
            if cand:
                seen_keys.add(key)
                candidates.append(cand)
            elif exc and include_excluded:
                seen_keys.add(key)
                excluded.append(exc)

        for stmt in _iter_top_level_defs(pm.tree.body):
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                consider(stmt, class_name=None, class_node=None)
            elif isinstance(stmt, ast.ClassDef):
                if stmt.name.startswith("_"):
                    continue
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name != "__init__":
                        consider(item, class_name=stmt.name, class_node=stmt)

        for http_candidate in _http_app_candidates(pm):
            key = (http_candidate.module, http_candidate.qualname)
            if key not in seen_keys:
                seen_keys.add(key)
                candidates.append(http_candidate)

    candidates.sort(key=lambda c: (-c.score, c.module, c.qualname))
    excluded.sort(key=lambda e: (e.module, e.qualname))
    return candidates, excluded


def assign_unique_names(candidates: list[Candidate], limit: int | None = None) -> list[Candidate]:
    """Pick the best candidates and give them unique, file-system-safe names."""
    chosen = candidates[:limit] if limit else list(candidates)
    used: set[str] = set()
    result: list[Candidate] = []
    for cand in chosen:
        base = cand.name.replace("_", "-").strip("-") or "target"
        if cand.class_name:
            base = f"{cand.class_name}-{cand.name}".replace("_", "-")
        name = base
        if name.casefold() in used:
            prefix = cand.module.rsplit(".", 1)[-1]
            name = f"{prefix}-{base}"
        counter = 2
        while name.casefold() in used:
            name = f"{base}-{counter}"
            counter += 1
        used.add(name.casefold())
        cand.name = name
        result.append(cand)
    return result
