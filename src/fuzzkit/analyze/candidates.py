"""Static discovery and scoring of fuzzable functions.

The analyzer only parses source (``ast``); it never imports or executes the
target project.  A candidate is a public synchronous function (or a method on
a trivially constructible class) whose required parameters have annotations
that we know how to feed from a ``FuzzedDataProvider``.
"""

from __future__ import annotations

import ast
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
        if self.kind == "set":
            return f"set[{self.args[0].describe()}]"
        if self.kind == "tuple":
            return "tuple[" + ", ".join(a.describe() for a in self.args) + "]"
        if self.kind == "tuple_var":
            return f"tuple[{self.args[0].describe()}, ...]"
        if self.kind == "dict":
            return f"dict[{self.args[0].describe()}, {self.args[1].describe()}]"
        if self.kind == "optional":
            return f"optional[{self.args[0].describe()}]"
        return self.kind

    @property
    def is_scalar(self) -> bool:
        return self.kind in {"bytes", "str", "int", "float", "bool"}

    def leaf_count(self) -> int:
        if not self.args:
            return 1
        return sum(a.leaf_count() for a in self.args)

    def depth(self) -> int:
        if not self.args:
            return 0
        return 1 + max(a.depth() for a in self.args)

    def is_hashable(self) -> bool:
        if self.kind in {"bytes", "str", "int", "float", "bool"}:
            return True
        if self.kind == "tuple":
            return all(a.is_hashable() for a in self.args)
        if self.kind == "tuple_var":
            return self.args[0].is_hashable()
        if self.kind == "optional":
            return self.args[0].is_hashable()
        return False

    def tag(self) -> str:
        if not self.args:
            return self.kind
        if self.kind in {"list", "set"}:
            return f"{self.kind}_of_{self.args[0].tag()}"
        if self.kind == "tuple_var":
            return f"tuple_var_of_{self.args[0].tag()}"
        if self.kind == "tuple":
            return "tuple_of_" + "_and_".join(a.tag() for a in self.args)
        if self.kind == "dict":
            return f"dict_of_{self.args[0].tag()}_to_{self.args[1].tag()}"
        if self.kind == "optional":
            return f"optional_of_{self.args[0].tag()}"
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

_BYTES_NAMES = {"builtins.bytes", "builtins.bytearray", "builtins.memoryview"}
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
    "builtins.frozenset",
    "typing.Set",
    "typing.FrozenSet",
    "typing.AbstractSet",
    "collections.abc.Set",
    "collections.abc.MutableSet",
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
_ANNOTATED_NAMES = {"typing.Annotated"}
_FINAL_NAMES = {"typing.Final"}


def _make_union(items: Iterable[TypeSpec]) -> TypeSpec | None:
    items = list(items)
    non_none = [t for t in items if t.kind != "none"]
    has_none = any(t.kind == "none" for t in items)
    if not non_none or len(non_none) > 1:
        return None
    inner = non_none[0]
    if inner.kind == "optional":
        return inner
    return TypeSpec("optional", (inner,)) if has_none else inner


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
    if name in _STR_NAMES:
        return TypeSpec("str")
    if name in _INT_NAMES:
        return TypeSpec("int")
    if name in _FLOAT_NAMES:
        return TypeSpec("float")
    if name in _BOOL_NAMES:
        return TypeSpec("bool")
    if name in _ANNOTATED_NAMES or name in _FINAL_NAMES:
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
        elem = args[0] if len(args) == 1 else TypeSpec("str")
        return TypeSpec("list", (elem,))
    if name in _SET_NAMES:
        elem = args[0] if len(args) == 1 else TypeSpec("str")
        if not elem.is_hashable():
            return None
        return TypeSpec("set", (elem,))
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
    node: ast.AST | None, aliases: dict[str, str], depth: int = 0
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
            return resolve_annotation(inner, aliases, depth + 1)
        return None
    if isinstance(node, (ast.Name, ast.Attribute)):
        canon = _resolve_dotted(node, aliases)
        if canon is None:
            return None
        if canon in _NONE_NAMES:
            return TypeSpec("none")
        return _from_canonical(canon, (), aliases, depth)
    if isinstance(node, ast.Subscript):
        canon = _resolve_dotted(node.value, aliases)
        if canon is None:
            return None
        slice_node = node.slice
        raw_args = list(slice_node.elts) if isinstance(slice_node, ast.Tuple) else [slice_node]
        args: list[TypeSpec] = []
        for raw in raw_args:
            if isinstance(raw, ast.Constant) and raw.value is Ellipsis:
                args.append(TypeSpec("ellipsis"))
                continue
            t = resolve_annotation(raw, aliases, depth + 1)
            if t is None:
                return None
            args.append(t)
        return _from_canonical(canon, tuple(args), aliases, depth)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = resolve_annotation(node.left, aliases, depth + 1)
        right = resolve_annotation(node.right, aliases, depth + 1)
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
}
_DANGEROUS_BUILTINS = {"open", "input", "exec", "eval", "compile", "breakpoint"}
_DANGEROUS_ROOTS = {
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "urllib",
    "urllib3",
    "subprocess",
    "sqlite3",
    "psycopg2",
    "pymysql",
    "MySQLdb",
    "redis",
    "boto3",
    "shutil",
    "httplib",
    "ftplib",
    "smtplib",
    "telnetlib",
    "tempfile",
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
    "fork",
    "execv",
    "spawnv",
}


def iter_python_files(root: Path) -> list[Path]:
    """Return importable-looking Python files in deterministic order."""
    root = root.resolve()
    found: list[Path] = []
    for path in sorted(root.rglob("*.py")):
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


def _collect_aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    # ``import a.b`` binds ``a``
                    top = alias.name.split(".")[0]
                    aliases.setdefault(top, top)
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                canonical = f"{node.module}.{alias.name}"
                aliases[alias.asname or alias.name] = canonical
    return aliases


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
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (SyntaxError, OSError, ValueError):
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


def _find_io_access(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    aliases: dict[str, str] = {}
    for sub in _own_nodes(node.body):
        if isinstance(sub, ast.Call):
            func = sub.func
            if isinstance(func, ast.Name) and func.id in _DANGEROUS_BUILTINS:
                return func.id
            if isinstance(func, ast.Attribute):
                dotted = _dotted(func)
                if dotted:
                    parts = dotted.split(".")
                    root, attr = parts[0], parts[-1]
                    if root in _DANGEROUS_ROOTS:
                        return f"{root}.{attr}"
                    if root == "os" and attr in _OS_DANGEROUS:
                        return f"os.{attr}"
                if func.attr in _DANGEROUS_ATTRS:
                    return func.attr
        elif isinstance(sub, ast.Await) and isinstance(sub.value, ast.Call):
            dotted = _dotted(sub.value.func)
            if dotted and dotted.split(".")[0] in _DANGEROUS_ROOTS:
                return dotted
    return None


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


def _class_is_instantiable(cls: ast.ClassDef, aliases: dict[str, str]) -> tuple[bool, str]:
    """Can ``Cls()`` be called with no arguments (best effort, static)?"""
    init: ast.FunctionDef | None = None
    for item in cls.body:
        if isinstance(item, ast.FunctionDef) and item.name == "__init__":
            init = item
            break
    decorators = {_decorator_name(d) for d in cls.decorator_list}
    is_dataclass = bool(decorators & DATACLASS_DECORATORS)
    # dataclass fields without defaults make the generated __init__ require args
    if is_dataclass or any(_decorator_name(d).endswith("dataclass") for d in cls.decorator_list):
        required_fields = []
        for item in cls.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                ann = _dotted(item.value) if item.value is not None else None
                if item.value is None and ann not in {"typing.ClassVar"}:
                    required_fields.append(item.target.id)
        if required_fields:
            return False, f"dataclass requires fields: {', '.join(required_fields)}"
    if init is None:
        if cls.bases and not is_dataclass:
            return False, "class inherits __init__ from a base class"
        return True, ""
    a = init.args
    positional = list(a.posonlyargs) + list(a.args)
    if positional:
        positional = positional[1:]  # drop self
    defaults = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
    required = [p.arg for p, d in zip(positional, defaults) if d is None]
    required += [p.arg for p, d in zip(a.kwonlyargs, a.kw_defaults) if d is None]
    if required:
        return False, f"__init__ requires arguments: {', '.join(required)}"
    return True, ""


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
    for dec in node.decorator_list:
        dname = _decorator_name(dec)
        if class_node is not None and dname in {"staticmethod", "classmethod"}:
            mode = dname
            continue
        if dname in ALLOWED_DECORATORS:
            continue
        return exclude(f"decorated with @{dname}")
    if class_node is not None and mode == "function":
        mode = "method"

    if class_node is not None and mode == "method":
        ok, why = _class_is_instantiable(class_node, aliases)
        if not ok:
            return exclude(f"class {class_name} is not trivially constructible ({why})")

    args = node.args
    if args.vararg or args.kwarg:
        return exclude("uses *args/**kwargs")
    positional = list(args.posonlyargs) + list(args.args)
    pos_kinds = ["positional"] * len(args.posonlyargs) + ["positional"] * len(args.args)
    if class_node is not None and mode in {"method", "classmethod"} and positional:
        positional = positional[1:]
        pos_kinds = pos_kinds[1:]
    pos_defaults: list[ast.expr | None] = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)

    params: list[ParamInfo] = []
    unsupported: str | None = None
    for arg, kind, default in zip(positional, pos_kinds, pos_defaults):
        has_default = default is not None
        if arg.annotation is None:
            if has_default:
                continue  # leave optional unannotated parameter at its default
            unsupported = f"unannotated parameter {arg.arg!r}"
            break
        spec = resolve_annotation(arg.annotation, aliases)
        if spec is None or spec.kind == "none":
            if has_default:
                continue
            unsupported = f"unsupported type for parameter {arg.arg!r}"
            break
        params.append(ParamInfo(arg.arg, spec, kind, has_default, True))
    if unsupported is None:
        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            has_default = default is not None
            if arg.annotation is None:
                if has_default:
                    continue
                unsupported = f"unannotated parameter {arg.arg!r}"
                break
            spec = resolve_annotation(arg.annotation, aliases)
            if spec is None or spec.kind == "none":
                if has_default:
                    continue
                unsupported = f"unsupported type for parameter {arg.arg!r}"
                break
            params.append(ParamInfo(arg.arg, spec, "kwonly", has_default, True))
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

    io_hit = _find_io_access(node)
    if io_hit:
        return exclude(f"uses io/network/db ({io_hit})")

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

    doc = ast.get_docstring(node)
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
    )
    return candidate, None


def _iter_top_level_defs(body: list[ast.stmt]) -> Iterable[ast.stmt]:
    for stmt in body:
        if isinstance(stmt, ast.If):
            # skip ``if TYPE_CHECKING:`` blocks
            test = _dotted(stmt.test)
            if test and test.endswith("TYPE_CHECKING"):
                continue
            yield from _iter_top_level_defs(stmt.body)
            yield from _iter_top_level_defs(stmt.orelse)
        elif isinstance(stmt, ast.Try):
            yield from _iter_top_level_defs(stmt.body)
            yield from _iter_top_level_defs(stmt.orelse)
            yield from _iter_top_level_defs(stmt.finalbody)
            for handler in stmt.handlers:
                yield from _iter_top_level_defs(handler.body)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield stmt


def _exception_classes(tree: ast.Module, aliases: dict[str, str]) -> list[str]:
    names: list[str] = []
    for stmt in tree.body:
        if not isinstance(stmt, ast.ClassDef):
            continue
        if stmt.name.startswith("_"):
            continue
        looks_like_error = stmt.name.endswith(("Error", "Exception"))
        for base in stmt.bases:
            base_name = _dotted(base) or ""
            resolved = aliases.get(base_name, base_name)
            last = resolved.rsplit(".", 1)[-1]
            if last in {
                "Exception",
                "BaseException",
                "ValueError",
                "TypeError",
                "KeyError",
                "LookupError",
                "RuntimeError",
                "OSError",
                "ArithmeticError",
                "AssertionError",
            } or last.endswith(("Error", "Exception")):
                looks_like_error = True
        if looks_like_error and stmt.bases:
            names.append(stmt.name)
    return names


def discover(
    root: Path, *, include_excluded: bool = False
) -> tuple[list[Candidate], list[Excluded]]:
    """Find and rank fuzzable candidates in *root*.

    Returns ``(candidates, excluded)`` sorted by descending score.
    """
    root = Path(root).resolve()
    entrypoints = _collect_entrypoints(root)
    test_calls = collect_test_references(root)
    candidates: list[Candidate] = []
    excluded: list[Excluded] = []

    for path in iter_python_files(root):
        module = module_name_for(root, path)
        if module is None:
            continue
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (SyntaxError, UnicodeDecodeError, ValueError, OSError):
            continue
        aliases = _collect_aliases(tree)
        all_names = _collect_all(tree)
        exceptions = _exception_classes(tree, aliases)
        file_rel = path.relative_to(root).as_posix()
        file_size = len(source.encode("utf-8", errors="replace"))

        for stmt in _iter_top_level_defs(tree.body):
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cand, exc = _analyze_function(
                    stmt,
                    module=module,
                    file_rel=file_rel,
                    class_name=None,
                    class_node=None,
                    aliases=aliases,
                    all_names=all_names,
                    entrypoints=entrypoints,
                    test_calls=test_calls,
                    expected_exceptions=exceptions,
                    file_size=file_size,
                )
                if cand:
                    candidates.append(cand)
                elif exc and include_excluded:
                    excluded.append(exc)
            elif isinstance(stmt, ast.ClassDef):
                if stmt.name.startswith("_"):
                    continue
                for item in stmt.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name != "__init__":
                        cand, exc = _analyze_function(
                            item,
                            module=module,
                            file_rel=file_rel,
                            class_name=stmt.name,
                            class_node=stmt,
                            aliases=aliases,
                            all_names=all_names,
                            entrypoints=entrypoints,
                            test_calls=test_calls,
                            expected_exceptions=exceptions,
                            file_size=file_size,
                        )
                        if cand:
                            candidates.append(cand)
                        elif exc and include_excluded:
                            excluded.append(exc)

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
        if name in used:
            prefix = cand.module.rsplit(".", 1)[-1]
            name = f"{prefix}-{base}"
        counter = 2
        while name in used:
            name = f"{base}-{counter}"
            counter += 1
        used.add(name)
        cand.name = name
        result.append(cand)
    return result
