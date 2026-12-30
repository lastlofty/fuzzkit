"""Normalize raw fuzzer / sanitizer output into a comparable crash signature."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from fuzzkit.util import sha256_hex

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PY_FRAME_RE = re.compile(r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+),? in (?P<func>.+?)\s*$')
_PY_FRAME_NO_QUOTE_RE = re.compile(r"^\s*File (?P<file>\S+), line (?P<line>\d+) in (?P<func>.+?)\s*$")
_EXC_LINE_RE = re.compile(r"^(?P<type>[A-Za-z_][\w.]*)(?::\s?(?P<msg>.*))?$")
_GROUP_HEADER_RE = re.compile(
    r"^\s*\+\s+Exception Group Traceback \(most recent call last\):\s*$"
)
_TREE_MARKER_RE = re.compile(r"^\s*[|+]\s?")
_SAN_FRAME_RE = re.compile(
    r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+(?:in\s+)?(?P<rest>.+?)\s*$"
)
_SAN_LOC_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+)(?::\d+)?$")
_TIMEOUT_RE = re.compile(
    r"^(?:==\d+==\s*)?(?:ERROR|SUMMARY): libFuzzer: timeout\b", re.MULTILINE
)
_OOM_RE = re.compile(
    r"^(?:==\d+==\s*)?(?:ERROR|SUMMARY): libFuzzer: out-of-memory\b", re.MULTILINE
)
_LEAK_RE = re.compile(
    r"^(?:==\d+==\s*)?(?:ERROR|SUMMARY): libFuzzer: leak\b", re.MULTILINE
)
_LSAN_RE = re.compile(
    r"^(?:==\d+==\s*)?ERROR: LeakSanitizer: detected memory leaks?\b", re.MULTILINE
)
_LSAN_SUMMARY_RE = re.compile(
    r"^SUMMARY: (?:AddressSanitizer|LeakSanitizer): \d+ byte\(s\) leaked\b",
    re.MULTILINE,
)
_SUMMARY_SIGNAL_RE = re.compile(
    r"^(?:==\d+==\s*)?SUMMARY: libFuzzer: (?P<what>[\w -]+?)\s*$", re.MULTILINE
)
_SUMMARY_SAN_RE = re.compile(
    r"^(?:==\d+==\s*)?SUMMARY: (?P<san>\w*Sanitizer): (?P<what>[\w-]+)", re.MULTILINE
)
_ERROR_SAN_RE = re.compile(
    r"^(?:==\d+==\s*)?ERROR: (?P<san>\w*Sanitizer): (?P<what>[\w-]+)", re.MULTILINE
)
_UBSAN_RE = re.compile(r"runtime error: (?P<what>.+)$", re.MULTILINE)
_FUZZ_EXITED_RE = re.compile(
    r"^(?:==\d+==\s*)?(?:ERROR|SUMMARY): libFuzzer: fuzz target exited\b", re.MULTILINE
)
_INFRA_FAILURE_RE = re.compile(
    r"^\s*fatal: could not import target module\b", re.MULTILINE | re.IGNORECASE
)
_ASAN_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{8,}\b")
_NUM_RE = re.compile(r"\b\d+\b")
_TEMP_PATH_RE = re.compile(
    r"(?:/private)?/(?:var/folders|var/tmp|tmp)(?:/[^\s'\"<>()\[\]]*)?(?=$|[\s'\"<>()\[\],:;])"
)
_WHITESPACE_RE = re.compile(r"\s+")

_SAN_CATEGORIES = {
    "AddressSanitizer": "sanitizer",
    "UndefinedBehaviorSanitizer": "sanitizer",
    "ThreadSanitizer": "sanitizer",
    "MemorySanitizer": "sanitizer",
    "LeakSanitizer": "leak",
    "HWAddressSanitizer": "sanitizer",
}

_SIGNALS = {
    "Segmentation fault": "SIGSEGV",
    "SIGSEGV": "SIGSEGV",
    "Bus error": "SIGBUS",
    "SIGBUS": "SIGBUS",
    "Aborted": "SIGABRT",
    "SIGABRT": "SIGABRT",
    "Illegal instruction": "SIGILL",
    "SIGILL": "SIGILL",
    "Floating point exception": "SIGFPE",
    "SIGFPE": "SIGFPE",
}

_SIGNAL_SUMMARY_WORDS = {
    "deadly signal",
    "signal",
    "segv",
    "segmentation fault",
    "bus error",
    "abort",
    "aborted",
    "ill",
    "illegal instruction",
    "fpe",
    "floating point exception",
}

_KNOWN_PROJECT_PREFIXES = ("/src/project/", "/opt/project/")

# Kinds that are only produced from actual crash evidence in the output (or
# from an actual timeout / kill), never from an artifact filename hint alone.
_CRASH_KINDS = frozenset({"exception", "sanitizer", "signal", "timeout", "oom", "leak"})


@dataclass
class StackFrame:
    file: str | None
    line: int | None
    function: str | None
    raw: str = ""
    is_user: bool = False
    is_harness: bool = False

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "function": self.function,
            "is_user": self.is_user,
            "is_harness": self.is_harness,
        }


@dataclass
class NormalizedCrash:
    kind: str  # exception | sanitizer | signal | timeout | oom | leak | unknown
    exception_type: str
    message: str
    frames: list[StackFrame] = field(default_factory=list)
    signature: str = ""
    stack: str = ""
    summary: str = ""

    @property
    def user_frames(self) -> list[StackFrame]:
        return [f for f in self.frames if f.is_user and not f.is_harness]

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "exception_type": self.exception_type,
            "message": self.message,
            "signature": self.signature,
            "summary": self.summary,
            "frames": [f.to_dict() for f in self.frames],
            "stack": self.stack,
        }


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def sanitize_message(message: str) -> str:
    """Hide addresses that vary between runs of the same bug."""
    text = message.strip()
    text = _ASAN_ADDR_RE.sub("0xADDR", text)
    return text[:500]


def signature_message(message: str) -> str:
    """Normalize volatile parts of a message for fallback signature hashing."""
    text = message.strip()
    text = _ASAN_ADDR_RE.sub("0xADDR", text)
    text = _TEMP_PATH_RE.sub("<TMP>", text)
    text = _HEX_RE.sub("0xHEX", text)
    text = _NUM_RE.sub("N", text)
    text = _WHITESPACE_RE.sub(" ", text)
    return text[:500]


def is_infra_failure(output: str) -> bool:
    """Whether *output* is a harness/infrastructure failure, not a target crash."""
    return bool(_INFRA_FAILURE_RE.search(strip_ansi(output or "")))


def is_reproduced(
    normalized: NormalizedCrash,
    *,
    output: str = "",
    exit_code: int | None = None,
    timed_out: bool = False,
) -> bool:
    """Decide whether a replay of one input counts as a reproduced crash.

    Evidence policy:

    * an actual timeout;
    * explicit crash output (exception / sanitizer / signal / timeout / OOM /
      leak markers);
    * a negative exit code (the process was killed by a signal);
    * nonzero exit with the recognized libFuzzer ``fuzz target exited`` crash.

    Bare nonzero exits without crash output (for example ``fatal: could not
    import target module``) are infrastructure failures, not reproductions.
    """
    if timed_out:
        return True
    if is_infra_failure(output):
        return False
    if normalized.kind in _CRASH_KINDS:
        return True
    if normalized.exception_type == "FuzzTargetExited":
        return exit_code not in (None, 0)
    if exit_code is not None and exit_code < 0:
        return True
    return False


def _normalize_path(
    file: str | None, project_root: Path | None
) -> tuple[str | None, bool, bool]:
    """Return ``(display_path, is_user, is_harness)`` for a frame file."""
    if not file:
        return None, False, False
    path = file.replace("\\", "/")
    is_harness = False
    display = path
    if path == "/fuzz/harness.py" or path.endswith("/.fuzzkit/harness.py"):
        return path, False, True
    prefixes: list[str] = []
    if project_root is not None:
        prefixes.append(project_root.resolve().as_posix().rstrip("/") + "/")
    # Container mount points are stripped even when the host project root is
    # unknown (e.g. when normalizing output from a cached run).
    prefixes.extend(_KNOWN_PROJECT_PREFIXES)
    for prefix in prefixes:
        if path.startswith(prefix):
            display = path[len(prefix):]
            break
    if display.startswith(".fuzzkit/") or display.startswith("/.fuzzkit/"):
        is_harness = True
        display = display.lstrip("/")
        return display, False, True
    if display.startswith("/") or display.startswith("../") or "/site-packages/" in display:
        return display, False, False
    return display, True, is_harness


def _frame_from_python(
    file: str, line: int, function: str, raw: str, project_root: Path | None
) -> StackFrame:
    display, is_user, is_harness = _normalize_path(file, project_root)
    return StackFrame(display, line, function, raw=raw, is_user=is_user, is_harness=is_harness)


def _parse_group_traceback(
    lines: list[str], start: int, project_root: Path | None
) -> tuple[list[StackFrame], str, str, str] | None:
    """Parse an ``Exception Group Traceback`` block starting at *start*."""
    frames: list[StackFrame] = []
    exc_type = ""
    exc_msg = ""
    for i in range(start + 1, len(lines)):
        line = lines[i]
        # Strip the tree drawing prefix (``  |   `` / ``  + ``) while keeping
        # the inner indentation so frame/source lines keep their shape.
        cleaned = _TREE_MARKER_RE.sub("", line)
        m = _PY_FRAME_RE.match(cleaned) or _PY_FRAME_NO_QUOTE_RE.match(cleaned)
        if m:
            frames.append(
                _frame_from_python(
                    m.group("file"),
                    int(m.group("line")),
                    m.group("func").strip(),
                    line.strip(),
                    project_root,
                )
            )
            continue
        if not cleaned.strip():
            continue
        if cleaned[0] in " \t":
            # Source snippet / caret line or a separator such as
            # ``+-+---------------- 1 ----------------``.
            continue
        em = _EXC_LINE_RE.match(cleaned.strip())
        if em:
            exc_type = em.group("type")
            exc_msg = em.group("msg") or ""
            break
        break
    if not exc_type:
        return None
    end = start
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if not line.strip():
            # Blank lines belong to the block only when the next non-blank
            # line is still part of the tree drawing.
            continue
        if _TREE_MARKER_RE.match(line) or line[0] in " \t":
            end = i
            continue
        break
    stack = "\n".join(lines[start : end + 1]).rstrip()
    return frames, exc_type, exc_msg, stack


def _parse_python_traceback(
    lines: list[str], project_root: Path | None
) -> tuple[list[StackFrame], str, str, str] | None:
    """Return ``(frames, exception_type, message, stack_text)`` of the final traceback."""
    starts: list[tuple[int, bool]] = []
    for i, line in enumerate(lines):
        if line.strip() == "Traceback (most recent call last):":
            starts.append((i, False))
        elif _GROUP_HEADER_RE.match(line):
            starts.append((i, True))
    best: tuple[list[StackFrame], str, str, str] | None = None
    for start, is_group in starts:
        if is_group:
            parsed = _parse_group_traceback(lines, start, project_root)
            if parsed is not None:
                best = parsed
            continue
        frames: list[StackFrame] = []
        exc_type = ""
        exc_msg = ""
        end = start
        for i in range(start + 1, len(lines)):
            line = lines[i]
            m = _PY_FRAME_RE.match(line) or _PY_FRAME_NO_QUOTE_RE.match(line)
            if m:
                frames.append(
                    _frame_from_python(
                        m.group("file"),
                        int(m.group("line")),
                        m.group("func").strip(),
                        line.strip(),
                        project_root,
                    )
                )
                end = i
                continue
            if not line.strip():
                if exc_type:
                    break
                # blank line inside traceback (rare) - stop if frames seen and next is not frame
                if frames and i + 1 < len(lines):
                    nxt = lines[i + 1]
                    if not (_PY_FRAME_RE.match(nxt) or nxt.startswith((" ", "\t"))):
                        break
                continue
            if line[0] in " \t":
                end = i  # source snippet / caret line
                continue
            em = _EXC_LINE_RE.match(line.strip())
            if em and exc_type == "" or (em and exc_type and line.strip().startswith(("During handling", "The above exception"))):
                if exc_type == "":
                    exc_type = em.group("type")
                    exc_msg = em.group("msg") or ""
                    end = i
                    break
            if line.strip().startswith(("During handling", "The above exception")):
                continue
            break
        if exc_type:
            stack = "\n".join(lines[start : end + 1]).rstrip()
            best = (frames, exc_type, exc_msg, stack)
    return best


def _parse_sanitizer_frames(lines: list[str], project_root: Path | None) -> list[StackFrame]:
    frames: list[StackFrame] = []
    for line in lines:
        m = _SAN_FRAME_RE.match(line)
        if not m:
            continue
        rest = m.group("rest").strip()
        # Forms: "in func file:line:col", "func file:line", "func", "(module+0x...)"
        tokens = rest.split()
        function: str | None = None
        location: str | None = None
        if tokens and tokens[0] == "in":
            tokens = tokens[1:]
        if not tokens:
            continue
        if tokens[0].startswith("(") and tokens[0].endswith(")"):
            # e.g. (/lib/x.so+0x123)
            frames.append(
                StackFrame(tokens[0], None, None, raw=line.strip(), is_user=False)
            )
            continue
        function = tokens[0]
        # Find the last token that matches path:line[:col] or file:line
        for token in reversed(tokens[1:]):
            clean = token.strip("()")
            lm = _SAN_LOC_RE.match(clean)
            if lm and ("/" in lm.group("file") or "." in lm.group("file")):
                location = clean
                break
        if location:
            lm = _SAN_LOC_RE.match(location)
            assert lm
            display, is_user, is_harness = _normalize_path(lm.group("file"), project_root)
            frames.append(
                StackFrame(
                    display,
                    int(lm.group("line")),
                    function,
                    raw=line.strip(),
                    is_user=is_user,
                    is_harness=is_harness,
                )
            )
        else:
            frames.append(StackFrame(None, None, function, raw=line.strip()))
    return frames


def _clean_sanitizer_report(lines: list[str]) -> str:
    kept: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not kept:
            if (
                "ERROR:" in stripped
                or "runtime error:" in stripped
                or stripped.startswith("SUMMARY:")
            ):
                kept.append(line.rstrip())
            continue
        kept.append(line.rstrip())
        if stripped.startswith("SUMMARY:"):
            break
        if len(kept) >= 80:
            break
    if not kept:
        kept = [line.rstrip() for line in lines if line.strip()][:40]
    return "\n".join(kept)


def _make_signature(
    kind: str,
    exception_type: str,
    message: str,
    frames: list[StackFrame],
) -> str:
    if kind in {"timeout", "oom", "leak"}:
        return kind
    user = [f for f in frames if f.is_user and not f.is_harness]
    chosen = user if user else [f for f in frames if not f.is_harness][:2]
    if chosen:
        parts = []
        for f in chosen[:3]:
            loc = f.file or "?"
            if f.function:
                loc += f":{f.function}"
            if f.line is not None:
                loc += f":{f.line}"
            parts.append(loc)
        return f"{kind}:{exception_type} @ " + " | ".join(parts)
    digest = sha256_hex(signature_message(f"{exception_type}:{message}"))[:8]
    return f"{kind}:{exception_type}:{digest}"


def _timeout_crash(
    lines: list[str], timeout_seconds: int | None, project_root: Path | None
) -> NormalizedCrash:
    message = "Execution timed out"
    if timeout_seconds:
        message = f"Execution timed out after {timeout_seconds}s"
    frames: list[StackFrame] = []
    tb = _parse_python_traceback(lines, project_root)
    if tb:
        frames = tb[0]
    crash = NormalizedCrash(
        kind="timeout",
        exception_type="Timeout",
        message=message,
        frames=frames,
        stack="\n".join(line for line in lines[-10:] if line.strip()),
        summary=f"Timeout: {message}",
    )
    crash.signature = _make_signature(crash.kind, crash.exception_type, message, frames)
    return crash


def _oom_crash(lines: list[str]) -> NormalizedCrash:
    crash = NormalizedCrash(
        kind="oom",
        exception_type="OutOfMemory",
        message="Allocation limit exceeded",
        stack="\n".join(line for line in lines[-5:] if line.strip()),
        summary="OutOfMemory: allocation limit exceeded",
    )
    crash.signature = _make_signature(crash.kind, crash.exception_type, crash.message, [])
    return crash


def _leak_crash(lines: list[str], frames: list[StackFrame] | None = None) -> NormalizedCrash:
    crash = NormalizedCrash(
        kind="leak",
        exception_type="LeakSanitizer: memory leak",
        message="memory leak",
        frames=frames or [],
        stack="\n".join(line for line in lines[-20:] if line.strip()),
        summary="LeakSanitizer: memory leak",
    )
    crash.signature = _make_signature(crash.kind, crash.exception_type, crash.message, crash.frames)
    return crash


def normalize_output(
    output: str,
    *,
    kind_hint: str | None = None,
    timed_out: bool = False,
    project_root: Path | None = None,
    timeout_seconds: int | None = None,
    confirmed: bool = False,
) -> NormalizedCrash:
    """Extract a stable crash signature from raw process output.

    ``kind_hint`` (derived from a libFuzzer artifact filename) is only used as
    a fallback for an otherwise-unrecognized crash when ``confirmed`` says the
    replay actually failed (e.g. the process was killed by a signal).  It never
    overrides evidence in the output and never turns an exit-0 replay into a
    crash on its own.
    """
    text = strip_ansi(output or "")
    lines = text.splitlines()

    if timed_out or _TIMEOUT_RE.search(text):
        return _timeout_crash(lines, timeout_seconds, project_root)

    if _OOM_RE.search(text):
        return _oom_crash(lines)

    # ---- Python exceptions (incl. ExceptionGroup tracebacks) ----
    # Parsed before sanitizer markers so exception messages that merely
    # mention "runtime error:" or "ERROR: AddressSanitizer:" stay exceptions.
    tb = _parse_python_traceback(lines, project_root)
    if tb is not None:
        frames, exc_type, exc_msg, stack = tb
        msg = sanitize_message(exc_msg)
        crash = NormalizedCrash(
            kind="exception",
            exception_type=exc_type,
            message=msg,
            frames=frames,
            stack=stack,
            summary=f"{exc_type}: {msg}" if msg else exc_type,
        )
        crash.signature = _make_signature(crash.kind, exc_type, msg, frames)
        return crash

    # ---- Sanitizers (ASan / UBSan / LSan / TSan / MSan) ----
    lsan_match = (
        _LSAN_RE.search(text)
        or _LSAN_SUMMARY_RE.search(text)
        or _LEAK_RE.search(text)
    )
    error_san_match = _ERROR_SAN_RE.search(text)
    summary_san_match = _SUMMARY_SAN_RE.search(text)
    san_match = error_san_match or summary_san_match
    ubsan_match = _UBSAN_RE.search(text)
    if lsan_match or san_match or ubsan_match:
        if lsan_match:
            san_name = "LeakSanitizer"
            what = "memory leak"
        elif ubsan_match and (
            error_san_match is None
            or error_san_match.group("san") == "UndefinedBehaviorSanitizer"
        ):
            # The "runtime error: <detail>" line is more specific than a
            # generic "UndefinedBehaviorSanitizer: undefined-behavior" summary.
            san_name = "UndefinedBehaviorSanitizer"
            what = ubsan_match.group("what").strip()
        elif san_match:
            san_name = san_match.group("san")
            what = san_match.group("what")
        else:
            assert ubsan_match is not None
            san_name = "UndefinedBehaviorSanitizer"
            what = ubsan_match.group("what").strip()
        kind = _SAN_CATEGORIES.get(san_name, "sanitizer")
        frames = _parse_sanitizer_frames(lines, project_root)
        if kind == "leak":
            return _leak_crash(lines, frames)
        # Prefer an explicit SUMMARY line for the error category if available.
        # UBSan summaries only say "undefined-behavior"; keep the specific
        # "runtime error: <detail>" text instead.
        summ = _SUMMARY_SAN_RE.search(text)
        if not ubsan_match and summ and summ.group("san") == san_name:
            what = sanitize_message(summ.group("what"))
        else:
            what = sanitize_message(what)
        stack = _clean_sanitizer_report(lines)
        exc_type = f"{san_name}: {what}" if what else san_name
        crash = NormalizedCrash(
            kind=kind,
            exception_type=exc_type,
            message=what,
            frames=frames,
            stack=stack,
            summary=exc_type,
        )
        crash.signature = _make_signature(kind, exc_type, what, frames)
        return crash

    # ---- Fatal Python errors / signals ----
    fatal_sig: str | None = None
    for line in lines:
        if "Fatal Python error:" in line:
            for needle, sig in _SIGNALS.items():
                if needle in line:
                    fatal_sig = sig
                    break
        elif fatal_sig is None:
            for needle, sig in _SIGNALS.items():
                if line.strip() == needle or line.strip().startswith(needle + " "):
                    fatal_sig = sig
                    break
    summary_signal = _SUMMARY_SIGNAL_RE.search(text)
    summary_what = summary_signal.group("what").strip() if summary_signal else ""
    summary_is_signal = bool(summary_what) and (
        "signal" in summary_what.lower()
        or summary_what.lower() in _SIGNAL_SUMMARY_WORDS
    )
    deadly = "deadly signal" in text or "Segmentation fault" in text or "SIGSEGV" in text
    if fatal_sig or summary_is_signal or (not summary_what and deadly):
        what = summary_what if summary_is_signal else "deadly signal"
        exc_type = fatal_sig or ("DeadlySignal" if "deadly" in what else what)
        frames = _parse_sanitizer_frames(lines, project_root)
        if not frames:
            # Fatal Python error stacks use the plain Python frame format
            for line in lines:
                m = _PY_FRAME_RE.match(line) or _PY_FRAME_NO_QUOTE_RE.match(line)
                if m:
                    frames.append(
                        _frame_from_python(
                            m.group("file"),
                            int(m.group("line")),
                            m.group("func").strip(),
                            line.strip(),
                            project_root,
                        )
                    )
        stack_lines = [
            line
            for line in lines
            if line.strip()
            and not line.startswith("INFO:")
            and not line.lstrip().startswith("#") or _SAN_FRAME_RE.match(line)
        ]
        stack = "\n".join(stack_lines[:60])
        crash = NormalizedCrash(
            kind="signal",
            exception_type=exc_type,
            message=what,
            frames=frames,
            stack=stack,
            summary=f"{exc_type}: {what}",
        )
        crash.signature = _make_signature(crash.kind, exc_type, what, frames)
        return crash

    # ---- libFuzzer reports a non-signal crash exit (e.g. Python exception
    # whose traceback was not captured).  Kept as an explicit unknown kind so
    # it is not confused with a signal, but a nonzero exit confirms it. ----
    if _FUZZ_EXITED_RE.search(text):
        crash = NormalizedCrash(
            kind="unknown",
            exception_type="FuzzTargetExited",
            message="fuzz target exited",
            frames=_parse_sanitizer_frames(lines, project_root),
            stack="\n".join(line for line in lines[-20:] if line.strip()),
            summary="FuzzTargetExited: fuzz target exited",
        )
        crash.signature = _make_signature(
            crash.kind, crash.exception_type, crash.message, crash.frames
        )
        return crash

    # ---- Artifact kind hint for an otherwise-unrecognized confirmed crash ----
    if (
        confirmed
        and kind_hint in {"timeout", "oom", "leak"}
        and not is_infra_failure(text)
    ):
        if kind_hint == "timeout":
            return _timeout_crash(lines, timeout_seconds, project_root)
        if kind_hint == "oom":
            return _oom_crash(lines)
        return _leak_crash(lines)

    # ---- Unknown ----
    meaningful = [
        line.strip()
        for line in lines
        if line.strip()
        and not line.strip().startswith(("INFO:", "WARNING: Failed to", "#"))
        and "libFuzzer" not in line
    ]
    message = sanitize_message(meaningful[-1] if meaningful else "unknown failure")
    crash = NormalizedCrash(
        kind="unknown",
        exception_type="UnknownCrash",
        message=message,
        frames=[],
        stack="\n".join(meaningful[-20:]),
        summary=message[:120],
    )
    crash.signature = _make_signature(crash.kind, crash.exception_type, message, [])
    return crash
