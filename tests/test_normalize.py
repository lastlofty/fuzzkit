import re
import traceback
from pathlib import Path

from fuzzkit.triage.normalize import (
    NormalizedCrash,
    is_infra_failure,
    is_reproduced,
    normalize_output,
    sanitize_message,
    strip_ansi,
)

TRACEBACK = """\
INFO: Running with entropic power schedule (0xFF, 100).
INFO: Seed: 42
INFO: Loaded 1 modules (10 inline 8-bit counters): 10 [0x1, 0x2)
  File "/fuzz/harness.py", line 21, in TestOneInput
    parse_packet(arg0)
Traceback (most recent call last):
  File "/fuzz/harness.py", line 21, in TestOneInput
    TestOneInput(data)
  File "/src/project/src/pkg/parser.py", line 42, in parse_packet
    value = payload[0]
  File "/src/project/src/pkg/parser.py", line 10, in _inner
    return helper(payload)
IndexError: index out of range
==12== ERROR: libFuzzer: fuzz target exited
SUMMARY: libFuzzer: fuzz target exited
"""


def test_python_traceback_signature_and_frames():
    crash = normalize_output(TRACEBACK)
    assert isinstance(crash, NormalizedCrash)
    assert crash.kind == "exception"
    assert crash.exception_type == "IndexError"
    assert crash.message == "index out of range"
    assert crash.summary == "IndexError: index out of range"
    assert crash.signature == (
        "exception:IndexError @ src/pkg/parser.py:parse_packet:42 | src/pkg/parser.py:_inner:10"
    )
    files = [(f.file, f.line, f.function, f.is_user, f.is_harness) for f in crash.frames]
    assert files[0] == ("/fuzz/harness.py", 21, "TestOneInput", False, True)
    assert files[1] == ("src/pkg/parser.py", 42, "parse_packet", True, False)
    assert len(crash.user_frames) == 2
    assert "Traceback (most recent call last):" in crash.stack
    assert crash.stack.rstrip().endswith("IndexError: index out of range")
    assert "INFO:" not in crash.stack


def test_signature_ignores_message_and_numbers_in_message():
    other = TRACEBACK.replace("IndexError: index out of range", "IndexError: something else 12345")
    a = normalize_output(TRACEBACK)
    b = normalize_output(other)
    assert a.signature == b.signature
    assert b.message == "something else 12345"


def test_signature_uses_only_top_three_user_frames():
    frames = "\n".join(
        f'  File "/src/project/mod.py", line {i}, in fn{i}\n    pass' for i in range(1, 6)
    )
    output = f"Traceback (most recent call last):\n{frames}\nValueError: bad\n"
    crash = normalize_output(output)
    assert crash.signature == (
        "exception:ValueError @ mod.py:fn1:1 | mod.py:fn2:2 | mod.py:fn3:3"
    )


def test_project_root_paths_are_stripped(tmp_path: Path):
    root = tmp_path / "proj"
    output = (
        "Traceback (most recent call last):\n"
        f'  File "{root}/src/pkg/mod.py", line 7, in parse\n    pass\n'
        "ValueError: nope\n"
    )
    crash = normalize_output(output, project_root=root)
    assert crash.frames[0].file == "src/pkg/mod.py"
    assert crash.frames[0].is_user is True
    assert crash.signature == "exception:ValueError @ src/pkg/mod.py:parse:7"


def test_harness_frames_are_ignored_for_signature():
    output = (
        "Traceback (most recent call last):\n"
        '  File "/src/project/.fuzzkit/targets/parse.py", line 20, in TestOneInput\n    parse(data)\n'
        '  File "/fuzz/harness.py", line 3, in TestOneInput\n    parse(data)\n'
        "ValueError: bad input\n"
    )
    crash = normalize_output(output)
    assert crash.user_frames == []
    assert all(f.is_harness for f in crash.frames)
    assert re.fullmatch(r"exception:ValueError:[0-9a-f]{8}", crash.signature)
    assert crash.summary == "ValueError: bad input"


def test_fallback_signature_is_stable_for_same_message():
    first = normalize_output("Traceback (most recent call last):\nKeyError: 'missing'\n")
    second = normalize_output("Traceback (most recent call last):\nKeyError: 'missing'\n")
    third = normalize_output("Traceback (most recent call last):\nKeyError: 'other'\n")
    assert first.signature == second.signature
    assert first.signature != third.signature
    assert first.signature.startswith("exception:KeyError:")


def test_chained_traceback_uses_last_exception():
    output = (
        "Traceback (most recent call last):\n"
        '  File "/src/project/a.py", line 1, in parse\n    raise ValueError("bad")\n'
        "ValueError: bad\n"
        "\n"
        "The above exception was the direct cause of the following exception:\n"
        "\n"
        "Traceback (most recent call last):\n"
        '  File "/src/project/a.py", line 5, in parse\n    raise RuntimeError("wrapped")\n'
        "RuntimeError: wrapped\n"
    )
    crash = normalize_output(output)
    assert crash.exception_type == "RuntimeError"
    assert crash.message == "wrapped"
    assert crash.signature == "exception:RuntimeError @ a.py:parse:5"


def test_asan_report():
    output = """\
==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010 at pc 0x55
    #0 0x401234 in parse /src/project/src/pkg/c.c:12:5
    #1 0x401999 in main /src/project/src/main.c:30:3
    #2 0x7f00 in __libc_start_main /lib/libc.so.6:1
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/project/src/pkg/c.c:12:5 in parse
"""
    crash = normalize_output(output)
    assert crash.kind == "sanitizer"
    assert crash.exception_type == "AddressSanitizer: heap-buffer-overflow"
    assert crash.message == "heap-buffer-overflow"
    assert crash.summary == "AddressSanitizer: heap-buffer-overflow"
    assert crash.signature == (
        "sanitizer:AddressSanitizer: heap-buffer-overflow @ "
        "src/pkg/c.c:parse:12 | src/main.c:main:30"
    )
    assert crash.frames[0].file == "src/pkg/c.c"
    assert crash.frames[0].is_user is True
    assert "ERROR: AddressSanitizer" in crash.stack
    assert crash.stack.rstrip().endswith("in parse")


def test_asan_signature_strips_addresses():
    output = (
        "==1==ERROR: AddressSanitizer: global-buffer-overflow on address 0x602000000010\n"
        "SUMMARY: AddressSanitizer: global-buffer-overflow\n"
    )
    crash = normalize_output(output)
    assert "0x" not in crash.signature
    assert crash.kind == "sanitizer"


def test_ubsan_report():
    crash = normalize_output("src/c.c:9:5: runtime error: division by zero\n")
    assert crash.kind == "sanitizer"
    assert crash.exception_type == "UndefinedBehaviorSanitizer: division by zero"
    assert crash.message == "division by zero"
    assert crash.signature.startswith("sanitizer:UndefinedBehaviorSanitizer: division by zero:")


def test_ubsan_runtime_error_with_stack_frames():
    output = (
        "/src/project/src/c.c:9:5: runtime error: division by zero\n"
        "    #0 0x401234 in compute /src/project/src/c.c:9:5\n"
        "    #1 0x401999 in main /src/project/src/main.c:30:3\n"
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/project/src/c.c:9:5 in compute\n"
    )
    crash = normalize_output(output)
    assert crash.kind == "sanitizer"
    assert crash.exception_type == "UndefinedBehaviorSanitizer: division by zero"
    assert crash.message == "division by zero"
    assert [f.function for f in crash.frames] == ["compute", "main"]
    assert crash.user_frames[0].file == "src/c.c"
    assert crash.signature == (
        "sanitizer:UndefinedBehaviorSanitizer: division by zero @ "
        "src/c.c:compute:9 | src/main.c:main:30"
    )


def test_exception_messages_with_sanitizer_text_stay_exceptions():
    for message in (
        "runtime error: division by zero",
        "ERROR: AddressSanitizer: heap-buffer-overflow detected",
    ):
        output = (
            "Traceback (most recent call last):\n"
            '  File "/src/project/pkg/mod.py", line 5, in parse\n'
            "    check(payload)\n"
            f"ValueError: {message}\n"
        )
        crash = normalize_output(output)
        assert crash.kind == "exception"
        assert crash.exception_type == "ValueError"
        assert crash.message == message
        assert crash.signature == "exception:ValueError @ pkg/mod.py:parse:5"


def test_sanitizer_markers_must_be_real_line_headers():
    crash = normalize_output("note about ERROR: AddressSanitizer: heap-buffer-overflow\n")
    assert crash.kind == "unknown"


def test_timeout():
    crash = normalize_output("timeout", timed_out=True, timeout_seconds=30)
    assert crash.kind == "timeout"
    assert crash.exception_type == "Timeout"
    assert crash.message == "Execution timed out after 30s"
    assert crash.signature == "timeout"
    assert crash.summary == "Timeout: Execution timed out after 30s"

    marker = normalize_output(
        "==7== ERROR: libFuzzer: timeout after 10 seconds\n", timeout_seconds=10
    )
    assert marker.kind == "timeout"
    assert marker.message == "Execution timed out after 10s"

    # A filename hint alone is no evidence: it must not force a timeout.
    hint = normalize_output("anything", kind_hint="timeout")
    assert hint.kind == "unknown"
    # Only an otherwise-unknown *confirmed* crash falls back to the hint.
    confirmed = normalize_output("anything", kind_hint="timeout", confirmed=True)
    assert confirmed.kind == "timeout"
    assert confirmed.message == "Execution timed out"


def test_oom():
    crash = normalize_output("==5== ERROR: libFuzzer: out-of-memory (used: 128Mb)\n")
    assert crash.kind == "oom"
    assert crash.exception_type == "OutOfMemory"
    assert crash.signature == "oom"
    assert "Allocation limit" in crash.message

    hint = normalize_output("", kind_hint="oom")
    assert hint.kind == "unknown"
    assert normalize_output("", kind_hint="oom", confirmed=True).kind == "oom"


def test_leak():
    lsan = (
        "==42==ERROR: LeakSanitizer: detected memory leaks\n"
        "\n"
        "Direct leak of 128 byte(s) in 1 object(s) allocated from:\n"
        "    #0 0x4a1b2c in malloc /lib/x86_64-linux-gnu/libc.so.6:1\n"
        "    #1 0x401234 in parse /src/project/src/pkg/parser.c:12:5\n"
        "\n"
        "SUMMARY: AddressSanitizer: 128 byte(s) leaked in 1 allocation(s).\n"
    )
    crash = normalize_output(lsan)
    assert crash.kind == "leak"
    assert crash.exception_type == "LeakSanitizer: memory leak"
    assert crash.message == "memory leak"
    assert crash.summary == "LeakSanitizer: memory leak"
    assert crash.signature == "leak"

    # Signature is constant for leaks regardless of allocator frames/addresses.
    other = lsan.replace("0x4a1b2c", "0x7fff00").replace("parser.c:12:5", "other.c:99:1")
    assert normalize_output(other).signature == "leak"

    hint = normalize_output("", kind_hint="leak")
    assert hint.kind == "unknown"
    fallback = normalize_output("", kind_hint="leak", confirmed=True)
    assert fallback.kind == "leak"
    assert fallback.signature == "leak"
    assert fallback.exception_type == "LeakSanitizer: memory leak"


def test_fuzz_target_exited_is_unknown_not_signal():
    output = (
        "==12== ERROR: libFuzzer: fuzz target exited\n"
        "SUMMARY: libFuzzer: fuzz target exited\n"
    )
    crash = normalize_output(output)
    assert crash.kind == "unknown"
    assert crash.exception_type == "FuzzTargetExited"
    assert crash.message == "fuzz target exited"
    assert crash.signature.startswith("unknown:FuzzTargetExited:")
    assert is_reproduced(crash, output=output, exit_code=77) is True
    assert is_reproduced(crash, output=output, exit_code=0) is False

    # A deadly-signal summary still is a signal.
    dead = normalize_output("SUMMARY: libFuzzer: deadly signal\n")
    assert dead.kind == "signal"
    assert dead.exception_type == "DeadlySignal"


def test_reproduced_policy_requires_crash_evidence():
    output = "INFO: Running with entropic power schedule (0xFF, 100).\nplain log line\n"
    unknown = normalize_output(output)
    assert unknown.kind == "unknown"
    assert is_reproduced(unknown, output=output, exit_code=1) is False
    assert is_reproduced(unknown, output=output, exit_code=0) is False
    assert is_reproduced(unknown, output=output, exit_code=-11) is True
    assert is_reproduced(unknown, output=output, exit_code=0, timed_out=True) is True

    exception = normalize_output(TRACEBACK)
    assert is_reproduced(exception, output=TRACEBACK, exit_code=0) is True

    # Infrastructure failures are not crashes, even with a traceback in output.
    infra = (
        "Traceback (most recent call last):\n"
        '  File "/src/project/pkg/mod.py", line 1, in <module>\n'
        "    import target\n"
        "KeyError: 'x'\n"
        "fatal: could not import target module\n"
    )
    infra_crash = normalize_output(infra)
    assert infra_crash.kind == "exception"
    assert is_infra_failure(infra) is True
    assert is_reproduced(infra_crash, output=infra, exit_code=1) is False


def test_fallback_signature_normalizes_volatile_message_parts():
    def normalized(message: str) -> NormalizedCrash:
        return normalize_output(
            f"Traceback (most recent call last):\nKeyError: {message}\n"
        )

    a = normalized("bad 123")
    b = normalized("bad 456")
    assert a.message == "bad 123"  # the human-facing message keeps the number
    assert a.signature == b.signature

    for left, right in (
        ("open /tmp/tmpabc123/file", "open /tmp/other/file"),
        ("open /private/var/folders/ab/cd/T/x", "open /var/folders/zz/yy/T/y"),
        ("id 1234abcd", "id deadbeef"),
    ):
        assert normalized(left).signature == normalized(right).signature
    assert normalized("id 1234abcd").signature != normalized("id other").signature


def test_exception_group_traceback(tmp_path: Path):
    module = tmp_path / "group_mod.py"
    module.write_text(
        "def inner(x):\n"
        "    if x == 1:\n"
        "        raise ValueError('bad')\n"
        "    raise TypeError('worse')\n"
        "\n"
        "def outer():\n"
        "    excs = []\n"
        "    for i in (1, 2):\n"
        "        try:\n"
        "            inner(i)\n"
        "        except Exception as e:\n"
        "            excs.append(e)\n"
        "    raise ExceptionGroup('eg', excs)\n"
        "\n"
        "outer()\n",
        encoding="utf-8",
    )
    namespace: dict = {}
    try:
        exec(compile(module.read_text(encoding="utf-8"), str(module), "exec"), namespace)
    except BaseException:
        output = traceback.format_exc()
    assert "Exception Group Traceback" in output
    crash = normalize_output(output, project_root=tmp_path)
    assert crash.kind == "exception"
    assert crash.exception_type == "ExceptionGroup"
    assert crash.message == "eg (2 sub-exceptions)"
    assert [
        (f.file, f.line, f.function, f.is_user, f.is_harness)
        for f in crash.user_frames
    ] == [
        ("group_mod.py", 15, "<module>", True, False),
        ("group_mod.py", 13, "outer", True, False),
    ]
    assert crash.signature == (
        "exception:ExceptionGroup @ group_mod.py:<module>:15 | group_mod.py:outer:13"
    )
    assert "Exception Group Traceback" in crash.stack
    assert "Traceback (most recent call last):" in crash.stack
    assert "ValueError: bad" in crash.stack


def test_signal_fatal_python_error():
    output = (
        "Fatal Python error: Segmentation fault\n"
        "\n"
        "Current thread 0x00007f (most recent call first):\n"
        '  File "/src/project/src/pkg/mod.py", line 3 in crash\n'
        "    data[999999]\n"
        "Segmentation fault\n"
    )
    crash = normalize_output(output)
    assert crash.kind == "signal"
    assert crash.exception_type == "SIGSEGV"
    assert crash.signature == "signal:SIGSEGV @ src/pkg/mod.py:crash:3"


def test_signal_deadly_summary_without_frames():
    crash = normalize_output("SUMMARY: libFuzzer: deadly signal\n")
    assert crash.kind == "signal"
    assert crash.exception_type == "DeadlySignal"
    assert crash.message == "deadly signal"
    assert re.fullmatch(r"signal:DeadlySignal:[0-9a-f]{8}", crash.signature)


def test_unknown_output_uses_last_meaningful_line():
    crash = normalize_output("INFO: noise\nsomething odd happened\n\nWARNING: Failed to parse\n")
    assert crash.kind == "unknown"
    assert crash.exception_type == "UnknownCrash"
    assert crash.message == "something odd happened"
    assert crash.signature.startswith("unknown:UnknownCrash:")


def test_strip_ansi_and_sanitize_message():
    assert strip_ansi("\x1b[31mred\x1b[0m\r\nline\rnext") == "red\nline\nnext"
    assert sanitize_message("address 0x602000000010 and 0x1f") == "address 0xADDR and 0xADDR"
    long = "x" * 600
    assert len(sanitize_message(long)) == 500


def test_to_dict():
    crash = normalize_output(TRACEBACK)
    data = crash.to_dict()
    assert data["kind"] == "exception"
    assert data["signature"] == crash.signature
    assert data["frames"][1]["file"] == "src/pkg/parser.py"
    assert set(data) >= {"kind", "exception_type", "message", "signature", "summary", "frames", "stack"}
