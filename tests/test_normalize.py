import re
from pathlib import Path

from fuzzkit.triage.normalize import (
    NormalizedCrash,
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


def test_timeout():
    crash = normalize_output("timeout", timed_out=True, timeout_seconds=30)
    assert crash.kind == "timeout"
    assert crash.exception_type == "Timeout"
    assert crash.message == "Execution timed out after 30s"
    assert crash.signature == "timeout"
    assert crash.summary == "Timeout: Execution timed out after 30s"

    hint = normalize_output("anything", kind_hint="timeout")
    assert hint.kind == "timeout"
    assert hint.message == "Execution timed out"


def test_oom():
    crash = normalize_output("", kind_hint="oom")
    assert crash.kind == "oom"
    assert crash.exception_type == "OutOfMemory"
    assert crash.signature == "oom"
    assert "Allocation limit" in crash.message


def test_leak():
    crash = normalize_output("", kind_hint="leak")
    assert crash.kind == "leak"
    assert crash.exception_type == "Leak"
    assert crash.signature == "leak"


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
