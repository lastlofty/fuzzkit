from dataclasses import dataclass

import pytest

from fuzzkit.triage.minimize import ddmin, minimize_input


def test_ddmin_shrinks_to_required_byte():
    data = b"AAAAxBBBB"
    seen: list[bytes] = []

    def test(candidate: bytes) -> bool:
        seen.append(candidate)
        return b"x" in candidate

    best, attempts, stopped_early = ddmin(data, test, max_attempts=200, max_seconds=10)
    assert best == b"x"
    assert attempts > 0
    assert stopped_early is False
    assert len(seen) == attempts


def test_ddmin_keeps_two_required_chunks():
    data = b"----A----B----"
    best, attempts, stopped = ddmin(data, lambda c: b"A" in c and b"B" in c, max_attempts=300)
    assert best == b"AB"
    assert stopped is False
    assert attempts > 0


def test_ddmin_returns_original_when_nothing_smaller_works():
    data = b"ABCD"
    attempts = 0

    def test(candidate: bytes) -> bool:
        nonlocal attempts
        attempts += 1
        return candidate == data

    best, attempts_out, stopped = ddmin(data, test, max_attempts=100)
    assert best == data
    assert attempts_out == attempts
    assert stopped is False


def test_ddmin_zero_and_one_byte_boundaries():
    calls = 0

    def test(candidate: bytes) -> bool:
        nonlocal calls
        calls += 1
        return True

    assert ddmin(b"", test) == (b"", 0, False)
    assert ddmin(b"z", test) == (b"z", 0, False)
    assert calls == 0


def test_ddmin_respects_max_attempts():
    calls = 0

    def test(candidate: bytes) -> bool:
        nonlocal calls
        calls += 1
        return False

    best, attempts, stopped = ddmin(b"0123456789", test, max_attempts=3)
    assert best == b"0123456789"
    assert attempts == 3
    assert calls == 3
    assert stopped is True


def test_ddmin_respects_max_seconds_with_fake_clock():
    now = [0.0]

    def clock() -> float:
        return now[0]

    def test(candidate: bytes) -> bool:
        now[0] += 0.4  # every attempt costs 0.4s
        return False

    best, attempts, stopped = ddmin(b"0123456789", test, max_attempts=100, max_seconds=1.0, clock=clock)
    assert best == b"0123456789"
    assert stopped is True
    assert attempts <= 3


def test_ddmin_caches_duplicate_candidates():
    calls: list[bytes] = []

    def test(candidate: bytes) -> bool:
        calls.append(candidate)
        return False

    best, attempts, stopped = ddmin(b"AAAA", test, max_attempts=100)
    assert best == b"AAAA"
    # Only the two unique candidates are ever replayed.
    assert calls == [b"AA", b"AAA"]
    assert attempts == 2
    assert stopped is False


def test_ddmin_cache_hits_do_not_consume_time_budget():
    now = [0.0]
    calls: list[bytes] = []

    def clock() -> float:
        return now[0]

    def test(candidate: bytes) -> bool:
        calls.append(candidate)
        now[0] += 0.4
        return False

    _best, attempts, stopped = ddmin(
        b"AAAAAAAA", test, max_attempts=100, max_seconds=1.0, clock=clock
    )
    # Unique candidates: b"AAAA", b"AAAAAA", b"AAAAAAA".  The duplicate
    # candidates are cache hits: they must not call test, advance the clock or
    # eat the time budget (which would otherwise report stopped_early=True).
    assert calls == [b"AAAA", b"AAAAAA", b"AAAAAAA"]
    assert attempts == 3
    assert stopped is False
    assert now[0] == pytest.approx(1.2)


@dataclass
class FakeCrash:
    signature: str
    token: int = 0


def test_minimize_input_preserves_signature():
    def check(candidate: bytes):
        if b"\xff" in candidate:
            return FakeCrash("sig-A")
        return None

    result = minimize_input(
        b"prefix\xffsuffix",
        check,
        original_signature="sig-A",
        max_attempts=100,
        max_seconds=10,
    )
    assert result.data == b"\xff"
    assert result.minimized is True
    assert result.confirmed is True
    assert result.stopped_early is False
    assert result.attempts > 0


def test_minimize_input_rejects_different_signature():
    data = b"\xff\x01\x02\x03\x04\x05"
    # Every candidate crashes, but with a different signature: none of them
    # may be accepted for the requested signature.
    result = minimize_input(
        data,
        lambda candidate: FakeCrash("sig-B"),
        original_signature="sig-A",
        max_attempts=20,
    )
    assert result.confirmed is False
    assert result.minimized is False
    assert result.data == data
    assert result.final_crash is None


def test_minimize_input_never_crashes():
    result = minimize_input(
        b"abcdef",
        lambda candidate: None,
        original_signature="sig-A",
    )
    assert result.data == b"abcdef"
    assert result.minimized is False
    assert result.confirmed is False
    assert result.final_crash is None


def test_minimize_input_exposes_final_confirming_crash():
    calls: list[bytes] = []
    crashes: list[FakeCrash] = []

    def check(candidate: bytes):
        calls.append(candidate)
        if b"\xff" not in candidate:
            return None
        crash = FakeCrash("sig-A", token=len(crashes))
        crashes.append(crash)
        return crash

    result = minimize_input(
        b"xx\xffyy",
        check,
        original_signature="sig-A",
        max_attempts=100,
        max_seconds=10,
    )
    assert result.data == b"\xff"
    assert result.minimized is True
    assert result.confirmed is True
    assert result.final_crash is crashes[-1]
    assert calls[-1] == b"\xff"


def test_minimize_input_noop_for_small_input():
    calls: list[bytes] = []

    def check(candidate: bytes):
        calls.append(candidate)
        return FakeCrash("sig")

    result = minimize_input(b"x", check, original_signature="sig")
    assert result.data == b"x"
    assert result.attempts == 0
    assert result.minimized is False
    assert result.confirmed is True
    assert calls == [b"x"]
