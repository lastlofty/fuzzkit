"""Input minimization via delta debugging (ddmin)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

DEFAULT_MAX_ATTEMPTS = 48
DEFAULT_MAX_SECONDS = 12.0


@dataclass
class MinimizeResult:
    data: bytes
    attempts: int
    minimized: bool
    stopped_early: bool
    confirmed: bool


def ddmin(
    data: bytes,
    test: Callable[[bytes], bool],
    *,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[bytes, int, bool]:
    """Shrink *data* while ``test(candidate)`` keeps returning ``True``.

    Returns ``(best, attempts, stopped_early)``.  ``best`` is always a value
    for which ``test`` returned ``True`` (or the original data if no smaller
    variant was found).
    """
    best = data
    if len(best) <= 1:
        return best, 0, False
    started = clock()
    attempts = 0
    stopped_early = False
    granularity = 2
    while len(best) >= 2:
        if attempts >= max_attempts or clock() - started >= max_seconds:
            stopped_early = True
            break
        chunk_size = max(1, (len(best) + granularity - 1) // granularity)
        boundaries = list(range(0, len(best), chunk_size))
        if len(boundaries) < 2:
            break
        reduced = False
        for index in range(len(boundaries)):
            if attempts >= max_attempts or clock() - started >= max_seconds:
                stopped_early = True
                break
            lo = boundaries[index]
            hi = boundaries[index + 1] if index + 1 < len(boundaries) else len(best)
            candidate = best[:lo] + best[hi:]
            attempts += 1
            if test(candidate):
                best = candidate
                granularity = max(granularity - 1, 2)
                reduced = True
                break
        if stopped_early:
            break
        if not reduced:
            if granularity >= len(best):
                break
            granularity = min(len(best), granularity * 2)
    return best, attempts, stopped_early


def minimize_input(
    data: bytes,
    check: Callable[[bytes], object | None],
    *,
    original_signature: str,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    max_seconds: float = DEFAULT_MAX_SECONDS,
) -> MinimizeResult:
    """Minimize *data* while preserving the crash signature.

    ``check(candidate)`` must run the candidate and return the normalized
    crash (with a ``signature`` attribute) or ``None`` if it did not crash.
    The final input is re-verified to reproduce the same signature; otherwise
    the original input is returned.
    """

    def still_crashes(candidate: bytes) -> bool:
        result = check(candidate)
        if result is None:
            return False
        return getattr(result, "signature", None) == original_signature

    shrunk, attempts, stopped_early = ddmin(
        data, still_crashes, max_attempts=max_attempts, max_seconds=max_seconds
    )
    # Always confirm the result (covers the case where nothing was attempted)
    confirmed = still_crashes(shrunk)
    if not confirmed:
        shrunk = data
        confirmed = still_crashes(data)
    return MinimizeResult(
        data=shrunk,
        attempts=attempts,
        minimized=shrunk != data and confirmed,
        stopped_early=stopped_early,
        confirmed=confirmed,
    )
