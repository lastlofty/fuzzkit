"""A tiny ``PKT`` packet parser and escape decoder.

The module contains three bugs planted on purpose so that ``fuzzkit run`` has
something to find:

1. ``parse_packet`` reads ``payload[0]`` for ``TYPE_EXTENDED`` packets without
   checking the declared payload length, so an empty extended payload raises
   ``IndexError`` (``PKT\\x07\\x00``).
2. ``parse_packet`` divides by the ratio scale without rejecting zero, so
   ``PKT\\x09\\x01\\x00`` raises ``ZeroDivisionError``.
3. ``decode_escapes`` reads the character after a backslash without checking
   that one exists, so a trailing backslash raises ``IndexError``.

Validation errors are supposed to be reported as :class:`ParseError` (a
``ValueError`` subclass).  Those are expected and never treated as crashes.
"""

from __future__ import annotations

MAGIC = b"PKT"
TYPE_TEXT = 0x01
TYPE_EXTENDED = 0x07
TYPE_RATIO = 0x09


class ParseError(ValueError):
    """Malformed input. Expected, not a crash."""


class ProtocolError(ParseError):
    """Well-formed input that uses an unsupported packet type."""


def parse_packet(data: bytes) -> dict:
    """Parse one ``PKT`` packet: 3-byte magic, type, 1-byte length, payload."""
    if len(data) < 5:
        raise ParseError("packet too short")
    if data[:3] != MAGIC:
        raise ParseError("bad magic")
    ptype = data[3]
    length = data[4]
    payload = data[5:]
    if len(payload) < length:
        raise ParseError(f"truncated payload: want {length} byte(s), got {len(payload)}")
    payload = payload[:length]

    if ptype == TYPE_TEXT:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ParseError("text payload is not valid UTF-8") from exc
        return {"type": "text", "value": text}

    if ptype == TYPE_EXTENDED:
        count = payload[0]  # BUG 1: empty extended payload -> IndexError
        if count > len(payload) - 1:
            raise ParseError("extended count exceeds payload")
        return {"type": "extended", "value": list(payload[1 : 1 + count])}

    if ptype == TYPE_RATIO:
        if len(payload) != 1:
            raise ParseError("ratio payload must be exactly 1 byte")
        scale = payload[0]
        # BUG 2: scale == 0 is accepted and blows up with ZeroDivisionError.
        return {"type": "ratio", "value": 1000 // scale, "scale": scale}

    raise ProtocolError(f"unknown packet type {ptype:#04x}")


def decode_escapes(data: bytes) -> str:
    r"""Decode UTF-8 text containing C-style escapes.

    Supported escapes: ``\n``, ``\t``, ``\r``, ``\0``, ``\\``, ``\"``,
    ``\'`` and ``\xNN`` hex bytes.  Invalid escapes raise :class:`ParseError`.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParseError("input is not valid UTF-8") from exc

    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        esc = text[i]  # BUG 3: trailing backslash -> IndexError
        i += 1
        if esc == "n":
            out.append("\n")
        elif esc == "t":
            out.append("\t")
        elif esc == "r":
            out.append("\r")
        elif esc == "0":
            out.append("\0")
        elif esc in {"\\", '"', "'"}:
            out.append(esc)
        elif esc == "x":
            if i + 2 > n:
                raise ParseError("truncated \\x escape")
            digits = text[i : i + 2]
            try:
                out.append(chr(int(digits, 16)))
            except ValueError as exc:
                raise ParseError(f"invalid hex escape \\x{digits}") from exc
            i += 2
        else:
            raise ParseError(f"unknown escape \\{esc}")
    return "".join(out)
