"""vulnparser — a small parser with planted bugs used by the fuzzkit demo."""

from vulnparser.parser import (
    MAGIC,
    TYPE_EXTENDED,
    TYPE_RATIO,
    TYPE_TEXT,
    ParseError,
    ProtocolError,
    decode_escapes,
    parse_packet,
)

__all__ = [
    "MAGIC",
    "TYPE_EXTENDED",
    "TYPE_RATIO",
    "TYPE_TEXT",
    "ParseError",
    "ProtocolError",
    "decode_escapes",
    "parse_packet",
]
