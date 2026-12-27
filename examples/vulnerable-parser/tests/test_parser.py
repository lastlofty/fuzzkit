import pytest

from vulnparser import ParseError, ProtocolError, decode_escapes, parse_packet


def test_text_packet():
    assert parse_packet(b"PKT\x01\x05hello") == {"type": "text", "value": "hello"}


def test_empty_text_packet():
    assert parse_packet(b"PKT\x01\x00") == {"type": "text", "value": ""}


def test_extended_packet():
    assert parse_packet(b"PKT\x07\x03\x02ab") == {"type": "extended", "value": [97, 98]}


def test_ratio_packet():
    assert parse_packet(b"PKT\x09\x01\x10") == {"type": "ratio", "value": 62, "scale": 16}


def test_rejects_bad_magic():
    with pytest.raises(ParseError):
        parse_packet(b"BAD\x01\x00")


def test_rejects_truncated_payload():
    with pytest.raises(ParseError):
        parse_packet(b"PKT\x01\x04hi")


def test_rejects_unknown_type():
    with pytest.raises(ProtocolError):
        parse_packet(b"PKT\x7f\x00")


def test_decode_escapes():
    assert decode_escapes(b"hello\\nworld\\t!") == "hello\nworld\t!"
    assert decode_escapes(b"\\x41\\x42") == "AB"


def test_decode_escapes_rejects_unknown_escape():
    with pytest.raises(ParseError):
        decode_escapes(b"\\q")
