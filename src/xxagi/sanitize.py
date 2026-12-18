"""Make untrusted strings (file names, file contents, plugin text) safe to print.

Escapes C0/C1 control characters (terminal escape sequences), Unicode
bidirectional overrides ("Trojan Source"), and undecodable bytes that Python
represents as lone surrogates.
"""
from __future__ import annotations

import re

_UNSAFE = re.compile("[\x00-\x08\x0a-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")
_UNSAFE_NO_TAB = re.compile("[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def _escape(match: "re.Match[str]") -> str:
    cp = ord(match.group())
    return f"\\x{cp:02x}" if cp <= 0xFF else f"\\u{cp:04x}"


def safe_text(value: str, allow_tab: bool = True) -> str:
    """Return `value` with every non-printable or deceptive character escaped."""
    pattern = _UNSAFE if allow_tab else _UNSAFE_NO_TAB
    return pattern.sub(_escape, value)
