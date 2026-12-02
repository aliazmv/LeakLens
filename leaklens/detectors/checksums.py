"""Checksum helpers for provider tokens.

Author/Owner: Lala Aliyeva (Detection Rules Engineer)
"""

from __future__ import annotations

import zlib

BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
BASE62_WIDTH = 6
KNOWN_CHECKSUM_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "npm_")


def base62_encode(value: int, width: int = BASE62_WIDTH) -> str:
    """Encode an unsigned integer in left-padded Base62 form."""
    if value < 0:
        raise ValueError("checksum value must be non-negative")

    encoded = ""
    if value == 0:
        encoded = BASE62_ALPHABET[0]
    else:
        while value:
            value, remainder = divmod(value, 62)
            encoded = BASE62_ALPHABET[remainder] + encoded

    if len(encoded) > width:
        raise ValueError("checksum value exceeds requested Base62 width")
    return encoded.rjust(width, BASE62_ALPHABET[0])


def github_crc32_base62(entropy_part: str) -> str:
    """Return the six-character GitHub/npm CRC32 Base62 checksum."""
    if len(entropy_part) != 30:
        raise ValueError("GitHub/npm checksum entropy part must be exactly 30 characters")
    crc32 = zlib.crc32(entropy_part.encode("ascii")) & 0xFFFFFFFF
    return base62_encode(crc32)


def github_checksum_status(token: str) -> bool | None:
    """Return True/False for applicable tokens, or None when not applicable."""
    prefix = next(
        (candidate for candidate in KNOWN_CHECKSUM_PREFIXES if token.startswith(candidate)),
        None,
    )
    if prefix is None:
        return None

    suffix = token[len(prefix):]
    if len(suffix) != 36:
        return None
    if not suffix.isascii() or not suffix.isalnum():
        return None

    entropy_part = suffix[:30]
    supplied_checksum = suffix[30:]
    try:
        return github_crc32_base62(entropy_part) == supplied_checksum
    except (UnicodeEncodeError, ValueError):
        return None
