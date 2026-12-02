"""Tests for token checksum helpers.

Author/Owner: Lala Aliyeva (Detection Rules Engineer)
"""

from __future__ import annotations

import pytest

from leaklens.detectors.checksums import (
    base62_encode,
    github_checksum_status,
    github_crc32_base62,
)


def test_base62_encode_padding() -> None:
    assert base62_encode(0) == "000000"
    assert base62_encode(61) == "00000z"
    assert base62_encode(62) == "000010"
    assert base62_encode(62**6 - 1).isalnum()


def test_base62_encode_rejects_negative_and_overflow() -> None:
    with pytest.raises(ValueError):
        base62_encode(-1)
    with pytest.raises(ValueError):
        base62_encode(62**6)


def test_github_crc32_requires_entropy_length() -> None:
    with pytest.raises(ValueError):
        github_crc32_base62("short")


def test_github_crc32_is_stable_and_six_characters() -> None:
    entropy = "".join("a" for _ in range(30))
    checksum = github_crc32_base62(entropy)
    assert len(checksum) == 6
    assert github_crc32_base62(entropy) == checksum


@pytest.mark.parametrize(
    "prefix",
    ["gh" + "p_", "gh" + "o_", "gh" + "u_", "gh" + "s_", "gh" + "r_", "np" + "m_"],
)
def test_github_checksum_status_known_prefix_valid(prefix: str) -> None:
    entropy = "".join("A" for _ in range(30))
    checksum = github_crc32_base62(entropy)
    assert github_checksum_status(prefix + entropy + checksum) is True


def test_github_checksum_status_mutates_only_last_six() -> None:
    entropy = "".join("A" for _ in range(30))
    checksum = github_crc32_base62(entropy)
    prefix = "np" + "m_"
    mutated = checksum[:-1] + ("0" if checksum[-1] != "0" else "1")
    assert github_checksum_status(prefix + entropy + checksum) is True
    assert github_checksum_status(prefix + entropy + mutated) is False


def test_github_checksum_status_wrong_suffix_length_is_none() -> None:
    entropy = "".join("A" for _ in range(30))
    checksum = github_crc32_base62(entropy)
    prefix = "gh" + "o_"
    assert github_checksum_status(prefix + entropy[:-1] + checksum) is None
    assert github_checksum_status(prefix + entropy + "A" + checksum) is None


def test_github_checksum_status_unknown_prefix_and_underscore_are_none() -> None:
    entropy = "".join("A" for _ in range(30))
    checksum = github_crc32_base62(entropy)
    unknown = "github" + "_pat_"
    assert github_checksum_status(unknown + entropy + checksum) is None

    prefix = "gh" + "u_"
    suffix = entropy[:-1] + "_" + checksum
    assert github_checksum_status(prefix + suffix) is None
