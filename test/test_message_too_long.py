# Tests the message size limit that comes from the 256-bit prime p.
# Expected: 33 bytes raise ValueError ("message is too long"), 32 ASCII bytes still fit.

import os
import sys

# repo root is two folders above tests/edge_cases/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest

import src.encryption as encryption
import src.key_gen as key_gen


def test_33_byte_message_is_rejected():
    public_map, _ = key_gen.setup(5, 3)                 # default 256-bit p
    with pytest.raises(ValueError):
        encryption.encrypt_text("a" * 33, public_map)


def test_32_ascii_bytes_still_fit():
    public_map, _ = key_gen.setup(5, 3)
    p = public_map["p"]
    c1, c2 = encryption.encrypt_text("a" * 32, public_map)   # 32 ASCII bytes are below p
    assert 1 < c1 < p
    assert 1 <= c2 < p
