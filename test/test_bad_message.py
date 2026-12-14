# Tests bad plaintext input.
# Expected: empty text, m = 0 and m >= p all raise ValueError before encrypting.

import os
import sys

# repo root is two folders above tests/edge_cases/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest

import src.encryption as encryption
import src.key_gen as key_gen


def test_empty_text_is_rejected():
    with pytest.raises(ValueError):
        encryption.text_to_int("")


def test_zero_message_is_rejected():
    public_map, _ = key_gen.setup(5, 3, bits=128)
    with pytest.raises(ValueError):
        encryption.encrypt(0, public_map)


def test_message_equal_to_p_is_rejected():
    public_map, _ = key_gen.setup(5, 3, bits=128)
    with pytest.raises(ValueError):
        encryption.encrypt(public_map["p"], public_map)


def test_message_bigger_than_p_is_rejected():
    public_map, _ = key_gen.setup(5, 3, bits=128)
    with pytest.raises(ValueError):
        encryption.encrypt(public_map["p"] + 1, public_map)
