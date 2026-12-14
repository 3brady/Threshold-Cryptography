# Tests a bad holder id and a bad partial value.
# Expected: id 0 and a partial equal to p both raise ValueError in the combiner.

import os
import sys

# repo root is two folders above tests/edge_cases/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest

import src.combiner as combiner
import src.encryption as encryption
import src.key_gen as key_gen
from src.shareholder import Shareholder


def test_shareholder_id_zero_is_rejected():
    public_map, shares_map = key_gen.setup(5, 3, bits=128)
    with pytest.raises(ValueError):
        Shareholder(0, shares_map[1], public_map)


def test_partial_with_id_zero_is_rejected():
    public_map, shares_map = key_gen.setup(5, 3, bits=128)
    p, q = public_map["p"], public_map["q"]
    c1, _ = encryption.encrypt_text("hello", public_map)

    partials = {}
    for i in (2, 3):
        partials[i] = Shareholder(i, shares_map[i], public_map).partial_decrypt(c1)
    partials[0] = partials[2]                    # id 0 does not exist

    with pytest.raises(ValueError):
        combiner.combine_and_decrypt(c1, partials, 3, p, q)


def test_partial_value_out_of_range_is_rejected():
    public_map, shares_map = key_gen.setup(5, 3, bits=128)
    p, q = public_map["p"], public_map["q"]
    c1, _ = encryption.encrypt_text("hello", public_map)

    partials = {}
    for i in (1, 3):
        partials[i] = Shareholder(i, shares_map[i], public_map).partial_decrypt(c1)
    partials[2] = p                              # not a valid partial decryption

    with pytest.raises(ValueError):
        combiner.combine_and_decrypt(c1, partials, 3, p, q)
