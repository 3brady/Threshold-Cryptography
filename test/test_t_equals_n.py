# Tests t = n (every holder is needed).
# Expected: 3 of 4 partials raise ValueError, all 4 partials decrypt the message.

import os
import sys

# repo root is two folders above tests/edge_cases/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest

import src.combiner as combiner
import src.encryption as encryption
import src.key_gen as key_gen
from src.shareholder import Shareholder


def test_all_four_holders_are_needed():
    public_map, shares_map = key_gen.setup(4, 4)
    p, q = public_map["p"], public_map["q"]
    c1, c2 = encryption.encrypt_text("all four", public_map)

    partials = {}
    for i in (1, 2, 3, 4):
        partials[i] = Shareholder(i, shares_map[i], public_map).partial_decrypt(c1)

    three = {1: partials[1], 2: partials[2], 3: partials[3]}
    with pytest.raises(ValueError):
        combiner.combine_and_decrypt(c1, three, 4, p, q)

    assert combiner.decrypt_to_text(c1, c2, partials, 4, p, q) == "all four"
