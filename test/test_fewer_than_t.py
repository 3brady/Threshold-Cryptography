# Tests fewer partials than the threshold t (2 partials, t = 3).
# Expected: both combine and decrypt raise ValueError ("not enough participants").

import os
import sys

# repo root is two folders above tests/edge_cases/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pytest

import src.combiner as combiner
import src.encryption as encryption
import src.key_gen as key_gen
from src.shareholder import Shareholder


def test_two_partials_cannot_reach_threshold_three():
    public_map, shares_map = key_gen.setup(5, 3)
    p, q = public_map["p"], public_map["q"]
    c1, c2 = encryption.encrypt_text("hello", public_map)

    partials = {}
    for i in (1, 2):
        partials[i] = Shareholder(i, shares_map[i], public_map).partial_decrypt(c1)

    with pytest.raises(ValueError):
        combiner.combine_and_decrypt(c1, partials, 3, p, q)

    with pytest.raises(ValueError):
        combiner.decrypt_to_text(c1, c2, partials, 3, p, q)
