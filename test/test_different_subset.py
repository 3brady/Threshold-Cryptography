# Tests that any t of the n holders give the same message.
# Expected: subsets (1,2,3), (2,4,5) and (1,3,5) all decrypt to the same text.

import os
import sys

# repo root is two folders above tests/edge_cases/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import src.combiner as combiner
import src.encryption as encryption
import src.key_gen as key_gen
from src.shareholder import Shareholder


def test_any_three_of_five_holders_work():
    public_map, shares_map = key_gen.setup(5, 3)
    p, q = public_map["p"], public_map["q"]
    c1, c2 = encryption.encrypt_text("hello ahmed", public_map)

    holders = {}
    for i in shares_map:
        holders[i] = Shareholder(i, shares_map[i], public_map)

    for ids in [(1, 2, 3), (2, 4, 5), (1, 3, 5)]:
        partials = {}
        for i in ids:
            partials[i] = holders[i].partial_decrypt(c1)
        assert combiner.decrypt_to_text(c1, c2, partials, 3, p, q) == "hello ahmed"
