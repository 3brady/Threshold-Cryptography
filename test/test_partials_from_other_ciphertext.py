# Tests partials computed on one ciphertext being used for another ciphertext.
# Real behaviour: no error is raised, the combined factor is just wrong,
# so the message would decrypt to garbage instead of the real text.

import os
import sys

# repo root is two folders above tests/edge_cases/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import src.combiner as combiner
import src.encryption as encryption
import src.key_gen as key_gen
from src.shareholder import Shareholder


def test_partials_from_another_ciphertext_give_the_wrong_factor():
    public_map, shares_map = key_gen.setup(5, 3)
    p, q = public_map["p"], public_map["q"]

    holders = {}
    for i in shares_map:
        holders[i] = Shareholder(i, shares_map[i], public_map)

    c1_first, _ = encryption.encrypt_text("first message", public_map)
    c1_second, c2_second = encryption.encrypt_text("second message", public_map)

    partials_first = {}
    partials_second = {}
    for i in (1, 2, 3):
        partials_first[i] = holders[i].partial_decrypt(c1_first)
        partials_second[i] = holders[i].partial_decrypt(c1_second)

    mixed = combiner.combine_and_decrypt(c1_second, partials_first, 3, p, q)
    correct = combiner.combine_and_decrypt(c1_second, partials_second, 3, p, q)

    assert mixed != correct          # wrong factor, but no exception is raised
    assert combiner.decrypt_to_text(c1_second, c2_second, partials_second, 3, p, q) == "second message"
