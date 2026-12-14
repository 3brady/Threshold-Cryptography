# Tests t = 1 (a 1-of-n setup).
# Expected: the polynomial is degree 0 so all shares are equal, and one holder decrypts alone.

import os
import sys

# repo root is two folders above tests/edge_cases/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import src.combiner as combiner
import src.encryption as encryption
import src.key_gen as key_gen
from src.shareholder import Shareholder


def test_one_holder_decrypts_alone():
    public_map, shares_map = key_gen.setup(3, 1)
    assert len(set(shares_map.values())) == 1        # t = 1: every share is the secret key itself

    c1, c2 = encryption.encrypt_text("one share is enough", public_map)
    holder = Shareholder(2, shares_map[2], public_map)
    partials = {2: holder.partial_decrypt(c1)}

    text = combiner.decrypt_to_text(c1, c2, partials, 1, public_map["p"], public_map["q"])
    assert text == "one share is enough"
