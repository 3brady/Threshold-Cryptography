# combiner.py  (Member 5: combiner)
# Lagrange coefficients and the final decryption. The secret key a is never rebuilt:
# the partial results are combined directly in the exponent.
#
# Math:  lambda_i = prod_{j != i} (-j) / (i - j)  mod q      (division = mod_inverse)
#        D = prod( D_i ^ lambda_i )  mod p  =  c1^a mod p
# Then the decryption module does:  m = c2 * mod_inverse(D, p) mod p
from src.math_utils import mod_inverse, powmod
from src.encryption import int_to_text   # note: int_to_text lives in encryption.py, not math_utils


def lagrange_coefficients(ids, q):
    # returns {id: lambda_i} computed at x = 0, modulo q
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate participant ids were provided")

    coeffs = {}
    for i in ids:
        num, den = 1, 1
        for j in ids:
            if j != i:
                num = (num * -j) % q
                den = (den * (i - j)) % q
        coeffs[i] = (num * mod_inverse(den, q)) % q
    return coeffs


def combine_and_decrypt(c1, partials, t, p, q):
    # partials = {id: D_i}, returns D = c1^a mod p (raises ValueError if input is invalid)
    if t < 1:
        raise ValueError("invalid parameters: need t >= 1")
    if not partials:
        raise ValueError("partials must be a non-empty dict {id: D_i}")
    if not (1 < c1 < p) or powmod(c1, q, p) != 1:
        raise ValueError("invalid c1: must be in the order-q subgroup")

    ids = list(partials)
    if len(ids) < t:
        raise ValueError(f"not enough participants: got {len(ids)}, need at least t = {t}")

    for i, d in partials.items():
        if type(i) is not int or not (1 <= i < q):
            raise ValueError(f"invalid participant id {i!r}")
        if type(d) is not int or not (1 <= d < p) or powmod(d, q, p) != 1:
            raise ValueError(f"invalid or missing partial decryption for id {i}")

    lam = lagrange_coefficients(ids, q)

    D = 1
    for i in ids:
        D = (D * powmod(partials[i], lam[i], p)) % p
    return D

def decrypt_to_text(c1, c2, partials, t, p, q):
    # full decryption: D = combine_and_decrypt(...), then m = c2 * D^-1 mod p, then m -> text
    if type(c2) is not int or not (1 <= c2 < p):
        raise ValueError("invalid c2: must be an integer with 1 <= c2 < p")

    D = combine_and_decrypt(c1, partials, t, p, q)
    m = (c2 * mod_inverse(D, p)) % p
    return int_to_text(m)
