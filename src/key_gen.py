# keygen.py  (Member 2: keys and polynomials)
# Builds the polynomial, the shares a_i, the public key e, and the public map.
# The secret key a is never returned: it only lives inside setup() while the shares are made.
# needed functions : generate_poly , evaluate_poly , setup -> generate ELGamal keys and returns public map and shares map
# public_map = {"n" : n , "t" : t , "p" : p , "q" : q , "g" : g , "e" : e }
# shares_map = {1: a_1, 2: a_2, ..., n: a_n}

import secrets

import src.math_utils as math


def generate_poly(a: int, t: int, q: int) -> list[int]:
    # coefficient list [a, c1, ..., c_{t-1}], all mod q
    # the constant term is the secret a, the other t-1 coefficients are random
    if t < 1:
        raise ValueError("t must be at least 1")

    coeffs = [a % q]

    for _ in range(t - 1):
        coeffs.append(secrets.randbelow(q))

    return coeffs


def evaluate_poly(coeffs: list[int], x: int, q: int) -> int:
    # Horner's rule, result mod q
    result = 0

    for c in reversed(coeffs):
        result = (result * x + c) % q

    return result


def setup(n: int, t: int, bits: int = 256) -> tuple[dict, dict]:
    if not (1 <= t <= n):
        raise ValueError("t and n must satisfy 1 <= t <= n")

    p, q, g = math.generate_safe_prime(bits)

    # secret key a in [1, q-1], it stays inside this function only
    a = 1 + secrets.randbelow(q - 1)

    coeffs = generate_poly(a, t, q)

    shares_map = {}
    for i in range(1, n + 1):
        shares_map[i] = evaluate_poly(coeffs, i, q)

    e = pow(g, a, p)

    public_map = {"n": n, "t": t, "p": p, "q": q, "g": g, "e": e}

    return public_map, shares_map
