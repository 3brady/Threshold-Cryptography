# public_map = {"n" : n , "t" : t , "p" : p , "q" : q , "g" : g , "e" : e }
# shares_map = {1: a_1, 2: a_2, ..., n: a_n}

import secrets

import src.math_utils as math


def generate_poly(a: int, t: int, q: int) -> list[int]:
    if t < 1:
        raise ValueError("t must be at least 1")

    coeffs = [a % q]

    for _ in range(t - 1):
        coeffs.append(secrets.randbelow(q))

    return coeffs


def evaluate_poly(coeffs: list[int], x: int, q: int) -> int:
    # Horner's rule
    result = 0

    for c in reversed(coeffs):
        result = (result * x + c) % q

    return result


def setup(n: int, t: int, bits: int = 256) -> tuple[dict, dict]:
    if not (1 <= t <= n):
        raise ValueError("t and n must satisfy 1 <= t <= n")

    p, q, g = math.generate_safe_prime(bits)

    a = 1 + secrets.randbelow(q - 1)  # secret key

    coeffs = generate_poly(a, t, q)

    shares_map = {}
    for i in range(1, n + 1):
        shares_map[i] = evaluate_poly(coeffs, i, q)

    e = pow(g, a, p)

    public_map = {"n": n, "t": t, "p": p, "q": q, "g": g, "e": e}

    return public_map, shares_map
