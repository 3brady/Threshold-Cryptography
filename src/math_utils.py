import secrets


def is_prime(n: int, rounds: int = 40) -> bool:

    # p can reach to 2^256 - 1 ~= 10^77 -> sieve is O(n log log n) ~= O( 7 * 10^77 )
    # miller rabin O(rounds * log(n)^3 ) ~= O( 6 * 10^8 )

    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False

    d, s = n - 1, 0

    while d % 2 == 0:
        d >>= 1
        s += 1

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break

        else:
            return False

    return True


def generate_safe_prime(bits: int = 256) -> tuple[int, int, int]:

    if bits < 8:
        raise ValueError("bits must be at least 8")

    def generate_candidate(bits: int = 256) -> int:
        q = secrets.randbits(bits)

        q |= 1 << (bits - 1)
        q |= 1

        return q

    def small_prime_sieve(q: int, small_primes: list[int]) -> bool:
        for r in small_primes:
            rem = q % r

            if rem == 0 or rem == (r - 1) // 2:
                return False

        return True

    small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]

    while True:

        q = generate_candidate(bits - 1)
        p = 2 * q + 1

        if not small_prime_sieve(q, small_primes):
            continue

        if not is_prime(q):
            continue

        if not is_prime(p):
            continue

        break

    while True:
        h = 2 + secrets.randbelow(p - 3)
        g = pow(h, 2, p)
        if g != 1:
            return p, q, g


def mod_inverse(a: int, m: int) -> int:
    a %= m
    old_r, r = a, m
    old_s, s = 1, 0

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s

    if old_r != 1:
        raise ValueError(f"{a} has no inverse mod {m}")

    return old_s % m


def powmod(x, y, Mod):
    res = 1
    x = x % Mod
    if x == 0:
        return 0
    while y > 0:
        if y & 1:
            res = (res * x) % Mod
        y = y >> 1
        x = (x * x) % Mod
    return res
