import sys

import src.combiner as combine
import src.encryption as encrypt
import src.key_gen as generate
from src.shareholder import Shareholder

USE_COLOR = sys.stdout.isatty()

public: dict[str, int] = {}
holders: dict[int, Shareholder] = {}
cipher: tuple[int, int] | None = None
partials: dict[int, int] = {}
threshold: int = 0


def style(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def heading(title: str) -> None:
    print()
    print(style(f"--- {title} ---", "1;36"))


def ask_int(prompt: str) -> int:
    raw = input(prompt).strip()
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{raw!r} is not a whole number")


def require_keys() -> None:
    if not public:
        raise ValueError("no keys yet: run option 1 (Setup) first")


def require_cipher() -> tuple[int, int]:
    require_keys()
    if cipher is None:
        raise ValueError("no message yet: run option 2 (Encrypt) first")
    return cipher


def show_menu() -> None:
    if public:
        keys_line = style(
            f"ready (n={public['n']}, t={threshold}, {public['p'].bit_length()}-bit p)",
            "32",
        )
    else:
        keys_line = style("not generated", "33")

    cipher_line = style("ready", "32") if cipher else style("none", "33")

    if not public:
        partial_line = style("none", "33")
    else:
        ids = ", ".join(str(i) for i in sorted(partials)) or "-"
        status = f"{len(partials)}/{threshold} [{ids}]"
        partial_line = style(status, "32" if len(partials) >= threshold else "33")

    print()
    print(style("=========================================", "1"))
    print(style("  Threshold ElGamal Cryptosystem Demo", "1;36"))
    print(style("=========================================", "1"))
    print(f"  Keys:     {keys_line}")
    print(f"  Message:  {cipher_line}")
    print(f"  Partials: {partial_line}")
    print()
    print("  1  Setup            (generate p, q, g, e and n shares)")
    print("  2  Encrypt          (text -> integer m -> c1, c2)")
    print("  3  Partial decrypt  (selected holders compute x_i = c1^a_i mod p)")
    print("  4  Combine          (Lagrange interpolation of >= t partials)")
    print("  5  Inspect state    (view public parameters, ciphertext, partials)")
    print("  6  Clear partials   (reset partials to test another holder subset)")
    print("  0  Exit")


def do_setup() -> None:
    global public, holders, cipher, partials, threshold

    heading("1. Key Generation & Secret Sharing")
    n = ask_int("number of holders n: ")
    t = ask_int("threshold t (1 <= t <= n): ")
    if not (1 <= t <= n):
        raise ValueError("t must satisfy 1 <= t <= n")

    public_map, shares_map = generate.setup(n, t)
    public = public_map
    threshold = t
    holders = {i: Shareholder(i, shares_map[i], public) for i in shares_map}
    cipher = None
    partials = {}

    print("  Public parameters (safe prime p = 2q + 1, subgroup generator g):")
    print(f"    p = {public['p']}")
    print(f"    q = {public['q']}")
    print(f"    g = {public['g']}")
    print(f"    e = {public['e']}  (g^a mod p)")
    print()
    print(
        f"  Secret key 'a' was split via a degree {t - 1} polynomial mod q and discarded."
    )
    print("  Private shares (one per holder):")
    for i in sorted(shares_map):
        print(f"    holder {i}: a_{i} = {shares_map[i]}")

    del shares_map


def do_encrypt() -> None:
    global cipher, partials

    require_keys()
    heading("2. ElGamal Encryption")
    text = input("message: ")

    m = encrypt.text_to_int(text)
    new_cipher = encrypt.encrypt(m, public)
    cipher = new_cipher
    partials = {}

    print("  Plaintext encoded as integer (UTF-8 big-endian, must be < p):")
    print(f"    m  = {m}")
    print("  Ciphertext with fresh random b in [1, q - 1]:")
    print(f"    c1 = {cipher[0]}  (g^b mod p)")
    print(f"    c2 = {cipher[1]}  (m * e^b mod p)")


def do_partial() -> None:
    c1, _ = require_cipher()
    heading("3. Partial Decryption")
    print(f"  Available holders: {', '.join(str(i) for i in sorted(holders))}")
    raw = input("holder ids (space/comma separated, or 'all'): ").strip()

    if raw.lower() == "all":
        ids = sorted(holders)
    else:
        try:
            ids = [int(part) for part in raw.replace(",", " ").split()]
        except ValueError:
            raise ValueError(f"holder ids must be whole numbers, got {raw!r}")

    if not ids:
        raise ValueError("no holder ids given")
    for i in ids:
        if i not in holders:
            raise ValueError(f"holder {i} does not exist")

    print("  Each chosen holder computes x_i = c1^(a_i) mod p without revealing a_i:")
    for i in ids:
        partials[i] = holders[i].partial_decrypt(c1)
        print(f"    holder {i}: x_{i} = {partials[i]}")

    print()
    if len(partials) >= threshold:
        print(
            style(
                f"  Threshold reached ({len(partials)}/{threshold}). Ready for option 4.",
                "32",
            )
        )
    else:
        remaining = threshold - len(partials)
        print(
            style(
                f"  Collected {len(partials)}/{threshold} partials (need {remaining} more).",
                "33",
            )
        )


def do_combine() -> None:
    c1, c2 = require_cipher()
    if not partials:
        raise ValueError("no partials yet: run option 3 (Partial decrypt) first")

    heading("4. Combine & Decrypt")
    p, q = public["p"], public["q"]

    D = combine.combine_and_decrypt(c1, partials, threshold, p, q)
    text = combine.decrypt_to_text(c1, c2, partials, threshold, p, q)

    ids = sorted(partials)
    lam = combine.lagrange_coefficients(ids, q)
    m = (c2 * pow(D, -1, p)) % p

    print(
        f"  Using {len(ids)} partials from holders {ids} (threshold t = {threshold}):"
    )
    print("  Lagrange coefficients mod q (evaluated at x = 0):")
    for i in ids:
        print(f"    lambda_{i} = {lam[i]}")
    print()
    print(f"  Combined factor D = prod(x_i^lambda_i) mod p = {D}")
    print(f"  Recovered integer m = c2 * D^(-1) mod p       = {m}")
    print(style(f"  Recovered message: {text!r}", "1;32"))


def do_inspect() -> None:
    heading("5. Current State")
    if not public:
        print("  No keys generated yet.")
        return

    print(f"  n = {public['n']}, t = {threshold}")
    print(f"  p = {public['p']}")
    print(f"  q = {public['q']}")
    print(f"  g = {public['g']}")
    print(f"  e = {public['e']}")

    if cipher is None:
        print("  Ciphertext: none")
    else:
        print(f"  c1 = {cipher[0]}")
        print(f"  c2 = {cipher[1]}")

    if not partials:
        print("  Partials: none")
    else:
        print("  Partials:")
        for i in sorted(partials):
            print(f"    x_{i} = {partials[i]}")


def do_clear_partials() -> None:
    require_keys()
    partials.clear()
    print("  Cleared collected partials. Keys and ciphertext were kept.")


def main() -> None:
    actions = {
        "1": do_setup,
        "2": do_encrypt,
        "3": do_partial,
        "4": do_combine,
        "5": do_inspect,
        "6": do_clear_partials,
    }
    while True:
        show_menu()
        try:
            choice = input("choice: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return

        if choice == "0":
            print("Exiting.")
            return

        action = actions.get(choice)
        if action is None:
            print(style("  unknown choice, pick 0 to 6", "31"))
            continue

        try:
            action()
        except ValueError as error:
            print(style(f"  error: {error}", "31"))
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return


if __name__ == "__main__":
    main()
