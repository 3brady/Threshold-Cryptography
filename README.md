# Threshold ElGamal Encryption

An educational Python implementation of **(t, n)-Threshold ElGamal Encryption** built with the Python standard library. Instead of entrusting a single party with the decryption key, a secret key `a` is split across `n` shareholders using **Shamir's Secret Sharing**, so any subset of at least `t` shareholders can collaborate to decrypt a ciphertext, while any `t - 1` or fewer shareholders learn nothing about `a` or the plaintext.

---

## Table of Contents

- [Concepts & Mathematics](#concepts--mathematics)
  - [1. Group Setup (Safe Prime Subgroup)](#1-group-setup-safe-prime-subgroup)
  - [2. Key Generation & Shamir Secret Sharing](#2-key-generation--shamir-secret-sharing)
  - [3. ElGamal Encryption](#3-elgamal-encryption)
  - [4. Partial Decryption](#4-partial-decryption)
  - [5. Lagrange Combination & Full Decryption](#5-lagrange-combination--full-decryption)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
  - [Requirements](#requirements)
  - [Running the Interactive CLI](#running-the-interactive-cli)
  - [Using as a Python Library](#using-as-a-python-library)
- [Module Reference](#module-reference)
- [Educational Notes & Limitations](#educational-notes--limitations)

---

## Concepts & Mathematics

### 1. Group Setup (Safe Prime Subgroup)

All operations take place in the order $q$ subgroup of $\mathbb{Z}_p^*$, where:

- $p = 2q + 1$ is a **safe prime** (both $p$ and the Sophie Germain prime $q$ are prime).
- $g = h^2 \bmod p$ ($g \neq 1$) is a **generator** of the quadratic-residue subgroup $G \subset \mathbb{Z}_p^*$ of prime order $q$.

Working in a prime-order subgroup prevents small-subgroup leakage and ensures every nonzero exponent modulo $q$ has a unique modular inverse.

### 2. Key Generation & Shamir Secret Sharing

**1.** Choose a master secret key $a \in \{1, \dots, q - 1\}$ uniformly at random (`secrets.randbelow`).

**2.** Compute the public key:

$$e = g^a \bmod p$$

**3.** Construct a random polynomial of degree at most $t - 1$ over $\mathbb{Z}_q$ whose constant term is $a$:

$$f(x) = a + c_1 x + c_2 x^2 + \dots + c_{t-1} x^{t-1} \pmod q$$

**4.** Assign each shareholder $i \in \{1, \dots, n\}$ the secret share:

$$a_i = f(i) \bmod q$$

**5.** Discard $a$ and the polynomial coefficients. The public parameters are $(n, t, p, q, g, e)$.

### 3. ElGamal Encryption

Anyone with the public parameters $(p, q, g, e)$ can encrypt a plaintext message $m \in \{1, \dots, p - 1\}$:

**1.** Pick a fresh ephemeral random exponent $b \in \{1, \dots, q - 1\}$.

**2.** Compute the ciphertext pair $(c_1, c_2)$:

$$c_1 = g^b \bmod p$$

$$c_2 = m \cdot e^b \bmod p$$

Text messages are encoded into $m$ as big-endian UTF-8 integers (must satisfy $0 < m < p$).

### 4. Partial Decryption

When decrypting $(c_1, c_2)$, each participating shareholder $i$ uses its private share $a_i$ locally without revealing $a_i$:

$$x_i = c_1^{a_i} \bmod p$$

### 5. Lagrange Combination & Full Decryption

Given partial decryptions $\{x_i\}_{i \in S}$ from any subset $S \subseteq \{1, \dots, n\}$ of size $|S| \ge t$:

**1.** Compute the **Lagrange interpolation coefficients** at $x = 0$ modulo $q$:

$$\lambda_i = \prod_{j \in S,\, j \neq i} \frac{-j}{i - j} \pmod q$$

By Lagrange interpolation, $\sum_{i \in S} \lambda_i a_i \equiv f(0) = a \pmod q$.

**2.** Combine the partial decryptions in the exponent to recover the blinding factor $D = c_1^a \bmod p$ without ever reconstructing $a$:

$$D = \prod_{i \in S} x_i^{\lambda_i} \bmod p = c_1^{\sum_{i \in S} \lambda_i a_i} \bmod p = c_1^a \bmod p = g^{ab} \bmod p = e^b \bmod p$$

**3.** Recover the plaintext integer $m$ and decode back to UTF-8 text:

$$m = c_2 \cdot D^{-1} \bmod p$$

With fewer than $t$ shares, the polynomial $f(x)$, and therefore $a$ and $m$, remains information-theoretically undetermined.

---

## Project Structure

```text
.
├── main.py              # Interactive terminal demo walking through all protocol phases
├── src/
│   ├── math_utils.py    # Miller-Rabin primality test, safe prime generator, mod_inverse, powmod
│   ├── key_gen.py       # Shamir polynomial generation, Horner evaluation, and key setup
│   ├── shareholder.py   # Shareholder class holding private share and computing partial decryptions
│   ├── encryption.py    # UTF-8 <-> int encoding and ElGamal encryption
│   └── combiner.py      # Subgroup validation, Lagrange coefficients, and threshold decryption
└── test/
    ├── test_fewer_than_t.py
    ├── test_t_equals_one.py
    ├── test_t_equals_n.py
    ├── test_different_subset.py
    ├── test_message_too_long.py
    ├── test_bad_message.py
    ├── test_bad_holder_id.py
    └── test_partials_from_other_ciphertext.py
```

---

## Getting Started

### Requirements

- **Python 3.10+** (uses built-in `secrets` and `sys`; no third-party dependencies required).

### Running the Interactive CLI

```bash
python3 main.py
```

The menu walks through every step of the protocol and displays live state (`Keys`, `Message`, `Partials`):

1. **Setup**: Enter `n` and `t` (`1 <= t <= n`). Generates a 256-bit safe prime `p = 2q + 1`, generator `g`, public key `e`, and prints each holder's share `a_i` (while keeping master key `a` discarded).
2. **Encrypt**: Enter a message, view its integer encoding `m`, and produce `(c1, c2)`. Clears any old partial decryptions.
3. **Partial decrypt**: Enter participating holder IDs (space/comma-separated, or `all`) to compute `x_i = c1^(a_i) mod p` and track progress toward `t`.
4. **Combine**: Requires at least `t` partials. Prints the Lagrange coefficients `lambda_i mod q`, combined factor `D`, recovered integer `m`, and decoded plaintext.
5. **Inspect state**: Print the current public parameters, ciphertext, and collected partials.
6. **Clear partials**: Reset collected partials while keeping keys and ciphertext to test another subset of holders (or demonstrate `< t` failure).

### Using as a Python Library

```python
import src.key_gen as key_gen
import src.encryption as encryption
import src.combiner as combiner
from src.shareholder import Shareholder

# 1. Generate keys and split into 5 shares with threshold 3
public, shares = key_gen.setup(n=5, t=3, bits=256)
holders = {i: Shareholder(i, share, public) for i, share in shares.items()}

# 2. Encrypt a text message
c1, c2 = encryption.encrypt_text("Threshold crypto!", public)

# 3. Collect partial decryptions from any 3 holders (e.g., 1, 3, 5)
partials = {i: holders[i].partial_decrypt(c1) for i in (1, 3, 5)}

# 4. Combine partials and recover plaintext
plaintext = combiner.decrypt_to_text(c1, c2, partials, t=3, p=public["p"], q=public["q"])
print(plaintext)  # "Threshold crypto!"
```

---

## Module Reference

| Module | Key Functions / Classes | Responsibility |
| --- | --- | --- |
| [`src/math_utils.py`](src/math_utils.py) | `is_prime`, `generate_safe_prime`, `mod_inverse`, `powmod` | Safe prime generation (`p = 2q + 1`), subgroup generator `g`, and modular arithmetic |
| [`src/key_gen.py`](src/key_gen.py) | `generate_poly`, `evaluate_poly`, `setup` | Shamir polynomial construction over $\mathbb{Z}_q$ and key/share generation |
| [`src/shareholder.py`](src/shareholder.py) | `Shareholder.partial_decrypt` | Encapsulates a holder's share `__share` and computes $c_1^{a_i} \bmod p$ |
| [`src/encryption.py`](src/encryption.py) | `text_to_int`, `int_to_text`, `check_message`, `encrypt`, `encrypt_text` | UTF-8 integer mapping and ElGamal encryption |
| [`src/combiner.py`](src/combiner.py) | `lagrange_coefficients`, `combine_and_decrypt`, `decrypt_to_text` | Subgroup validation, Lagrange interpolation mod `q`, and decryption |
| [`main.py`](main.py) | `main` | Interactive educational CLI |

---

## Educational Notes & Limitations

- **Key size (`256` bits):** The CLI uses `256`-bit safe primes so key generation completes in under a second during live demonstrations. Real-world discrete-logarithm cryptography requires much larger primes (e.g., `2048`+ bits).
- **Message length:** Raw ElGamal requires $0 < m < p$, so plaintexts at 256 bits are limited to roughly 31 UTF-8 bytes (hybrid encryption with a symmetric cipher is used in practice for arbitrary-length data). Leading `\x00` bytes are not preserved by big-endian integer conversion.
- **Trusted dealer model:** `key_gen.setup` acts as a trusted dealer that generates and splits `a`. Distributed Key Generation (DKG) and Verifiable Secret Sharing (VSS) are natural extensions when no single dealer is trusted.
- 
