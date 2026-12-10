import secrets


def text_to_int(text: str) -> int:
    if text == "":
        raise ValueError("message must not be empty")

    text_bytes = text.encode("utf-8")
    number = int.from_bytes(text_bytes, "big")
    return number


def int_to_text(number: int) -> str:
    if number <= 0:
        raise ValueError("number must be positive")

    bits = number.bit_length()
    length = bits // 8
    if bits % 8 != 0:
        length = length + 1

    text_bytes = number.to_bytes(length, "big")
    text = text_bytes.decode("utf-8")
    return text


def check_message(m: int, p: int) -> bool:
    if m <= 0 or m >= p:
        raise ValueError("message is too long, it must be smaller than p")


def encrypt(m: int, public_map: map) -> tuple[int, int]:
    p = public_map["p"]
    q = public_map["q"]
    g = public_map["g"]
    e = public_map["e"]

    check_message(m, p)

    b = 1 + secrets.randbelow(q - 1)

    c1 = pow(g, b, p)  # c1 = g ^ b mod p

    c2 = (m * pow(e, b, p)) % p  # c2 = m * e^b mod p

    return c1, c2


def encrypt_text(text: str, public_map: map) -> tuple[int, int]:
    m = text_to_int(text)
    return encrypt(m, public_map)
