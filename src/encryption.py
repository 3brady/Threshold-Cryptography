# encryption.py  (Member 3: sender side)
# Text <-> int conversion, message size check, and ElGamal encryption.
# needed function : text_to_int , int_to_text , check_message-> to check if message size is less than p or not , encrypt using ELGamal

import secrets  # maktaba bttala3 arqam 3ashwa2eya amna lel encryption


def text_to_int(text):
    # bnhawel el nass (string) l raqam wa7ed kbeer (int) 3ashan el 7esabat
    if text == "":
        raise ValueError("message must not be empty")  # lw el nass fady matkamelsh w tla3 error

    text_bytes = text.encode("utf-8")  # bnhawel el 7roof (3arabi aw english) l bytes
    number = int.from_bytes(text_bytes, "big")  # bndmeg el bytes f raqam wa7ed mn el shmal lel yemeen (x256 kol byte)
    return number 

def int_to_text(number):
    # el 3aks: bnrga3 el raqam elly etfak tany l nass mafhoom
    if number <= 0:
        raise ValueError("number must be positive")  

    # bn7seb kam byte me7tageenohom 3ashan nrg3 el raqam mn gher ma ytqata3
    bits = number.bit_length()  # kam khana binary (0 w 1) me7tagha el raqam
    length = bits // 8  # kol 1 byte = 8 bits
    if bits % 8 != 0:
        length = length + 1  # lw fe baqy qesma bnzwed byte kaman 3ashan mayde3sh

    text_bytes = number.to_bytes(length, "big")  # bnfakek el raqam l bytes b nafs tarteb "big"
    text = text_bytes.decode("utf-8")  # bnrga3 el bytes l nass (str)
    return text


def check_message(m, p):
    # el qa3da: raqam el risala (m) lazem ykoon akbar mn 0 w asghar mn el prime (p)
    if m <= 0 or m >= p:
        raise ValueError("message is too long, it must be smaller than p")  


def encrypt(m, public_map):
    # bns7ab el arqam elly gayalana mn el team (key_gen)
    p = public_map["p"]
    q = public_map["q"]
    g = public_map["g"]
    e = public_map["e"]

    # bnetaked en 7agm el risala (m) monaseb l (p)
    check_message(m, p)

    # b nakhtar raqam 3ashwa2y gded (b) mn 1 l (q - 1) ma3 kol risala
    b = 1 + secrets.randbelow(q - 1)

    # c1 = (g^b) mod p -> el goz2 el awel mn el ciphertext
    c1 = pow(g, b, p)

    # c2 = (m * (e^b)) mod p -> el goz2 el tany mn el ciphertext
    c2 = (m * pow(e, b, p)) % p

    return c1, c2  


def encrypt_text(text, public_map):
    # function sahla btkhtsar el kalam: btakhod nass w trga3 (c1, c2) 3alatool
    m = text_to_int(text)  # awel 7aga n7awel el nass l raqam m
    return encrypt(m, public_map)  # w ba3den nshafaro w nrga3 (c1, c2)