# shareholder.py  (Member 4: shareholder)
# Each shareholder keeps its share a_i hidden inside the object and only
# outputs the partial decryption x_i = c1^a_i mod p.
# needed : a class that combines the user id and share and map and a function that partially decrypts without revealing the secret 
# x_i = c1^(a_i) mod p, without revealing a_i

from src.math_utils import powmod
class Shareholder:

    def __init__(self, user_id, share, public):
        if user_id < 1:
            raise ValueError("user_id must start from 1 and be a positive integer")
        self.user_id = user_id
        self.public = public
        self.__share = share      

    def partial_decrypt(self, c1):
        p = self.public["p"]
        return powmod(c1, self.__share, p)