# keygen.py  (Member 2: keys and polynomials)
# Builds the polynomial, the shares a_i, the public key e, and the public map.
# The secret key a is never returned: it only lives inside setup() while the shares are made.
# needed functions : generate_poly , evaluate_poly , setup -> generate ELGamal keys and returns public map and shares map
# public_map = {"n" : n , "t" : t , "p" : p , "q" : q , "g" : g , "e" : e }
# shares_map = {1: a_1, 2: a_2, ..., n: a_n}