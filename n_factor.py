import re

def longest_hex(path):
    raw = open(path).read()
    runs = re.findall(r"[0-9a-fA-F]{16,}", raw)
    if not runs:
        return None
    return max(runs, key=len)

N = int(longest_hex("/tmp/m14/N.txt"), 16)
a = int(longest_hex("/tmp/m14/a.hex"), 16)
print("N bits:", N.bit_length(), " a bits:", a.bit_length())
print("N odd:", N % 2 == 1)

# trial division for small factors
rem = N
small = []
p = 2
while p < 1_000_000:
    if rem % p == 0:
        small.append(p)
        while rem % p == 0:
            rem //= p
    p += 1 if p == 2 else 2
print("small factors < 1e6:", small)
print("cofactor bits:", rem.bit_length())

from sympy import isprime
print("cofactor prime:", isprime(rem))
print("N prime:", isprime(N) if not small else False)
