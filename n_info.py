import re

t = open("/tmp/m14/N.txt").read()
h = re.sub(r"[^0-9a-fA-F]", "", t)
n = int(h, 16)
print("bits:", n.bit_length())
small = []
for p in range(2, 200000):
    if n % p == 0:
        small.append(p)
        n //= p
        while n % p == 0:
            n //= p
print("small factors < 200k:", small)
print("remaining bits:", n.bit_length())
print("is_prime(remaining):", "skipped")
