import time

import gmpy2
from gmpy2 import mpz

N = mpz(int(open("longnight-win/N.hex").read().strip(), 16))
print("N bits:", N.bit_length())

x = mpz(12345678901234567890)
for iters in (100_000, 1_000_000):
    x2 = x
    t0 = time.time()
    for _ in range(iters):
        x2 = (x2 * x2) % N
    dt = time.time() - t0
    print(f"{iters:>9} iters in {dt:6.2f}s  ->  {iters/dt/1e6:.2f} M/s  ({iters/dt:.0f}/s)")
    x = x2
