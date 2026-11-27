import re

t = open("/tmp/m14/N.txt").read()
N = int(re.sub(r"[^0-9a-fA-F]", "", t), 16)
a = int(re.sub(r"[^0-9a-fA-F]", "", open("/tmp/m14/a.hex").read()), 16)

print("N bits", N.bit_length(), "N % 223 =", N % 223)
M = N // 223
print("M bits", M.bit_length())

try:
    from sympy import isprime
    pm = isprime(M)
except Exception as e:
    print("sympy unavailable:", e)
    pm = None
print("M prime?", pm)

# reference checkpoint taken at 3e9 squarings
lines = [l.strip() for l in open("/tmp/m14/chk.txt") if l.strip()]
t_ref = int(lines[0])
ref = int(lines[1], 16)
print("reference t =", t_ref, "bits", ref.bit_length())


def chain(x, steps, mod):
    for _ in range(steps):
        x = (x * x) % mod
    return x


if pm:
    # b = a^(2^t) mod N via CRT over N = 223 * M
    e223 = pow(2, t_ref, 222)
    eM = pow(2, t_ref, M - 1)
    b223 = pow(a, e223, 223)
    bM = pow(a, eM, M)
    # CRT
    inv = pow(M, -1, 223)
    b = (bM + M * (((b223 - bM) * inv) % 223)) % N
    print("CRT result == checkpoint:", b == ref)
    if b == ref:
        T = 12000000000
        e223f = pow(2, T, 222)
        eMf = pow(2, T, M - 1)
        b223f = pow(a, e223f, 223)
        bMf = pow(a, eMf, M)
        bf = (bMf + M * (((b223f - bMf) * inv) % 223)) % N
        print("FINAL_B_HEX", format(bf, "x"))
        open("/tmp/m14/b_final.hex", "w").write(format(bf, "x") + "\n")
        open("/tmp/m14/b_final.txt", "w").write(str(bf) + "\n")
else:
    # sanity: does the naive chain reproduce the 3e9 checkpoint at all?
    print("skipping naive (too slow)")
