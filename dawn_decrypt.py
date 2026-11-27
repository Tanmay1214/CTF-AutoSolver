#!/usr/bin/env python3
"""Long Night final: key = SHA-256(decimal b); dawn.enc IV-first AES-256-CBC."""
import hashlib
import re
import sys

RESULT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/m14/b.hex"
ENC = sys.argv[2] if len(sys.argv) > 2 else "/tmp/m14/dawn.enc"

raw = open(RESULT).read().strip()
print("result length:", len(raw))

if re.fullmatch(r"[0-9a-fA-F]+", raw):
    n = int(raw, 16)
    print("parsed as hex, bits:", n.bit_length())
else:
    n = int(re.sub(r"[^0-9]", "", raw))
    print("parsed as decimal, bits:", n.bit_length())

blob = open(ENC, "rb").read()
iv, ct = blob[:16], blob[16:]
print(f"dawn.enc: {len(blob)} bytes (iv 16 + ct {len(ct)})")

forms = [
    ("decimal", str(n)),
    ("hex-lower", format(n, "x")),
    ("hex-upper", format(n, "X")),
    ("raw-bytes", n.to_bytes((n.bit_length() + 7) // 8, "big")),
]

try:
    from Crypto.Cipher import AES
    dec = lambda k: AES.new(k, AES.MODE_CBC, iv).decrypt(ct)
except ImportError:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    def dec(k):
        d = Cipher(algorithms.AES(k), modes.CBC(iv)).decryptor()
        return d.update(ct) + d.finalize()

best = None
for label, payload in forms:
    data = payload.encode() if isinstance(payload, str) else payload
    key = hashlib.sha256(data).digest()
    pt = dec(key)
    pad = pt[-1]
    ok = 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad
    body = pt[:-pad] if ok else pt
    try:
        text = body.decode("utf-8")
        printable = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in text) / max(1, len(text))
    except UnicodeDecodeError:
        text, printable = body.decode("latin-1"), 0.0
    print(f"{label:<10} sha256({label}) pad={ok!s:<5} printable={printable:.2f} {body[:48]!r}")
    if ok and printable > 0.9 and (best is None or printable > best[0]):
        best = (printable, label, body)

print()
if best:
    print("*** SUCCESS via", best[1])
    print(best[2].decode("utf-8", "replace"))
    m = re.search(r"zensectf\{[^}]*\}", best[2].decode("utf-8", "replace"))
    if m:
        print("FLAG", m.group(0))
else:
    print("no variant produced clean plaintext")
