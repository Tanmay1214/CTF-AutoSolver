#!/usr/bin/env python3
"""Decrypt lock 1 with hearts joined by CRLF, then identify the binary layer."""
import hashlib
import math
import re
import zipfile
import gzip
import zlib
import bz2
import lzma

from Crypto.Cipher import AES

FLAGS = {
    2: "zensectf{w3lc0m3_t0_c1ph3r_ch4s3}", 3: "zensectf{w1n_th3_r4c3_b3f0r3_th3_l0ck}",
    5: "zensectf{sh1ft1ng_pr3f1x_w0nt_s4v3_3cb}", 6: "zensectf{f1ft33n_r0unds_0f_s3lf_d3crypt1ng_vm}",
    7: "zensectf{th3_d14ry_r3m3mb3rs_3v3ryth1ng}", 8: "zensectf{4r3s_7_h4s_l4nd3d_0n_m4rs}",
    9: "zensectf{tw0_h4lv3s_m4k3_4_wh0l3}", 10: "zensectf{7_g4t3s_th4l4_f0r_4_r34s0n}",
    11: "zensectf{c4n4ry_s4ng_4nd_th3_b0rd3r_f3ll}", 12: "zensectf{r0p3d_1nt0_th3_s1tu4t10n_r00m}",
    13: "zensectf{p33l1ng_z3ns3f15h_0n3_r0und_4t_4_t1m3}", 14: "zensectf{th3_l0ng35t_n1ght_3nd5_4t_d4wn}",
    15: "zensectf{1_pr0gr4mm3d_th3_c0ur13r_t0_th3_v4ult}", 17: "zensectf{gr4phql_b4tch3s_br34k_l1m1ts}",
    18: "zensectf{bin4ry_pr0t0_cr3ck3d}", 19: "zensectf{m3t4d4t4_t3lls_4ll}",
    20: "zensectf{known_plaintext_wins}", 21: "zensectf{bharat_mandapam_18}",
    22: "zensectf{0ld_r3v1s10ns_n3v3r_d13}", 23: "zensectf{x0r_1s_n0t_3ncrypt10n}",
    24: "zensectf{p1v0t_4cr0ss_pl4tf0rms}", 25: "zensectf{dns_1s_th3_l34ki3st_p1p3}",
    26: "zensectf{mercure_bangkok_makkasan}",
}
ORDER = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 17, 9, 11, 13, 5, 14, 6, 15, 12, 10, 18]

payload = "\r\n".join(FLAGS[i][len("zensectf{"):-1] for i in ORDER)
key = hashlib.sha256(payload.encode()).digest()
print("key:", key.hex())

blob = open("/tmp/chase.enc", "rb").read()
iv, ct = blob[:16], blob[16:]
pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
pad = pt[-1]
print("pad byte:", pad, "valid:", 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad)
if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
    pt = pt[:-pad]

print("plaintext len:", len(pt))
print("first 64 hex:", pt[:64].hex())
print("last 32 hex:", pt[-32:].hex())

ent = 0.0
if pt:
    freq = [pt.count(i) / len(pt) for i in range(256)]
    ent = -sum(p * math.log2(p) for p in freq if p)
print("entropy bits/byte:", round(ent, 4))

# magic check
magics = {
    "zip": b"PK\x03\x04", "gzip": b"\x1f\x8b", "bz2": b"BZh",
    "xz": b"\xfd7zXZ", "zlib": b"\x78", "7z": b"7z\xbc\xaf",
    "rar": b"Rar!", "tar": b"ustar", "pdf": b"%PDF", "png": b"\x89PNG",
}
for name, m in magics.items():
    print(f"magic {name}: {pt.startswith(m)} (offset {pt.find(m)})")

# printable runs
runs = re.findall(rb"[ -~]{6,}", pt)
print("printable runs:", len(runs))
for r in runs[:25]:
    print("   ", r[:100])

open("/tmp/meta_lock1.bin", "wb").write(pt)

# try decompression
for name, fn in [("gzip", lambda d: gzip.decompress(d)),
                 ("zlib", lambda d: zlib.decompress(d)),
                 ("zlib-raw", lambda d: zlib.decompress(d, -15)),
                 ("bz2", lambda d: bz2.decompress(d)),
                 ("lzma", lambda d: lzma.decompress(d))]:
    try:
        out = fn(pt)
        print(f"*** {name} decompressed -> {len(out)} bytes")
        print("   head:", out[:120])
        open(f"/tmp/meta_lock1.{name}", "wb").write(out)
    except Exception as e:
        pass

try:
    z = zipfile.ZipFile("/tmp/meta_lock1.bin")
    print("*** ZIP names:", z.namelist())
except Exception as e:
    print("not zip:", e)
