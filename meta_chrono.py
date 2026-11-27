#!/usr/bin/env python3
"""Brute everything against a given chronological order of challenge ids."""
import hashlib
import sys

from Crypto.Cipher import AES

order = [int(x) for x in sys.argv[1].split(",")]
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
assert len(order) == 23 and set(order) == set(FLAGS), (len(order), len(set(order)))

blob = open("/tmp/chase.enc", "rb").read()
layouts = {
    "iv0": (blob[:16], blob[16:]),
    "iv0last": (blob[-16:], blob[:-16]),
    "zero": (b"\x00" * 16, blob[16:]),
}
FORMS = {
    "heart": lambda f: f[len("zensectf{"):-1],
    "full": lambda f: f,
    "prefix": lambda f: "zensectf" + f[len("zensectf{"):-1],
    "braces": lambda f: f[len("zensectf"):],
}
DIRS = {"chrono": order, "reverse": order[::-1]}

seps = [bytes([b]).decode("latin-1") for b in range(256)]

checked = 0
hits = 0
for dname, seq in DIRS.items():
    for fname, fn in FORMS.items():
        parts = [fn(FLAGS[i]) for i in seq]
        for sep in seps:
            for payload in (sep.join(parts), sep.join(parts) + sep):
                key = hashlib.sha256(payload.encode("utf-8")).digest()
                for lname, (iv, ct) in layouts.items():
                    checked += 1
                    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
                    pad = pt[-1]
                    if not (1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad):
                        continue
                    body = pt[:-pad]
                    try:
                        text = body.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    pr = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in text) / max(1, len(text))
                    if pr > 0.85:
                        hits += 1
                        print(f"*** HIT dir={dname} form={fname} sep=0x{ord(sep):02x} layout={lname}")
                        print(text[:2000])
                        sys.exit(0)
print("checked", checked, "combinations; hits", hits)
