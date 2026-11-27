#!/usr/bin/env python3
"""New axes: string encodings and salt/IV trailer layouts."""
import hashlib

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
FINAL = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 17, 9, 11, 13, 5, 14, 6, 15, 12, 10, 18]
PREV = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 11, 17, 10, 9, 15, 5, 12, 18, 6, 13, 14]
SOLVE = [19, 22, 2, 25, 7, 20, 23, 8, 21, 24, 3, 26, 6, 15, 10, 17, 9, 11, 13, 12, 5, 18, 14]
ids = sorted(FLAGS)

h = lambda f: f[len("zensectf{"):-1]
ORDERS = {
    "final": FINAL, "prev": PREV, "solve": SOLVE, "id": ids,
    "sorted-hearts": sorted(ids, key=lambda i: h(FLAGS[i])),
    "by-heart-len": sorted(ids, key=lambda i: (len(h(FLAGS[i])), i)),
}
JOINS = ["", "\r\n", "\n", "+", "_", " ", "|", ","]
ENCS = ["utf-8", "utf-16-le", "utf-16-be", "utf-32-le"]
LAYOUTS = {
    "iv0_ct16": lambda b: (b[:16], b[16:]),
    "iv0_ct16_trimlast": lambda b: (b[:16], b[16:-16]),
    "ivlast_ct16_trimlast": lambda b: (b[-16:], b[16:-16]),
    "saltfirst_ivlast": lambda b: (b[-16:], b[16:-16]),
}
blob = open("/tmp/chase.enc", "rb").read()

checked = 0
best = (0.0, "")
for oname, order in ORDERS.items():
    for join in JOINS:
        s = join.join(h(FLAGS[i]) for i in order)
        for enc in ENCS:
            try:
                data = s.encode(enc)
            except Exception:
                continue
            key = hashlib.sha256(data).digest()
            for lname, fn in LAYOUTS.items():
                iv, ct = fn(blob)
                if len(ct) % 16:
                    continue
                checked += 1
                pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
                body = pt
                pad = pt[-1]
                if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
                    body = pt[:-pad]
                try:
                    text = body.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                pr = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in text) / max(1, len(text))
                if pr > best[0]:
                    best = (pr, f"{oname} join={join!r} enc={enc} layout={lname}")
                if pr > 0.85:
                    print(f"*** HIT {oname} join={join!r} enc={enc} layout={lname}")
                    print(text[:2000])
                    raise SystemExit(0)
print("checked", checked, "combos")
print("best printable:", best)
