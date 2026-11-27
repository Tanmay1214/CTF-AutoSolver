#!/usr/bin/env python3
"""Final sweep: separator/trailing variants x IV layout x plausible orders."""
import hashlib

from Crypto.Cipher import AES

ENC = "/tmp/chase.enc"

FLAGS = {
    2:  "zensectf{w3lc0m3_t0_c1ph3r_ch4s3}",
    3:  "zensectf{w1n_th3_r4c3_b3f0r3_th3_l0ck}",
    5:  "zensectf{sh1ft1ng_pr3f1x_w0nt_s4v3_3cb}",
    6:  "zensectf{f1ft33n_r0unds_0f_s3lf_d3crypt1ng_vm}",
    7:  "zensectf{th3_d14ry_r3m3mb3rs_3v3ryth1ng}",
    8:  "zensectf{4r3s_7_h4s_l4nd3d_0n_m4rs}",
    9:  "zensectf{tw0_h4lv3s_m4k3_4_wh0l3}",
    10: "zensectf{7_g4t3s_th4l4_f0r_4_r34s0n}",
    11: "zensectf{c4n4ry_s4ng_4nd_th3_b0rd3r_f3ll}",
    12: "zensectf{r0p3d_1nt0_th3_s1tu4t10n_r00m}",
    13: "zensectf{p33l1ng_z3ns3f15h_0n3_r0und_4t_4_t1m3}",
    14: "zensectf{th3_l0ng35t_n1ght_3nd5_4t_d4wn}",
    15: "zensectf{1_pr0gr4mm3d_th3_c0ur13r_t0_th3_v4ult}",
    17: "zensectf{gr4phql_b4tch3s_br34k_l1m1ts}",
    18: "zensectf{bin4ry_pr0t0_cr3ck3d}",
    19: "zensectf{m3t4d4t4_t3lls_4ll}",
    20: "zensectf{known_plaintext_wins}",
    21: "zensectf{bharat_mandapam_18}",
    22: "zensectf{0ld_r3v1s10ns_n3v3r_d13}",
    23: "zensectf{x0r_1s_n0t_3ncrypt10n}",
    24: "zensectf{p1v0t_4cr0ss_pl4tf0rms}",
    25: "zensectf{dns_1s_th3_l34ki3st_p1p3}",
    26: "zensectf{mercure_bangkok_makkasan}",
}
FINAL = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 17, 9, 11, 13, 5, 14, 6, 15, 12, 10, 18]
PREV = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 11, 17, 10, 9, 15, 5, 12, 18, 6, 13, 14]
ids = sorted(FLAGS)
ORDERS = {"final": FINAL, "prev": PREV, "id": ids, "final-rev": FINAL[::-1], "prev-rev": PREV[::-1]}


def heart(f):
    return f[len("zensectf{"):-1]


blob = open(ENC, "rb").read()

layouts = {
    "iv-first": (blob[:16], blob[16:]),
    "iv-last": (blob[-16:], blob[:-16]),
    "iv-zero": (b"\x00" * 16, blob[16:]),
    "iv-first-ct-from0": (blob[:16], blob),
}

seps = ["", "\n", "\r\n", "|", " ", "\x00", ",", "_"]

checked = 0
for oname, order in ORDERS.items():
    hearts = [heart(FLAGS[i]) for i in order]
    for sep in seps:
        joined = sep.join(hearts)
        variants = {
            f"sep{sep!r}": joined,
            f"sep{sep!r}+trail": joined + sep,
            f"lead+{sep!r}": sep + joined,
        }
        for vname, payload in variants.items():
            key = hashlib.sha256(payload.encode()).digest()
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
                    print(f"*** HIT order={oname} {vname} layout={lname} printable={pr:.2f}")
                    print(text[:2000])
                    raise SystemExit(0)

print("no hit across", checked, "combinations")
