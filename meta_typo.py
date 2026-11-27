#!/usr/bin/env python3
"""Try single-character corrections to each heart, with the organiser-confirmed order."""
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
ORDER = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 17, 9, 11, 13, 5, 14, 6, 15, 12, 10, 18]

LEET = {"0": "o", "o": "0", "1": "li", "l": "1", "i": "1", "3": "e", "e": "3",
        "4": "a", "a": "4", "5": "s", "s": "5", "7": "t", "t": "7",
        "2": "z", "z": "2", "8": "b", "b": "8"}

blob = open("/tmp/chase.enc", "rb").read()
iv, ct = blob[:16], blob[16:]


def heart(f):
    return f[len("zensectf{"):-1]


def test(flags_override=None):
    flags = dict(FLAGS)
    if flags_override:
        flags.update(flags_override)
    payload = "".join(heart(flags[i]) for i in ORDER)
    key = hashlib.sha256(payload.encode()).digest()
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    pad = pt[-1]
    if not (1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad):
        return None
    body = pt[:-pad]
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    pr = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in text) / max(1, len(text))
    return text if pr > 0.85 else None


print("baseline:", "hit" if test() else "no")

n = 0
for cid in ORDER:
    h = heart(FLAGS[cid])
    variants = set()
    for pos, ch in enumerate(h):
        for rep in LEET.get(ch, ""):
            variants.add(h[:pos] + rep + h[pos + 1:])
        # adjacent transposition
        if pos + 1 < len(h):
            variants.add(h[:pos] + h[pos + 1] + h[pos] + h[pos + 2:])
        # deletion
        variants.add(h[:pos] + h[pos + 1:])
    variants.discard(h)
    for v in variants:
        n += 1
        res = test({cid: "zensectf{" + v + "}"})
        if res:
            print(f"\n*** HIT id {cid} variant {v!r}")
            print(res[:2000])
            raise SystemExit(0)
print("tested", n, "single-character variants; no hit")
