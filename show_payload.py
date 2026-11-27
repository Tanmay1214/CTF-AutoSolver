#!/usr/bin/env python3
"""Emit the exact concatenation used for the meta key, in the organiser order."""
import hashlib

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

ORDER = [
    (1, "Welcome to Cipher Chase", 2),
    (2, "Picture Perfect", 19),
    (3, "Intercepted", 20),
    (4, "Summit Season", 21),
    (5, "Redacted", 22),
    (6, "The Vault", 23),
    (7, "Silver Fern", 24),
    (8, "Riddle's Diary", 7),
    (9, "Synergy Store", 3),
    (10, "Leaky Pipes", 25),
    (11, "Ares Run", 8),
    (12, "Room With a View", 26),
    (13, "Volunteer Hub", 17),
    (14, "Two Halves", 9),
    (15, "Border Control", 11),
    (16, "Zensefish", 13),
    (17, "Echo Vault", 5),
    (18, "The Long Night", 14),
    (19, "VM Gauntlet", 6),
    (20, "Vault Courier", 15),
    (21, "Situation Room", 12),
    (22, "Thala for a Reason", 10),
    (23, "Dialect", 18),
]


def heart(f):
    return f[len("zensectf{"):-1]


print("Q   id  challenge                 heart")
print("-" * 100)
for q, name, cid in ORDER:
    print(f"{q:>2}  {cid:>2}  {name:<24} {heart(FLAGS[cid])}")

payload = "".join(heart(FLAGS[cid]) for _, _, cid in ORDER)
print("\n=== CONCATENATED STRING (heart1+...+heart23) ===")
print(payload)
print()
print("length:", len(payload), "bytes")
print("sha256:", hashlib.sha256(payload.encode()).hexdigest())

open("meta_payload.txt", "w", encoding="utf-8").write(payload)
print("written to meta_payload.txt")
