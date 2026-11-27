FLAGS = {
    2: "zensectf{w3lc0m3_t0_c1ph3r_ch4s3}",
    19: "zensectf{m3t4d4t4_t3lls_4ll}",
    20: "zensectf{known_plaintext_wins}",
    21: "zensectf{bharat_mandapam_18}",
    22: "zensectf{0ld_r3v1s10ns_n3v3r_d13}",
    23: "zensectf{x0r_1s_n0t_3ncrypt10n}",
    24: "zensectf{p1v0t_4cr0ss_pl4tf0rms}",
    7: "zensectf{th3_d14ry_r3m3mb3rs_3v3ryth1ng}",
    3: "zensectf{w1n_th3_r4c3_b3f0r3_th3_l0ck}",
    25: "zensectf{dns_1s_th3_l34ki3st_p1p3}",
    8: "zensectf{4r3s_7_h4s_l4nd3d_0n_m4rs}",
    26: "zensectf{mercure_bangkok_makkasan}",
    17: "zensectf{gr4phql_b4tch3s_br34k_l1m1ts}",
    9: "zensectf{tw0_h4lv3s_m4k3_4_wh0l3}",
    11: "zensectf{c4n4ry_s4ng_4nd_th3_b0rd3r_f3ll}",
    13: "zensectf{p33l1ng_z3ns3f15h_0n3_r0und_4t_4_t1m3}",
    5: "zensectf{sh1ft1ng_pr3f1x_w0nt_s4v3_3cb}",
    14: "zensectf{th3_l0ng35t_n1ght_3nd5_4t_d4wn}",
    6: "zensectf{f1ft33n_r0unds_0f_s3lf_d3crypt1ng_vm}",
    15: "zensectf{1_pr0gr4mm3d_th3_c0ur13r_t0_th3_v4ult}",
    12: "zensectf{r0p3d_1nt0_th3_s1tu4t10n_r00m}",
    10: "zensectf{7_g4t3s_th4l4_f0r_4_r34s0n}",
    18: "zensectf{bin4ry_pr0t0_cr3ck3d}",
}
ORDER = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 17, 9, 11, 13, 5, 14, 6, 15, 12, 10, 18]
NAMES = {
    2: "Welcome to Cipher Chase", 19: "Picture Perfect", 20: "Intercepted",
    21: "Summit Season", 22: "Redacted", 23: "The Vault", 24: "Silver Fern",
    7: "Riddle's Diary", 3: "Synergy Store", 25: "Leaky Pipes", 8: "Ares Run",
    26: "Room With a View", 17: "Volunteer Hub", 9: "Two Halves",
    11: "Border Control", 13: "Zensefish", 5: "Echo Vault",
    14: "The Long Night", 6: "VM Gauntlet", 15: "Vault Courier",
    12: "Situation Room", 10: "Thala for a Reason", 18: "Dialect",
}

for n, cid in enumerate(ORDER, 1):
    print(f"{n:>2}. {NAMES[cid]:<24} {FLAGS[cid]}")

print("\n--- bare list ---")
for cid in ORDER:
    print(FLAGS[cid])
