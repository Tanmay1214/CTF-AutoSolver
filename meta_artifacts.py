#!/usr/bin/env python3
"""Collect flag-like strings from each challenge's workspace, then brute combinations."""
import hashlib
import itertools
import os
import re

from Crypto.Cipher import AES

BASE = {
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
CAT = {2: "misc", 3: "web", 5: "crypto", 6: "reverse", 7: "reverse", 8: "crypto",
       9: "forensics", 10: "web", 11: "pwn", 12: "pwn", 13: "crypto", 14: "misc",
       15: "misc", 17: "web", 18: "misc", 19: "forensics", 20: "crypto",
       21: "osint", 22: "forensics", 23: "reverse", 24: "osint", 25: "forensics", 26: "osint"}
FINAL = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 17, 9, 11, 13, 5, 14, 6, 15, 12, 10, 18]
SOLVE = [19, 22, 2, 25, 7, 20, 23, 8, 21, 24, 3, 26, 6, 15, 10, 17, 9, 11, 13, 12, 5, 18, 14]

PAT = re.compile(r"zensectf\{[^}\s\"'<>]{3,90}\}")


def gather(cid):
    out = {BASE[cid]}
    d = os.path.join("workspace", CAT[cid], str(cid))
    if os.path.isdir(d):
        for root, _dirs, files in os.walk(d):
            for name in files:
                p = os.path.join(root, name)
                try:
                    if os.path.getsize(p) > 20 * 1024 * 1024:
                        continue
                    text = open(p, "rb").read().decode("utf-8", "replace")
                except Exception:
                    continue
                for m in PAT.findall(text):
                    out.add(m)
    return sorted(out)


cands = {cid: gather(cid) for cid in BASE}
for cid in sorted(cands):
    if len(cands[cid]) > 1:
        print(f"id {cid}: {len(cands[cid])} candidates")
        for c in cands[cid]:
            print("    ", c)

# brute only over the ids that have alternates, cap the product
multi = [cid for cid in cands if len(cands[cid]) > 1]
total = 1
for cid in multi:
    total *= len(cands[cid])
print("\nids with alternates:", multi, "combos:", total)
if total > 200000:
    print("too many; aborting")
    raise SystemExit(1)

blob = open("/tmp/chase.enc", "rb").read()
iv, ct = blob[:16], blob[16:]


def heart(f):
    return f[len("zensectf{"):-1]


n = 0
for combo in itertools.product(*[cands[c] for c in multi]):
    flags = dict(BASE)
    for c, v in zip(multi, combo):
        flags[c] = v
    for oname, order in (("final", FINAL), ("solve", SOLVE)):
        for sep in ("", "+", "_"):
            n += 1
            payload = sep.join(heart(flags[i]) for i in order)
            key = hashlib.sha256(payload.encode()).digest()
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
                print(f"\n*** HIT order={oname} sep={sep!r}")
                print("using:", {c: flags[c] for c in multi})
                print(text[:2000])
                raise SystemExit(0)
print("checked", n, "combos; no hit")
