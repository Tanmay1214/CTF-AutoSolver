#!/usr/bin/env python3
"""Build the payload from the flags (not by hand), then try key/IV/mode derivations."""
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

S = "".join(FLAGS[i][len("zensectf{"):-1] for i in ORDER)
print("payload len:", len(S))
print("payload sha256:", hashlib.sha256(S.encode()).hexdigest())
assert len(S) == 602, "payload must be 602 bytes"

blob = open("/tmp/chase.enc", "rb").read()


def sha(x):
    return hashlib.sha256(x).digest()


keys = {
    "sha256(S)": sha(S.encode()),
    "sha256(S).hex[:32]": hashlib.sha256(S.encode()).hexdigest()[:32].encode(),
    "S[:32]": S.encode()[:32],
    "S[-32:]": S.encode()[-32:],
    "sha512(S)[:32]": hashlib.sha512(S.encode()).digest()[:32],
    "md5(S)x2": hashlib.md5(S.encode()).digest() * 2,
}
ivs = {
    "file[0:16]": blob[:16],
    "file[-16:]": blob[-16:],
    "S[:16]": S.encode()[:16],
    "S[16:32]": S.encode()[16:32],
    "zero": b"\x00" * 16,
    "sha(S)[:16]": sha(S.encode())[:16],
    "sha(S)[16:32]": sha(S.encode())[16:32],
    "md5(S)": hashlib.md5(S.encode()).digest(),
}


def score(pt):
    try:
        text = pt.decode("utf-8")
        pr = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in text) / max(1, len(text))
        return pr, text
    except UnicodeDecodeError:
        return 0.0, ""


checked = 0
hits = 0
for kname, key in keys.items():
    for klen in (32, 16):
        k = key[:klen]
        for mname in ("CBC", "CFB", "OFB", "CTR"):
            for iname, iv in ivs.items():
                checked += 1
                try:
                    if mname == "CBC":
                        pt = AES.new(k, AES.MODE_CBC, iv).decrypt(blob[16:])
                    elif mname == "CFB":
                        pt = AES.new(k, AES.MODE_CFB, iv).decrypt(blob[16:])
                    elif mname == "OFB":
                        pt = AES.new(k, AES.MODE_OFB, iv).decrypt(blob[16:])
                    else:
                        pt = AES.new(k, AES.MODE_CTR, nonce=iv[:8], initial_value=0).decrypt(blob[16:])
                except Exception:
                    continue
                pr, text = score(pt)
                if pr > 0.85 or b"zensectf{" in pt:
                    hits += 1
                    print(f"*** HIT key={kname}/{klen} mode={mname} iv={iname} pr={pr:.2f}")
                    print(text[:1200])
        try:
            pt = AES.new(key[:klen], AES.MODE_ECB).decrypt(blob[16:])
            pr, text = score(pt)
            if pr > 0.85 or b"zensectf{" in pt:
                hits += 1
                print(f"*** HIT key={kname}/{klen} mode=ECB pr={pr:.2f}")
                print(text[:1200])
        except Exception:
            pass
print("checked", checked, "combos; hits", hits)
