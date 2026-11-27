#!/usr/bin/env python3
"""
The Final Chase (meta, id 27).

key  = SHA-256(heart1 || heart2 || ... || heart23)
enc  = AES-256-CBC, IV = first 16 bytes, PKCS#7 padded
("heart" = the text inside zensectf{...})

Order is not stated beyond "the order you met them, Q1..Q23", so several
plausible orders are tried and the right one is identified by valid PKCS#7
padding AND mostly-printable plaintext (a wrong key passes padding only ~6% of
the time and will not decode to ASCII).
"""
import hashlib
import json
import os
import sys

ENC = os.environ.get("CHASE_ENC", os.path.join("workspace", "meta", "27", "chase.enc"))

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
    14: None,  # The Long Night - pending computation
    15: "zensectf{1_pr0gr4mm3d_th3_c0ur13r_t0_th3_v4ult}",
    17: "zensectf{gr4phql_b4tch3s_br34k_l1m1ts}",
    18: "zensectf{bin4ry_pr0t0_cr3ck3d}",
    19: "zensectf{m3t4d4t4_t3lls_4ll}",
    20: "zensectf{known_plaintext_wins}",     # unconfirmed
    21: "zensectf{bharat_mandapam_18}",
    22: "zensectf{0ld_r3v1s10ns_n3v3r_d13}",
    23: "zensectf{x0r_1s_n0t_3ncrypt10n}",
    24: "zensectf{p1v0t_4cr0ss_pl4tf0rms}",
    25: "zensectf{dns_1s_th3_l34ki3st_p1p3}",
    26: "zensectf{mercure_bangkok_makkasan}",
}

# Official challenge order from the organisers (Q1..Q23). This is authoritative for the
# meta key; the portal `position` field disagrees from #13 onward.
# Two orders were supplied; both are tried, most-recently-confirmed first.
FINAL_ORDER = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 17, 9, 11, 13, 5,
               14, 6, 15, 12, 10, 18]
OFFICIAL_ORDER = [2, 19, 20, 21, 22, 23, 24, 7, 3, 25, 8, 26, 11, 17, 10,
                  9, 15, 5, 12, 18, 6, 13, 14]

# allow the Long Night flag to be injected when the chain finishes
if os.environ.get("CHASE_FLAG_14"):
    FLAGS[14] = os.environ["CHASE_FLAG_14"].strip()

# portal `position` field (0 means unset / added later)
POSITION = {17: 0, 18: 0, 2: 1, 19: 2, 20: 3, 21: 4, 22: 5, 23: 6, 24: 7,
            7: 8, 3: 9, 25: 10, 8: 11, 26: 12, 9: 14, 11: 15, 13: 16,
            5: 17, 14: 18, 6: 19, 15: 20, 12: 21, 10: 22}

# when each flag was accepted (from .ctf/flags.md), for "order you met them"
SOLVED_AT = {23: 1, 6: 2, 10: 3, 17: 4, 9: 5, 11: 6, 12: 7, 5: 8, 18: 9,
             3: 1, 7: 1, 8: 1, 19: 1, 20: 1, 21: 1, 22: 1, 24: 1, 25: 1,
             26: 1, 2: 1, 13: 1, 15: 1, 14: 9}


def heart(flag):
    return flag[len("zensectf{"):-1]


def decode_with(order):
    from Crypto.Cipher import AES
    blob = open(ENC, "rb").read()
    iv, ct = blob[:16], blob[16:]
    key = hashlib.sha256("".join(heart(FLAGS[i]) for i in order).encode()).digest()
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    pad = pt[-1]
    pad_ok = 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad
    body = pt[:-pad] if pad_ok else pt
    try:
        text = body.decode("utf-8")
        printable = sum(32 <= ord(c) < 127 or c in "\n\r\t" for c in text) / max(1, len(text))
        readable = True
    except UnicodeDecodeError:
        text, printable, readable = body.decode("latin-1"), 0.0, False
    return pad_ok, printable, readable, text, key


def candidate_orders():
    ids = sorted(FLAGS)
    o = {}
    o["final-order"] = list(FINAL_ORDER)
    o["order-prev"] = list(OFFICIAL_ORDER)
    o["id-asc"] = ids
    o["id-desc"] = list(reversed(ids))

    base = sorted(ids, key=lambda i: (POSITION.get(i, 99), i))
    o["position-asc(tie id)"] = base
    o["position-asc(tie rev)"] = sorted(ids, key=lambda i: (POSITION.get(i, 99), -i))
    o["position-asc(zeros last)"] = sorted(ids, key=lambda i: (POSITION.get(i, 99) == 0,
                                                              POSITION.get(i, 99), i))
    o["solve-order"] = sorted(ids, key=lambda i: (SOLVED_AT.get(i, 99), i))
    return o


def main():
    if "--selftest" in sys.argv:
        selftest()
        return

    missing = [i for i, f in sorted(FLAGS.items()) if not f]
    if missing:
        print("MISSING flags for ids:", missing)
        sys.exit(1)

    best = None
    for name, order in candidate_orders().items():
        pad_ok, printable, readable, text, key = decode_with(order)
        score = (pad_ok, readable, printable)
        print(f"{name:<28} pad={pad_ok!s:<5} utf8={readable!s:<5} printable={printable:.2f}")
        if pad_ok and readable and printable > 0.9 and (best is None or printable > best[0]):
            best = (printable, name, text, key)

    print()
    if best:
        _, name, text, key = best
        print(f"*** DECRYPTED with order: {name}")
        print(f"key = {key.hex()}")
        print(text)
    else:
        print("no candidate order produced a clean decrypt")


def selftest():
    """Build a synthetic vault with the same layout and check the decoder finds it."""
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad as pkcs7

    flags = {i: f"zensectf{{h{i}}}" for i in FLAGS}
    order = sorted(flags, key=lambda i: POSITION.get(i, 99))
    key = hashlib.sha256("".join(f"h{i}" for i in order).encode()).digest()
    plain = b"lock one: the next key is forged from the FIRST chars. TEST."
    iv = os.urandom(16)
    ct = iv + AES.new(key, AES.MODE_CBC, iv).encrypt(pkcs7(plain, 16))
    open("_selftest.enc", "wb").write(ct)

    ok, printable, readable, text, k = decode_with_order(order, flags, "_selftest.enc")
    print("selftest pad:", ok, "utf8:", readable, "printable:", round(printable, 2))
    print("selftest text:", text[:60])
    os.remove("_selftest.enc")
    assert ok and text == plain.decode(), "SELFTEST FAILED"
    print("SELFTEST PASSED")


def decode_with_order(order, flags, path):
    from Crypto.Cipher import AES
    blob = open(path, "rb").read()
    iv, ct = blob[:16], blob[16:]
    key = hashlib.sha256("".join(heart(flags[i]) for i in order).encode()).digest()
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    pad = pt[-1]
    pad_ok = 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad
    body = pt[:-pad] if pad_ok else pt
    try:
        text = body.decode("utf-8")
        printable = sum(32 <= ord(c) < 127 or c in "\n\r\t" for c in text) / max(1, len(text))
        readable = True
    except UnicodeDecodeError:
        text, printable, readable = body.decode("latin-1"), 0.0, False
    return pad_ok, printable, readable, text, key


if __name__ == "__main__":
    main()
