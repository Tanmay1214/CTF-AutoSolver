#!/usr/bin/env python3
"""
Dialect solver (correct scan).

The PROBE oracle returns a per-position equality mask. To cover all 256 values
at every position in only 256 probes, use a Latin square:
    payload_i = [i, i+64, i+128, i+192] (mod 256)
Each position then takes every value exactly once.
"""
import re
import socket
import subprocess
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423
BANNER = b"ZenseCTF Vault Service"


def read_frame(s, timeout=1.5):
    s.settimeout(timeout)
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        i = buf.find(b"Z!")
        if i >= 0:
            seg = buf[i:]
            if len(seg) >= 5:
                ln = int.from_bytes(seg[2:4], "big")
                if len(seg) >= 5 + ln:
                    return seg[4], seg[5:5 + ln]
        try:
            d = s.recv(4096)
            if not d:
                return None, b""
            buf += d
        except socket.timeout:
            break
        except ConnectionResetError:
            return None, b""
    return None, b""


def frame(op, payload=b""):
    return b"Z!" + len(payload).to_bytes(2, "big") + bytes([op]) + payload


def open_vault():
    s = socket.create_connection(("bore.pub", PORT), timeout=6)
    s.settimeout(2.5)
    b = b""
    t0 = time.time()
    while BANNER not in b and time.time() - t0 < 2.5:
        try:
            d = s.recv(4096)
            if not d:
                break
            b += d
        except socket.timeout:
            break
    if BANNER not in b:
        s.close()
        return None
    s.sendall(frame(0x01))
    st, msg = read_frame(s, 2.0)
    if msg != b"OK":
        s.close()
        return None
    return s


for attempt in range(1, 25):
    try:
        s = open_vault()
    except Exception as e:
        print(f"[{attempt}] connect {type(e).__name__}")
        time.sleep(3)
        continue
    if not s:
        print(f"[{attempt}] unhealthy session")
        time.sleep(3)
        continue

    secret = [None, None, None, None]
    t0 = time.time()
    ok = True
    for i in range(256):
        payload = bytes([i % 256, (i + 64) % 256, (i + 128) % 256, (i + 192) % 256])
        mask = None
        for retry in range(3):
            try:
                s.sendall(frame(0x02, payload))
            except Exception:
                ok = False
                break
            st, m = read_frame(s, 1.5)
            if m is not None and len(m) == 4:
                mask = m
                break
        if not ok or mask is None:
            ok = False
            break
        for pos in range(4):
            if mask[pos] == 1 and secret[pos] is None:
                secret[pos] = payload[pos]
        if all(x is not None for x in secret):
            break

    if not ok or any(x is None for x in secret):
        print(f"[{attempt}] incomplete {secret} after {time.time()-t0:.1f}s")
        s.close()
        time.sleep(2)
        continue

    key = bytes(secret)
    print(f"[{attempt}] secret {key.hex()} found in {time.time()-t0:.1f}s")
    try:
        s.sendall(frame(0x03, key))
        st, msg = read_frame(s, 3.0)
        print(f"[{attempt}] SUBMIT -> status={st} msg={msg!r}")
    except Exception as e:
        print(f"[{attempt}] submit error {e}")
        s.close()
        continue
    finally:
        try:
            s.close()
        except Exception:
            pass

    m = re.search(rb"zensectf\{[^}]*\}", msg or b"")
    if m:
        flag = m.group(0).decode()
        print("FLAG", flag)
        r = subprocess.run([sys.executable, "ctf.py", "submit", "18", flag,
                            "--as", "dialect-solve"],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=120)
        print("portal:", (r.stdout or "").strip())
        if "correct" in (r.stdout or ""):
            sys.exit(0)
    time.sleep(2)

print("gave up")
