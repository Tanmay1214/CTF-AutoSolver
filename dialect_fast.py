#!/usr/bin/env python3
"""
Dialect one-shot solver.

Key optimisation: probe [v,v,v,v] for v in 0..255. The mask reports, per position,
whether that byte matches, so four secret bytes fall in 256 probes instead of 1024.
Must complete on a single connection because the secret is per-connection.
"""
import re
import socket
import subprocess
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423
BANNER = b"ZenseCTF Vault Service"


def read_frame(s, timeout=0.35):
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


for attempt in range(1, 30):
    try:
        s = socket.create_connection(("bore.pub", PORT), timeout=6)
    except Exception as e:
        print(f"[{attempt}] connect {type(e).__name__}")
        time.sleep(4)
        continue

    try:
        # consume the banner first, then HELLO (matches the working probe sequence)
        s.settimeout(2.5)
        banner = b""
        t0 = time.time()
        while BANNER not in banner and time.time() - t0 < 2.5:
            try:
                d = s.recv(4096)
                if not d:
                    break
                banner += d
            except socket.timeout:
                break

        s.sendall(frame(0x01))
        st, msg = read_frame(s, 2.0)
        if msg != b"OK":
            print(f"[{attempt}] hello -> {st} {msg!r} banner={banner[:40]!r}")
            s.close()
            time.sleep(2)
            continue

        secret = [None, None, None, None]
        t0 = time.time()
        for v in range(256):
            s.sendall(frame(0x02, bytes([v, v, v, v])))
            st, mask = read_frame(s, 0.5)
            if mask is None or len(mask) != 4:
                st, mask = read_frame(s, 2.0)          # retry slower
            if mask is None or len(mask) != 4:
                break
            for pos in range(4):
                if mask[pos] == 1 and secret[pos] is None:
                    secret[pos] = v
            if all(x is not None for x in secret):
                break
        else:
            pass

        if any(x is None for x in secret):
            print(f"[{attempt}] incomplete {secret} after {time.time()-t0:.1f}s")
            s.close()
            time.sleep(2)
            continue

        key = bytes(secret)
        print(f"[{attempt}] secret {key.hex()} in {time.time()-t0:.1f}s")
        s.sendall(frame(0x03, key))
        st, msg = read_frame(s, 2.0)
        print(f"[{attempt}] SUBMIT status={st} msg={msg!r}")

        m = re.search(rb"zensectf\{[^}]*\}", msg or b"")
        if m:
            flag = m.group(0).decode()
            print("FLAG", flag)
            r = subprocess.run([sys.executable, "ctf.py", "submit", "18", flag,
                                "--as", "dialect-fast"],
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=120)
            print("submit:", (r.stdout or "").strip())
            if "correct" in (r.stdout or ""):
                sys.exit(0)
    except Exception as e:
        print(f"[{attempt}] error {type(e).__name__}: {e}")
    finally:
        try:
            s.close()
        except Exception:
            pass
    time.sleep(2)

print("gave up")
