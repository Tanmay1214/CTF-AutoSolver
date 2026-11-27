#!/usr/bin/env python3
"""
Dialect auto-solver.

Protocol (recovered):
  frame = b"Z!" + len(2 BE) + op(1) + payload
  op 0x01 HELLO (no payload)         -> OK   (required first: "AUTH_FIRST" otherwise)
  op 0x02 PROBE (4-byte payload)     -> 4-byte mask, byte i == 1 iff payload[i] is correct
  op 0x03 SUBMIT (4-byte payload)    -> flag when all four match

The secret appears to be per-connection, so probe and submit on the same socket.
Retries through tunnel outages and submits the flag via ctf.py.
"""
import re
import socket
import subprocess
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423
BANNER = b"ZenseCTF Vault Service"
DEADLINE = time.time() + 80 * 60
LOG = "logs/dialect_auto.log"


def log(msg):
    line = f"{time.strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def read_frame(s, timeout=0.8):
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


def try_solve(s):
    s.sendall(frame(0x01))
    st, msg = read_frame(s, 1.5)
    if msg != b"OK":
        log(f"hello -> {st} {msg!r}")
        if msg != b"OK":
            return None

    secret = bytearray(b"\x00\x00\x00\x00")
    for pos in range(4):
        found = False
        for val in range(256):
            trial = bytearray(secret)
            trial[pos] = val
            s.sendall(frame(0x02, bytes(trial)))
            st, mask = read_frame(s, 0.8)
            if mask is None or len(mask) != 4:
                return None
            if mask[pos] == 1:
                secret[pos] = val
                found = True
                break
        if not found:
            log(f"pos {pos}: no match")
            return None
        log(f"pos {pos} -> {secret[pos]:#04x}  (secret {bytes(secret).hex()})")

    s.sendall(frame(0x03, bytes(secret)))
    st, msg = read_frame(s, 2.0)
    log(f"SUBMIT {bytes(secret).hex()} -> status={st} msg={msg!r}")
    return msg


while time.time() < DEADLINE:
    try:
        s = socket.create_connection(("bore.pub", PORT), timeout=8)
    except Exception as e:
        log(f"connect failed ({type(e).__name__}); retry in 15s")
        time.sleep(15)
        continue

    try:
        banner = b""
        s.settimeout(3)
        t0 = time.time()
        while BANNER not in banner and time.time() - t0 < 3:
            try:
                d = s.recv(4096)
                if not d:
                    break
                banner += d
            except socket.timeout:
                break
        msg = try_solve(s)
        if msg:
            m = re.search(rb"zensectf\{[^}]*\}", msg)
            if m:
                flag = m.group(0).decode()
                log(f"FLAG {flag}")
                r = subprocess.run([sys.executable, "ctf.py", "submit", "18", flag,
                                    "--as", "dialect-auto"],
                                   capture_output=True, text=True, encoding="utf-8",
                                   errors="replace", timeout=120)
                log("submit: " + (r.stdout or "").strip() + " " + (r.stderr or "").strip())
                if "correct" in (r.stdout or ""):
                    sys.exit(0)
            else:
                log(f"submit response had no flag: {msg!r}")
    except Exception as e:
        log(f"session error {type(e).__name__}: {e}")
    finally:
        try:
            s.close()
        except Exception:
            pass

    time.sleep(8)

log("dialect auto-solver deadline reached")
