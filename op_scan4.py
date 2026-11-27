#!/usr/bin/env python3
"""Dialect: scan every op with a 4-byte payload to find the AUTH op."""
import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423
BANNER = b"ZenseCTF Vault Service"


def connect():
    s = socket.create_connection(("bore.pub", PORT), timeout=8)
    s.settimeout(3)
    buf = b""
    t0 = time.time()
    while BANNER not in buf and time.time() - t0 < 3:
        try:
            d = s.recv(4096)
            if not d:
                break
            buf += d
        except socket.timeout:
            break
    return s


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


s = connect()
hits = []
for op in range(256):
    try:
        s.sendall(frame(op, b"\x00\x00\x00\x00"))
    except Exception:
        s = connect()
        try:
            s.sendall(frame(op, b"\x00\x00\x00\x00"))
        except Exception:
            continue
    st, msg = read_frame(s, 1.2)
    if st is None:
        s = connect()
        continue
    if msg.startswith(b"BAD_OP"):
        continue
    hits.append((op, st, msg))
    print(f"op {op:#04x} status={st:#04x} msg={msg!r}")
    if msg.startswith(b"AUTH_FIRST"):
        # still interesting: means op exists and length ok
        pass

print("\nhits:", [(hex(o), hex(s2), m.decode(errors='replace')) for o, s2, m in hits])
s.close()
