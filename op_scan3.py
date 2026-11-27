#!/usr/bin/env python3
"""Dialect: enumerate valid ops by parsing response frames properly."""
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


def read_frame(s, timeout=2.0):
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
                    return seg[4], seg[5:5 + ln], True
        try:
            d = s.recv(4096)
            if not d:
                return None, b"", False
            buf += d
        except socket.timeout:
            break
        except ConnectionResetError:
            return None, b"", False
    return None, b"", False


def frame(op, payload=b""):
    return b"Z!" + len(payload).to_bytes(2, "big") + bytes([op]) + payload


s = connect()
valid = []
for op in range(256):
    try:
        s.sendall(frame(op))
    except Exception:
        s = connect()
        try:
            s.sendall(frame(op))
        except Exception:
            continue
    status, msg, ok = read_frame(s, 1.5)
    if not ok:
        s = connect()
        continue
    if msg.startswith(b"BAD_OP"):
        continue
    valid.append((op, status, msg))
    print(f"op {op:#04x}  status={status:#04x}  msg={msg!r}")
    if msg.startswith((b"HELLO", b"AUTH")):
        continue

print("\nvalid ops:", [(hex(o), hex(st), m.decode(errors='replace')) for o, st, m in valid])
s.close()
