#!/usr/bin/env python3
"""Dialect: frame = 'Z!' + len(2 BE) + op(1) + payload(len). Enumerate op with len=0."""
import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423


def recv_for(s, seconds):
    s.settimeout(seconds)
    out = b""
    t0 = time.time()
    while time.time() - t0 < seconds:
        try:
            d = s.recv(4096)
            if not d:
                return out, True
            out += d
            t0 = time.time()
        except socket.timeout:
            break
        except ConnectionResetError:
            return out, True
    return out, False


def connect():
    s = socket.create_connection(("bore.pub", PORT), timeout=8)
    recv_for(s, 1.2)
    return s


s = connect()
hits = []
for op in range(256):
    frame = b"Z!" + b"\x00\x00" + bytes([op])
    try:
        s.sendall(frame)
    except Exception:
        s = connect()
        try:
            s.sendall(frame)
        except Exception:
            continue
    resp, closed = recv_for(s, 0.4)
    if resp and b"BAD_OP" not in resp:
        hits.append((op, resp))
        print(f"op {op:#04x} -> {resp!r}")
    if closed:
        s = connect()

print("\nvalid ops:", [hex(o) for o, _ in hits])
s.close()
