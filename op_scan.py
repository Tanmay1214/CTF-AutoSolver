#!/usr/bin/env python3
"""Dialect: enumerate the op byte. Frame = 'Z!' + op + len(2 BE) + payload."""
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


s = socket.create_connection(("bore.pub", PORT), timeout=8)
banner, _ = recv_for(s, 1.5)
print("banner:", banner)

found = []
for op in range(0, 256):
    frame = b"Z!" + bytes([op]) + b"\x00\x00"
    try:
        s.sendall(frame)
    except Exception as e:
        print(f"op {op:#04x} send fail {e}")
        s = socket.create_connection(("bore.pub", PORT), timeout=8)
        recv_for(s, 1.0)
        continue
    resp, closed = recv_for(s, 0.35)
    if not resp:
        continue
    text = resp
    if b"BAD_OP" in text:
        # expected for invalid ops; only report unexpected
        continue
    found.append((op, text))
    print(f"op {op:#04x} -> {text!r} closed={closed}")
    if closed:
        s = socket.create_connection(("bore.pub", PORT), timeout=8)
        recv_for(s, 1.0)

print("\nnon-BAD_OP ops:", [hex(o) for o, _ in found])
s.close()
