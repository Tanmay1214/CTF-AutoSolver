#!/usr/bin/env python3
"""Probe a candidate Dialect endpoint."""
import socket
import sys
import time

HOST, PORT = "bore.pub", int(sys.argv[1]) if len(sys.argv) > 1 else 35381


def drain(s, wait=2.0):
    s.settimeout(wait)
    out = b""
    t0 = time.time()
    while time.time() - t0 < wait:
        try:
            d = s.recv(4096)
            if not d:
                return out, True
            out += d
            t0 = time.time()
        except socket.timeout:
            break
    return out, False


s = socket.create_connection((HOST, PORT), timeout=8)
print(f"connected to {HOST}:{PORT}")
o, eof = drain(s, 3.0)
print("banner:", repr(o[:300]), "eof=", eof)

for label, payload in [("newline", b"\n"), ("hello", b"hello\n"), ("?", b"?\n"),
                       ("help", b"help\n"), ("0", b"0\n"), ("A", b"A\n")]:
    try:
        s.sendall(payload)
    except Exception as e:
        print(f"{label}: send failed {e}")
        break
    o, eof = drain(s, 1.5)
    print(f"{label:>8}: {repr(o[:200])} eof={eof}")
    if eof:
        break
s.close()
