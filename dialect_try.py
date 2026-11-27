#!/usr/bin/env python3
"""Try candidate inputs against the (possible) Dialect service, fresh connection each."""
import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 35381

CANDIDATES = [
    b"hello\n", b"hi\n", b"?\n", b"help\n", b"menu\n", b"start\n",
    b"0\n", b"1\n", b"flag\n", b"get flag\n", b"FLAG\n", b"admin\n",
    b"zen\n", b"vault\n", b"speak\n", b"hello", b"hi", b"?", b"1",
    b"\x00", b"\x00\x00", b"GET / HTTP/1.0\r\n\r\n",
]


def once(payload, wait=2.5):
    s = socket.create_connection(("bore.pub", PORT), timeout=6)
    try:
        s.settimeout(wait)
        s.sendall(payload)
        out = b""
        eof = False
        t0 = time.time()
        while time.time() - t0 < wait:
            try:
                d = s.recv(4096)
                if not d:
                    eof = True
                    break
                out += d
                t0 = time.time()
            except socket.timeout:
                break
        return out, eof
    finally:
        s.close()


for c in CANDIDATES:
    try:
        out, eof = once(c)
        print(f"{c!r:<26} -> {out[:160]!r} eof={eof}")
    except Exception as e:
        print(f"{c!r:<26} -> ERROR {e}")
