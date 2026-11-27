#!/usr/bin/env python3
"""Resilient Dialect probe: tolerate resets, try connect-and-speak variants."""
import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423
TRIES = int(sys.argv[2]) if len(sys.argv) > 2 else 6


def attempt(label, payload, wait=2.0):
    try:
        s = socket.create_connection(("bore.pub", PORT), timeout=6)
    except Exception as e:
        return f"{label:<22} CONNECT-FAIL {type(e).__name__}"
    try:
        s.settimeout(wait)
        if payload:
            s.sendall(payload)
        out = b""
        closed = False
        try:
            while True:
                d = s.recv(4096)
                if not d:
                    closed = True
                    break
                out += d
        except socket.timeout:
            pass
        except ConnectionResetError:
            closed = True
        return f"{label:<22} out={out[:120]!r} closed={closed}"
    finally:
        s.close()


for i in range(TRIES):
    print(f"--- try {i} ---")
    for label, p in [("silent", b""), ("one byte A", b"A"),
                     ("newline", b"\n"), ("hello", b"hello\n")]:
        print("  " + attempt(label, p))
    time.sleep(2)
