#!/usr/bin/env python3
"""Dialect: feed candidate request magics and watch how the parser error changes."""
import socket
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423


def send(payload, wait=3.0):
    try:
        s = socket.create_connection(("bore.pub", PORT), timeout=6)
    except Exception as e:
        return f"CONNECT-FAIL {type(e).__name__}"
    try:
        s.settimeout(wait)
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
        return f"{out!r} closed={closed}"
    finally:
        s.close()


CASES = [
    ("Z! + 8 zeros", b"Z!" + b"\x00" * 8),
    ("Z! + 2 zeros", b"Z!" + b"\x00" * 2),
    ("Z! alone", b"Z!"),
    ("ZV + 8 zeros", b"ZV" + b"\x00" * 8),
    ("V! + 8 zeros", b"V!" + b"\x00" * 8),
    ("Z! + ff + 8 zeros", b"Z!\xff" + b"\x00" * 8),
    ("Z! + 00 00 ff", b"Z!\x00\x00\xff"),
    ("Z! + 00 01 A", b"Z!\x00\x01A"),
    ("Z! + 00 00", b"Z!\x00\x00"),
    ("Z! + 00000000", b"Z!" + b"\x00\x00\x00\x00"),
]

for label, p in CASES:
    print(f"{label:<24} -> {send(p)}")
