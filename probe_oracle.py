#!/usr/bin/env python3
"""Dialect: characterise the PROBE oracle."""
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
print("hello:", read_frame(s, 1.5))

tests = [
    (0x02, b"\x00\x00\x00\x00"),
    (0x02, b"AAAA"),
    (0x02, b"\x00\x00\x00\x01"),
    (0x02, b"\xff\xff\xff\xff"),
    (0x02, b"zense"),
    (0x03, b"\x00\x00\x00\x00"),
    (0x03, b"AAAA"),
    (0x02, b"\x00\x00"),
    (0x02, b"\x00" * 5),
]

for op, payload in tests:
    s.sendall(frame(op, payload))
    st, msg = read_frame(s, 2.0)
    print(f"op={op:#04x} payload={payload!r:<20} -> status={st if st is None else hex(st)} msg={msg!r}")

s.close()
