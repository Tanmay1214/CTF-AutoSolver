#!/usr/bin/env python3
"""Dialect: inspect raw PROBE masks for a few payload shapes."""
import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423
BANNER = b"ZenseCTF Vault Service"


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


for attempt in range(3):
    try:
        s = socket.create_connection(("bore.pub", PORT), timeout=6)
    except Exception as e:
        print("connect", type(e).__name__)
        time.sleep(2)
        continue
    s.settimeout(2.5)
    banner = b""
    t0 = time.time()
    while BANNER not in banner and time.time() - t0 < 2.5:
        try:
            d = s.recv(4096)
            if not d:
                break
            banner += d
        except socket.timeout:
            break
    print(f"--- attempt {attempt} banner={banner[:30]!r}")
    if not banner:
        s.close()
        continue
    s.sendall(frame(0x01))
    print("  hello:", read_frame(s, 2.0))
    for payload in [b"\x00\x00\x00\x00", b"\x01\x02\x03\x04", b"AAAA",
                    b"\xcc\xcc\xcc\xcc", b"\xff\xff\xff\xff", b"\x00\x00\x00\x00"]:
        s.sendall(frame(0x02, payload))
        print(f"  probe {payload.hex():<8} ->", read_frame(s, 2.0))
    s.close()
    break
