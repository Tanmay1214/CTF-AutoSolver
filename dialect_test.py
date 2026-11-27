#!/usr/bin/env python3
"""Dialect: is the PROBE oracle per-probe random, or dead? Try both ports."""
import os
import random
import socket
import sys
import time

PORTS = [51423, 35382]
BANNER = b"ZenseCTF Vault Service"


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


def open_vault(port):
    s = socket.create_connection(("bore.pub", port), timeout=6)
    s.settimeout(2.5)
    b = b""
    t0 = time.time()
    while BANNER not in b and time.time() - t0 < 2.5:
        try:
            d = s.recv(4096)
            if not d:
                break
            b += d
        except socket.timeout:
            break
    if BANNER not in b:
        s.close()
        return None
    s.sendall(frame(0x01))
    st, msg = read_frame(s, 2.0)
    if msg != b"OK":
        s.close()
        return None
    return s


for port in PORTS:
    print(f"===== port {port} =====")
    try:
        s = open_vault(port)
    except Exception as e:
        print("  connect fail", type(e).__name__)
        continue
    if not s:
        print("  no healthy session")
        continue

    print("  same value 0x41 x5:")
    for i in range(5):
        s.sendall(frame(0x02, b"AAAA"))
        print("   ", read_frame(s, 1.5))

    print("  random probes (200), show any non-zero mask:")
    hits = 0
    for i in range(200):
        p = bytes(random.randrange(256) for _ in range(4))
        s.sendall(frame(0x02, p))
        st, mask = read_frame(s, 1.2)
        if mask and mask != b"\x00\x00\x00\x00":
            hits += 1
            print(f"    HIT payload={p.hex()} mask={mask.hex()} status={st}")
    print("  non-zero masks:", hits)
    s.close()
