#!/usr/bin/env python3
"""Dialect: brute-force each secret byte using the PROBE oracle after HELLO."""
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
s.sendall(frame(0x01))
print("HELLO:", read_frame(s, 3.0))

secret = bytearray(b"\x00\x00\x00\x00")
for pos in range(4):
    for v in range(256):
        trial = bytearray(secret)
        trial[pos] = v
        s.sendall(frame(0x02, bytes(trial)))
        st, msg = read_frame(s, 1.5)
        if msg and msg != b"\x00\x00\x00\x00":
            print(f"pos {pos} v={v:#04x} ({bytes([v])!r}) -> {st if st is None else hex(st)} {msg!r}")
            if len(msg) == 4:
                # if this is a match mask, keep the byte
                if msg[pos] != 0:
                    secret[pos] = v
                    break
            else:
                secret[pos] = v
                break
    print("  secret so far:", bytes(secret))

print("\nfinal guess:", bytes(secret))
s.sendall(frame(0x03, bytes(secret)))
print("SUBMIT:", read_frame(s, 2.0))
s.close()
