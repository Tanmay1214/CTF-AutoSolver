#!/usr/bin/env python3
"""Dialect: print raw responses for a handful of well-formed frames."""
import socket
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 51423


def recv_for(s, seconds=1.2):
    s.settimeout(0.3)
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
            pass
        except ConnectionResetError:
            return out, True
    return out, False


def one(frame, label):
    try:
        s = socket.create_connection(("bore.pub", PORT), timeout=8)
    except Exception as e:
        print(f"{label:<28} CONNECT-FAIL {type(e).__name__}")
        return
    try:
        recv_for(s, 0.8)          # banner
        s.sendall(frame)
        resp, closed = recv_for(s, 1.5)
        print(f"{label:<28} -> {resp!r} closed={closed}")
    except Exception as e:
        print(f"{label:<28} ERROR {e}")
    finally:
        s.close()


def frame(op, payload=b""):
    return b"Z!" + len(payload).to_bytes(2, "big") + bytes([op]) + payload


CASES = [
    (frame(0x00), "len0 op00"),
    (frame(0x01), "len0 op01"),
    (frame(0x02), "len0 op02"),
    (frame(0x41), "len0 op41 'A'"),
    (frame(0x01, b"A"), "len1 op01 'A'"),
    (frame(0x01, b"flag"), "len4 op01 'flag'"),
    (frame(0x02, b"flag"), "len4 op02 'flag'"),
    (frame(0x00, b"hello"), "len5 op00 'hello'"),
    (frame(0x10, b"hello"), "len5 op10 'hello'"),
    (b"Z!\x00\x00\x00", "canonical len0 op00"),
]

for fr, label in CASES:
    one(fr, label)
