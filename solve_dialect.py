#!/usr/bin/env python3
"""Dialect: recover the 4-byte secret via the PROBE match-mask, then SUBMIT."""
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


class Vault:
    def __init__(self):
        self.s = None
        self.connect()

    def connect(self):
        self.s = socket.create_connection(("bore.pub", PORT), timeout=8)
        self.s.settimeout(3)
        buf = b""
        t0 = time.time()
        while BANNER not in buf and time.time() - t0 < 3:
            try:
                d = self.s.recv(4096)
                if not d:
                    break
                buf += d
            except socket.timeout:
                break
        self.s.sendall(self.frame(0x01))
        read_frame(self.s, 2.0)

    @staticmethod
    def frame(op, payload=b""):
        return b"Z!" + len(payload).to_bytes(2, "big") + bytes([op]) + payload

    def probe(self, payload):
        for _ in range(3):
            try:
                self.s.sendall(self.frame(0x02, payload))
                st, msg = read_frame(self.s, 2.0)
                if st is not None and len(msg) == 4:
                    return msg
            except Exception:
                pass
            try:
                self.connect()
            except Exception:
                time.sleep(1)
        return None

    def submit(self, payload):
        self.s.sendall(self.frame(0x03, payload))
        return read_frame(self.s, 3.0)


v = Vault()
secret = bytearray(b"\x00\x00\x00\x00")

for pos in range(4):
    for val in range(256):
        trial = bytearray(secret)
        trial[pos] = val
        mask = v.probe(bytes(trial))
        if mask is None:
            continue
        if mask[pos] == 1:
            secret[pos] = val
            print(f"pos {pos}: {val:#04x}  secret so far {bytes(secret).hex()}")
            break
    else:
        print(f"pos {pos}: NOT FOUND")

print("secret:", bytes(secret).hex(), repr(bytes(secret)))
mask = v.probe(bytes(secret))
print("verify mask:", mask)
st, msg = v.submit(bytes(secret))
print("SUBMIT status:", hex(st) if st else st, "msg:", msg)
