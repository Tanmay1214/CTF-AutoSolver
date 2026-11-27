#!/usr/bin/env python3
"""Dialect: probe the service and see how it answers."""
import socket
import sys
import time

HOST, PORT = "172.16.203.57", 10023


def drain(s, wait=2.0):
    s.settimeout(wait)
    out = b""
    t0 = time.time()
    while time.time() - t0 < wait:
        try:
            d = s.recv(4096)
            if not d:
                break
            out += d
            t0 = time.time()
        except socket.timeout:
            break
    return out


def show(label, data):
    print(f"--- {label} ---")
    print("repr:", repr(data[:400]))
    print("hex :", data[:200].hex())
    print()


s = socket.socket()
s.settimeout(8)
s.connect((HOST, PORT))
print("connected\n")

show("banner (no input)", drain(s, 3.0))

for label, payload in [
    ("empty line", b"\n"),
    ("hello", b"hello\n"),
    ("?", b"?\n"),
    ("help", b"help\n"),
    ("raw 00 01 02", bytes([0, 1, 2])),
    ("A", b"A"),
]:
    try:
        s.sendall(payload)
    except Exception as e:
        print(f"send failed for {label}: {e}")
        break
    show(f"after {label}", drain(s, 1.5))

s.close()
