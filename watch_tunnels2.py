#!/usr/bin/env python3
"""Wait for the current challenge tunnels. Exits 0 as soon as any is reachable."""
import socket
import sys
import time

TARGETS = [("Echo Vault", 40017), ("Dialect-new", 51423), ("Dialect-old", 35382)]
ROUNDS = 40
DELAY = 45


def probe(port):
    s = socket.socket()
    s.settimeout(4)
    try:
        s.connect(("bore.pub", port))
        return True
    except Exception:
        return False
    finally:
        s.close()


for i in range(1, ROUNDS + 1):
    up = [(n, p) for n, p in TARGETS if probe(p)]
    stamp = time.strftime("%H:%M:%S")
    if up:
        print(f"{stamp} ROUND {i}: REACHABLE -> {up}", flush=True)
        sys.exit(0)
    print(f"{stamp} round {i}/{ROUNDS}: down", flush=True)
    time.sleep(DELAY)

print("gave up", flush=True)
sys.exit(1)
