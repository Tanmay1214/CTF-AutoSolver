#!/usr/bin/env python3
"""Wait for the bore.pub challenge tunnels to come back. Exits 0 on the first reachable port."""
import socket
import sys
import time

TARGETS = [("Border Control", 40015), ("Echo Vault", 40017),
           ("Situation Room", 40021), ("Dialect", 35382)]
ROUNDS = 40          # x 45 s ~= 30 min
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
    print(f"{stamp} round {i}/{ROUNDS}: all {len(TARGETS)} tunnels still down", flush=True)
    time.sleep(DELAY)

print("gave up after", ROUNDS, "rounds", flush=True)
sys.exit(1)
