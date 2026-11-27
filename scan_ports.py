#!/usr/bin/env python3
"""Probe the public CTF host for the challenge service ports."""
import concurrent.futures as cf
import socket

HOST = "113.193.57.14"
PORTS = list(range(10000, 10031)) + [10009, 40015, 40017, 40021, 35382, 10023]


def check(p):
    s = socket.socket()
    s.settimeout(1.5)
    try:
        s.connect((HOST, p))
        banner = b""
        try:
            s.settimeout(1.0)
            banner = s.recv(120)
        except Exception:
            pass
        return p, True, banner
    except Exception:
        return p, False, b""
    finally:
        s.close()


open_ports = []
with cf.ThreadPoolExecutor(max_workers=16) as ex:
    for p, ok, banner in ex.map(check, sorted(set(PORTS))):
        if ok:
            open_ports.append(p)
            print(f"OPEN  {p}  banner={banner[:80]!r}")
print("open:", open_ports)
