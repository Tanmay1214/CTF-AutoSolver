#!/usr/bin/env python3
"""Fetch every solve page, print chronological order ids, write solve_order.txt."""
import time

import ctf

rows = []
page = 1
while page <= 10:
    st, d = ctf._req(f"/api/v1/users/98/solves?page={page}")
    batch = (d.get("data") or []) if isinstance(d, dict) else []
    if not batch:
        break
    rows.extend(batch)
    if len(batch) < 20:
        break
    page += 1

solves = {}
for r in rows:
    cid = r.get("challenge_id")
    date = r.get("date")
    if cid is not None and date and cid not in solves:
        solves[cid] = date


def ts(s):
    try:
        return time.mktime(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return 0


order = sorted(solves, key=lambda c: ts(solves[c]))
print("total records:", len(rows), "unique challenges:", len(order))
for c in order:
    print(f"  {solves[c][:19]}  id {c}")
open("solve_order.txt", "w", encoding="utf-8").write(",".join(str(c) for c in order))
print("wrote solve_order.txt:", ",".join(str(c) for c in order))
