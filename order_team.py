#!/usr/bin/env python3
"""Rebuild the chronological team-solve order from CTFd and save it."""
import time

import ctf

rows = []
for page in range(1, 8):
    st, d = ctf._req(f"/api/v1/teams/67/solves?page={page}")
    batch = (d.get("data") or []) if isinstance(d, dict) else []
    if not batch:
        break
    rows.extend(batch)

best = {}
for r in rows:
    cid = r.get("challenge_id")
    date = r.get("date") or ""
    if cid is None:
        continue
    # keep earliest solve per challenge
    if cid not in best or date < best[cid]:
        best[cid] = date


def ts(s):
    try:
        return time.mktime(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return 0


order = sorted(best, key=lambda c: ts(best[c]))
print("records:", len(rows), "unique challenges:", len(order))
for c in order:
    print(f"  {best[c][:19]}  id {c}")
open("solve_order.txt", "w", encoding="utf-8").write(",".join(str(c) for c in order))
print("ORDER:", ",".join(str(c) for c in order))
