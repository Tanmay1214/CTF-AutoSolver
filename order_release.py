#!/usr/bin/env python3
"""Order the 23 challenges by earliest solve across ALL teams (event release order)."""
import time

import ctf

IDS = [2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26]
first = {}
for cid in IDS:
    st, d = ctf._req(f"/api/v1/challenges/{cid}/solves")
    rows = (d.get("data") or []) if isinstance(d, dict) else []
    dates = [r.get("date") for r in rows if r.get("date")]
    if dates:
        first[cid] = min(dates)
    else:
        first[cid] = "9999"
    print(f"id {cid:>2}  first blood {first[cid][:19]}  solves {len(rows)}")


def ts(s):
    try:
        return time.mktime(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return 9e18


order = sorted(IDS, key=lambda c: ts(first[c]))
print("\nRELEASE ORDER:", ",".join(str(c) for c in order))
open("release_order.txt", "w", encoding="utf-8").write(",".join(str(c) for c in order))
