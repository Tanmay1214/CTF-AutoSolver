#!/usr/bin/env python3
"""Print the full challenge board in id order."""
import ctf

rows = sorted(ctf.challenges(), key=lambda r: r["id"])
for r in rows:
    mark = "SOLVED" if r.get("solved_by_me") else "open  "
    print(f"{r['id']:>3}  {r.get('category',''):<10} {r.get('value',0):>5}  {mark}  {r['name']}")
print(f"count {len(rows)}, solved {sum(1 for r in rows if r.get('solved_by_me'))}")
