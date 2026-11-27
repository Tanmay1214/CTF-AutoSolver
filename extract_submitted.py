#!/usr/bin/env python3
"""For each challenge id, find the flag most likely submitted (near 'submit <id>' in transcripts)."""
import os
import re

DB = os.path.expanduser(r"~\.local\share\opencode\opencode.db")
blob = open(DB, "rb").read().decode("utf-8", "replace")

FLAG = re.compile(r"zensectf\{[^}\s]{3,90}\}")
ID = re.compile(r"submit\s+(\d{1,2})\s+")


def show(cid):
    """All flags that appear within 200 chars after 'submit <cid>'."""
    out = {}
    for m in ID.finditer(blob):
        if int(m.group(1)) != cid:
            continue
        window = blob[m.end():m.end() + 200]
        for f in FLAG.findall(window):
            out[f] = out.get(f, 0) + 1
    return out


for cid in (2, 13, 15, 20, 21):
    hits = show(cid)
    print(f"--- id {cid} ---")
    if not hits:
        print("   (no submit match)")
    for f, n in sorted(hits.items(), key=lambda kv: -kv[1]):
        print(f"   x{n}  {f}")
