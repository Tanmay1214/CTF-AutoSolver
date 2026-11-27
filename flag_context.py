#!/usr/bin/env python3
"""Show context around a flag string inside the OpenCode log/db so we can judge it."""
import os
import sys

NEEDLE = sys.argv[1]
ROOTS = [
    os.path.expanduser(r"~\.local\share\opencode"),
]
FILES = []
for root in ROOTS:
    for dirpath, _d, files in os.walk(root):
        for name in files:
            p = os.path.join(dirpath, name)
            try:
                if os.path.getsize(p) < 80 * 1024 * 1024:
                    FILES.append(p)
            except Exception:
                pass

hits = 0
for p in FILES:
    try:
        blob = open(p, "rb").read()
    except Exception:
        continue
    try:
        text = blob.decode("utf-8", "replace")
    except Exception:
        continue
    i = 0
    while True:
        idx = text.find(NEEDLE, i)
        if idx < 0:
            break
        hits += 1
        start = max(0, idx - 400)
        end = min(len(text), idx + 400)
        print("=" * 70)
        print(os.path.basename(p), "offset", idx)
        print(text[start:end].replace("\n", " | "))
        i = idx + 1
        if hits > 12:
            sys.exit(0)
if hits == 0:
    print("no hits")
