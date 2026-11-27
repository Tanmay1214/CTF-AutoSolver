#!/usr/bin/env python3
"""For each solved challenge name, find flag strings that appear near it in the transcript DB."""
import os
import re

DB = os.path.expanduser(r"~\.local\share\opencode\opencode.db")
text = open(DB, "rb").read().decode("utf-8", "replace")
FLAG = re.compile(r"zensectf\{[^}\s\"'<>]{3,90}\}")

NAMES = [
    "Welcome to Cipher Chase",
    "Synergy Store",
    "Riddle's Diary",
    "Ares Run",
    "Picture Perfect",
    "Intercepted",
    "Summit Season",
    "Redacted",
    "The Vault",
    "Silver Fern",
    "Leaky Pipes",
    "Room With a View",
    "VM Gauntlet",
    "Thala for a reason",
    "Volunteer Hub",
    "Vault Courier",
    "Two Halves",
    "Border Control",
    "Situation Room",
    "Zensefish",
]

for name in NAMES:
    counts = {}
    start = 0
    for _ in range(40):
        i = text.find(name, start)
        if i < 0:
            break
        window = text[max(0, i - 300): i + 900]
        for f in FLAG.findall(window):
            counts[f] = counts.get(f, 0) + 1
        start = i + len(name)
    best = sorted(counts.items(), key=lambda kv: -kv[1])[:4]
    print(f"--- {name} ---")
    if not best:
        print("   (none)")
    for f, n in best:
        print(f"   x{n:<3} {f}")
