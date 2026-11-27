#!/usr/bin/env python3
"""Recover every flag string from recorded artefacts (agent transcripts, logs, workspace)."""
import os
import re

ROOTS = [
    os.path.expanduser(r"~\.local\share\opencode"),
    os.path.expanduser(r"~\Documents\IIIT CTF\logs"),
    os.path.expanduser(r"~\Documents\IIIT CTF\workspace"),
    os.path.expanduser(r"~\Documents\IIIT CTF\.ctf"),
]
PAT = re.compile(r"zensectf\{[^}\r\n]{3,90}\}")

found = {}
for root in ROOTS:
    if not os.path.isdir(root):
        continue
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = os.path.join(dirpath, name)
            try:
                if os.path.getsize(p) > 60 * 1024 * 1024:
                    continue
                with open(p, "rb") as fh:
                    blob = fh.read()
            except Exception:
                continue
            try:
                text = blob.decode("utf-8", "replace")
            except Exception:
                continue
            for m in PAT.findall(text):
                found.setdefault(m, set()).add(p)

print(f"{len(found)} unique flags found\n")
for f in sorted(found):
    src = sorted(found[f])[0]
    print(f"{f}\n    from {src}")
