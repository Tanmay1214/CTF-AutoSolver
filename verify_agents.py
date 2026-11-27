#!/usr/bin/env python3
"""Inspect the 7 CTF agents that OpenCode actually loads."""
import json
import os
import re
import subprocess
import sys

RAW = subprocess.run([os.path.join(os.environ.get("APPDATA", ""), "npm", "opencode.cmd"),
                      "debug", "agents"],
                     capture_output=True, text=True, encoding="utf-8",
                     errors="replace", shell=False).stdout

start = RAW.find("[")
if start < 0:
    print("could not find JSON in `opencode debug agents` output")
    print(RAW[:500])
    sys.exit(1)

agents = json.loads(RAW[start:])
want = ["ctf-web", "ctf-pwn", "ctf-crypto", "ctf-rev",
        "ctf-forensics", "ctf-misc", "ctf-osint"]
by_id = {a["id"]: a for a in agents}

fail = 0
print(f"{'AGENT':<15} {'MODE':<9} {'STEPS':<6} {'SHELL':<8} {'SUBAGENT':<9} DESCRIPTION")
for wid in want:
    a = by_id.get(wid)
    if not a:
        print(f"{wid:<15} MISSING")
        fail += 1
        continue
    perms = a.get("permissions", [])
    shell_deny = any(p.get("action") == "shell" and p.get("effect") == "deny" for p in perms)
    sub_deny = any(p.get("action") == "subagent" and p.get("effect") == "deny" for p in perms)
    shell = "denied" if shell_deny else "allow"
    sub = "denied" if sub_deny else "allow"
    ok = a.get("mode") == "primary" and not shell_deny
    if not ok:
        fail += 1
    print(f"{wid:<15} {a.get('mode',''):<9} {str(a.get('steps','')):<6} {shell:<8} {sub:<9} "
          f"{(a.get('description') or '')[:48]}")

# The Markdown files on disk should match what was loaded
extra = [a["id"] for a in agents if a["id"].startswith("ctf-") and a["id"] not in want]
if extra:
    print("\nunexpected ctf agents:", extra)
    fail += 1

print(f"\n{len(want) - fail}/{len(want)} agents valid")
sys.exit(1 if fail else 0)
