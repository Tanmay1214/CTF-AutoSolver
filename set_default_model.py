#!/usr/bin/env python3
"""Set or show the global default model in ~/.config/opencode/opencode.jsonc."""
import json
import os
import shutil
import sys

CFG = os.path.expanduser("~/.config/opencode/opencode.jsonc")

with open(CFG, encoding="utf-8") as fh:
    cfg = json.loads(fh.read())

if len(sys.argv) < 2:
    print("current default model:", cfg.get("model", "(none)"))
    sys.exit(0)

model = sys.argv[1]
old = cfg.get("model")
cfg["model"] = model
shutil.copy2(CFG, CFG + ".bak")
tmp = CFG + ".tmp"
with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(cfg, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
os.replace(tmp, CFG)
print(f"default model: {old} -> {model}")
