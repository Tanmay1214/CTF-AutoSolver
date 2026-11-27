#!/usr/bin/env python3
"""Add a second Goedel provider (separate key) to the opencode config, idempotently."""
import json, os, shutil, sys

CFG = os.path.expanduser("~/.config/opencode/opencode.jsonc")

with open(CFG, encoding="utf-8") as fh:
    raw = fh.read()
cfg = json.loads(raw)

provs = cfg.setdefault("providers", {})
if "goedel2" in provs:
    print("goedel2 already present; leaving it alone")
else:
    base = provs["goedel"]
    second = json.loads(json.dumps(base))
    second["name"] = "Goedel Machines (2nd key)"
    second["env"] = ["GOEDEL_API_KEY_2"]
    provs["goedel2"] = second

    shutil.copy2(CFG, CFG + ".bak")
    tmp = CFG + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(cfg, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(tmp, CFG)
    print("added provider 'goedel2' (env GOEDEL_API_KEY_2); backup at opencode.jsonc.bak")

print("\nproviders now:", ", ".join(sorted(provs)))
print("goedel2 models:", ", ".join(provs["goedel2"].get("models", {})))
