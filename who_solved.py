#!/usr/bin/env python3
"""Which teammate account solved each challenge? The five unverifiable ones should stand out."""
import ctf

rows = []
for page in range(1, 8):
    st, d = ctf._req(f"/api/v1/teams/67/solves?page={page}")
    batch = (d.get("data") or []) if isinstance(d, dict) else []
    if not batch:
        break
    rows.extend(batch)

by_cid = {}
for r in rows:
    cid = r.get("challenge_id")
    user = (r.get("user") or {}).get("name", "?")
    if cid not in by_cid:
        by_cid[cid] = user

NAMES = {
    2: "Welcome", 3: "Synergy", 5: "Echo Vault", 6: "VM Gauntlet", 7: "Riddle",
    8: "Ares Run", 9: "Two Halves", 10: "Thala", 11: "Border", 12: "Situation",
    13: "Zensefish", 14: "Long Night", 15: "Vault Courier", 17: "Volunteer",
    18: "Dialect", 19: "Picture Perfect", 20: "Intercepted", 21: "Summit",
    22: "Redacted", 23: "The Vault", 24: "Silver Fern", 25: "Leaky Pipes",
    26: "Room With a View",
}
UNVERIFIED = {2, 13, 15, 20, 25}

print(f"{'id':>3}  {'challenge':<18} {'solved by':<20} {'flag source'}")
print("-" * 70)
for cid in sorted(NAMES):
    who = by_cid.get(cid, "(missing)")
    src = "PROSE/UNVERIFIED" if cid in UNVERIFIED else "pasted verbatim"
    print(f"{cid:>3}  {NAMES[cid]:<18} {who:<20} {src}")

print("\nusers involved:", sorted({u for u in by_cid.values()}))
