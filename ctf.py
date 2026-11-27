#!/usr/bin/env python3
"""
ctf.py - shared CTFd toolkit for parallel OpenCode CTF agents.

Design goals:
  * one shared source of truth for the session cookie, claims, attempt counts, flags
  * atomic per-challenge claims so N agents never duplicate work
  * a GLOBAL submit throttle so N agents never trip CTFd's rate limit
  * every submission logged, with a hard per-challenge attempt cap

Works on Windows (PowerShell) and Linux. Stdlib only.

Usage:
  python ctf.py list [--category web] [--all]
  python ctf.py show <id>
  python ctf.py pull <id> [--dest DIR]
  python ctf.py claim <id> [--as NAME]
  python ctf.py release <id>
  python ctf.py submit <id> <flag> [--as NAME]
  python ctf.py status
  python ctf.py doctor
  python ctf.py flags
  python ctf.py heartbeat <id> <note>

Env:
  CTF_URL       default https://ctf.iiitb.ac.in
  CTF_SESSION   session cookie value (else .ctf/session.txt)
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Force UTF-8 on stdout/stderr: Windows defaults to cp1252 and mangles challenge text,
# which agents would then read as corrupted.
for _s in ("stdout", "stderr"):
    _f = getattr(sys, _s, None)
    if hasattr(_f, "reconfigure"):
        try:
            _f.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

BASE = os.environ.get("CTF_URL", "").rstrip("/")
ROOT = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(ROOT, ".ctf")
CLAIMS = os.path.join(STATE, "claims")
LOGS = os.path.join(STATE, "logs")
FLAGS = os.path.join(STATE, "flags.md")

# ---- policy knobs -----------------------------------------------------------
MAX_ATTEMPTS_PER_CHALLENGE = int(os.environ.get("CTF_MAX_ATTEMPTS", "6"))   # hard cap; wrong-flag spam gets teams banned
MIN_SECONDS_BETWEEN_SUBMITS = float(os.environ.get("CTF_SUBMIT_INTERVAL", "7.0"))  # global; stays under CTFd's 10/min
CLAIM_TTL_SECONDS = 45 * 60
FLAG_RE = re.compile(r"^[A-Za-z0-9_]+\{[^}\s]{1,200}\}$")

# The portal's category strings do not always match our agent names. It calls the
# reversing category "reverse", not "rev" -- which silently made `list --category rev`
# return nothing. Normalise both sides before comparing.
_CANON = {
    "rev": "reverse", "reversing": "reverse", "re": "reverse", "reverse": "reverse",
    "pwn": "pwn", "binary": "pwn", "binexp": "pwn", "binary-exploitation": "pwn",
    "web": "web", "websec": "web", "web-exploitation": "web",
    "crypto": "crypto", "cryptography": "crypto",
    "forensics": "forensics", "forensic": "forensics", "dfir": "forensics",
    "misc": "misc", "miscellaneous": "misc",
    "osint": "osint", "geolocation": "osint",
}


def canonical_category(cat):
    c = (cat or "").strip().lower()
    return _CANON.get(c, c)


def category_matches(query, actual):
    """True when the agent's category name and the portal's name mean the same thing."""
    return canonical_category(query) == canonical_category(actual)


def _ensure_dirs():
    for d in (STATE, CLAIMS, LOGS):
        os.makedirs(d, exist_ok=True)


def _session():
    s = os.environ.get("CTF_SESSION", "").strip()
    if s:
        return s
    p = os.path.join(STATE, "session.txt")
    if os.path.exists(p):
        return open(p, encoding="utf-8").read().strip()
    sys.exit("ERROR: no session cookie. Put it in .ctf/session.txt or set CTF_SESSION.")


def _req(path, method="GET", body=None, headers=None, raw=False):
    if not path.startswith("http") and not BASE:
        sys.exit("ERROR: set CTF_URL, e.g.  $env:CTF_URL='https://ctf.example.com'  "
                 "(or export CTF_URL=... on Linux/macOS)")
    url = path if path.startswith("http") else BASE + path
    data = None
    h = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/124.0",
        "Cookie": "session=" + _session(),
        "Accept": "application/json",
    }
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = body
        else:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=45) as r:
            payload = r.read()
            return r.status, (payload if raw else _maybe_json(payload))
    except urllib.error.HTTPError as e:
        payload = e.read()
        return e.code, (payload if raw else _maybe_json(payload))


def _maybe_json(b):
    try:
        return json.loads(b.decode("utf-8"))
    except Exception:
        return b.decode("utf-8", "replace")


def _nonce():
    """CTFd needs a CSRF nonce for POSTs; scrape and cache it."""
    p = os.path.join(STATE, "nonce.txt")
    if os.path.exists(p):
        c = open(p, encoding="utf-8").read().strip()
        if c:
            return c
    st, html = _req("/challenges", raw=True)
    if isinstance(html, bytes):
        html = html.decode("utf-8", "replace")
    m = re.search(r"csrfNonce['\"]?\s*[:=]\s*['\"]?([a-f0-9]{20,})", html or "")
    if not m:
        sys.exit("ERROR: could not scrape CSRF nonce from /challenges")
    open(p, "w", encoding="utf-8").write(m.group(1))
    return m.group(1)


# ---- portal views ----------------------------------------------------------
def challenges():
    st, d = _req("/api/v1/challenges")
    if st != 200 or not isinstance(d, dict):
        sys.exit(f"ERROR listing challenges (HTTP {st}): {str(d)[:300]}")
    return d.get("data", [])


def challenge(cid):
    st, d = _req(f"/api/v1/challenges/{cid}")
    if st != 200 or not isinstance(d, dict):
        sys.exit(f"ERROR challenge {cid} (HTTP {st})")
    return d.get("data", d)


def cmd_list(a):
    rows = challenges()
    if a.category:
        rows = [r for r in rows if category_matches(a.category, r.get("category"))]
    if not a.all:
        rows = [r for r in rows if not r.get("solved_by_me")]
    rows.sort(key=lambda r: (-(r.get("value") or 0), r.get("id")))
    if a.json:
        print(json.dumps(rows, indent=2))
        return
    if not rows:
        print("(nothing) ")
        return
    print(f"{'ID':>4}  {'CATEGORY':<11} {'PTS':>4} {'SOLVES':>6}  {'CLAIM':<10} NAME")
    for r in rows:
        c = _claim_owner(r.get("id"))
        print(f"{r.get('id'):>4}  {r.get('category',''):<11} {r.get('value',0):>4} "
              f"{r.get('solves',0):>6}  {c:<10} {r.get('name')}")


def cmd_show(a):
    c = challenge(a.id)
    print(f"# {c.get('name')}  [{c.get('category')}]  {c.get('value')} pts  "
          f"solves={c.get('solves')}  solved_by_me={c.get('solved_by_me')}")
    desc = c.get("description") or ""
    desc = re.sub(r"<br\s*/?>", "\n", desc)
    desc = re.sub(r"</p>", "\n", desc)
    desc = re.sub(r"<[^>]+>", "", desc)
    import html as _h
    print(_h.unescape(desc).strip())
    files = c.get("files") or []
    if files:
        print("\nFILES:")
        for f in files:
            print("  ", f)
    ci = c.get("connection_info")
    if ci:
        print(f"\nCONNECTION: {ci}")
    print()


# ---- claims ----------------------------------------------------------------
def _claim_path(cid):
    return os.path.join(CLAIMS, f"{cid}.json")


def _claim_owner(cid):
    p = _claim_path(cid)
    if not os.path.exists(p):
        return "-"
    try:
        d = json.load(open(p))
    except Exception:
        return "-"
    if time.time() - d.get("ts", 0) > CLAIM_TTL_SECONDS:
        return "(stale)"
    return str(d.get("by", "?"))[:10]


def cmd_claim(a):
    _ensure_dirs()
    p = _claim_path(a.id)
    if os.path.exists(p):
        try:
            d = json.load(open(p))
        except Exception:
            d = {"ts": 0}
        if time.time() - d.get("ts", 0) <= CLAIM_TTL_SECONDS and d.get("by") != a.as_name:
            print(f"BUSY {a.id} claimed by {d.get('by')} "
                  f"({int(time.time()-d.get('ts',0))}s ago)")
            return 1
    json.dump({"by": a.as_name, "ts": time.time()}, open(p, "w"))
    print(f"CLAIMED {a.id} by {a.as_name}")
    return 0


def cmd_release(a):
    p = _claim_path(a.id)
    if os.path.exists(p):
        os.remove(p)
    print(f"RELEASED {a.id}")
    return 0


# ---- pull attachments ------------------------------------------------------
def cmd_pull(a):
    c = challenge(a.id)
    cat = (c.get("category") or "misc").lower()
    dest = a.dest or os.path.join(ROOT, "workspace", cat, str(a.id))
    os.makedirs(dest, exist_ok=True)
    files = c.get("files") or []
    if not files:
        print(f"NOFILES {a.id} -> {dest}")
        return 0
    for f in files:
        url = f if f.startswith("http") else BASE + f
        name = urllib.parse.unquote(url.split("?")[0].rstrip("/").split("/")[-1]) or f"file{a.id}"
        name = re.sub(r"[^A-Za-z0-9._-]", "_", name) or f"file{a.id}"
        out = os.path.join(dest, name)
        st, blob = _req(url, raw=True)
        if st != 200 or not isinstance(blob, (bytes, bytearray)):
            print(f"  FAIL {name} HTTP {st}")
            continue
        open(out, "wb").write(blob)
        print(f"  OK   {name} ({len(blob)} bytes)")
    print(f"DIR {dest}")
    return 0


# ---- submit ----------------------------------------------------------------
def _attempts_path():
    return os.path.join(STATE, "attempts.json")


def _attempts():
    p = _attempts_path()
    if not os.path.exists(p):
        return {}
    try:
        return json.load(open(p))
    except Exception:
        return {}


def _save_attempts(d):
    tmp = _attempts_path() + ".tmp"
    json.dump(d, open(tmp, "w"), indent=2)
    os.replace(tmp, _attempts_path())


def _throttle():
    """Global token bucket shared by every agent process."""
    _ensure_dirs()
    gate = os.path.join(STATE, "submit.gate")
    lock = gate + ".lock"
    while True:
        now = time.time()
        last = 0.0
        if os.path.exists(gate):
            try:
                last = float(open(gate).read().strip() or 0)
            except Exception:
                last = 0.0
        wait = MIN_SECONDS_BETWEEN_SUBMITS - (now - last)
        if wait <= 0:
            try:
                # exclusive create acts as a simple cross-process lock
                fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                try:
                    open(gate, "w").write(str(now))
                finally:
                    os.close(fd)
                    os.remove(lock)
                return
            except FileExistsError:
                # A crashed agent can leave the lock behind. Without this, every
                # later submit spins forever and the team stops submitting entirely.
                try:
                    if time.time() - os.path.getmtime(lock) > 60:
                        os.remove(lock)
                        continue
                except OSError:
                    pass
                time.sleep(0.15)
                continue
        time.sleep(min(wait, 1.0))


def cmd_submit(a):
    flag = a.flag.strip()
    if not FLAG_RE.match(flag):
        print(f"REJECT malformed flag (expected prefix{{...}}): {flag}")
        return 2
    att = _attempts()
    key = str(a.id)
    rec = att.setdefault(key, {"tried": [], "correct": False, "count": 0})
    if rec.get("correct"):
        print(f"ALREADY_SOLVED {a.id}")
        return 0
    if rec.get("count", 0) >= MAX_ATTEMPTS_PER_CHALLENGE:
        print(f"CAP_REACHED {a.id} ({rec['count']}/{MAX_ATTEMPTS_PER_CHALLENGE}) "
              f"- stop guessing, this needs a real solve")
        return 3
    if flag in rec.get("tried", []):
        print(f"DUPLICATE {a.id} - already tried this exact flag, not resubmitting")
        return 4

    _throttle()
    st, d = _req("/api/v1/challenges/attempt", method="POST",
                 body={"challenge_id": int(a.id), "submission": flag},
                 headers={"CSRF-Token": _nonce()})
    if st == 403:
        # nonce may have rotated
        try:
            os.remove(os.path.join(STATE, "nonce.txt"))
        except OSError:
            pass
        _throttle()
        st, d = _req("/api/v1/challenges/attempt", method="POST",
                     body={"challenge_id": int(a.id), "submission": flag},
                     headers={"CSRF-Token": _nonce()})

    rec["count"] = rec.get("count", 0) + 1
    rec.setdefault("tried", []).append(flag)
    status = ""
    if isinstance(d, dict):
        status = (d.get("data") or {}).get("status", "")
    if status in ("correct", "already_solved"):
        rec["correct"] = True
    _save_attempts(att)

    print(f"{status or 'unknown'}  {a.id}  {flag}  (attempt {rec['count']}/{MAX_ATTEMPTS_PER_CHALLENGE})")
    if status in ("correct", "already_solved"):
        _append_flag(a.id, flag, a.as_name)
        return 0
    return 1


def _append_flag(cid, flag, by):
    try:
        c = challenge(cid)
        name, cat = c.get("name"), c.get("category")
    except SystemExit:
        name, cat = "?", "?"
    line = f"- `{flag}` — **{name}** ({cat}, id {cid}) via {by} @ {time.strftime('%H:%M:%S')}\n"
    with open(FLAGS, "a", encoding="utf-8") as fh:
        fh.write(line)
    with open(os.path.join(LOGS, "wins.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"id": cid, "flag": flag, "by": by, "ts": time.time()}) + "\n")


def cmd_heartbeat(a):
    _ensure_dirs()
    with open(os.path.join(LOGS, f"{a.as_name}.log"), "a", encoding="utf-8") as fh:
        fh.write(f"{time.strftime('%H:%M:%S')} [{a.id}] {a.note}\n")
    print("ok")


# ---- status ----------------------------------------------------------------
def cmd_status(a):
    st, me = _req("/api/v1/users/me")
    me = (me or {}).get("data", {}) if isinstance(me, dict) else {}
    rows = challenges()
    solved = sum(1 for r in rows if r.get("solved_by_me"))
    print(f"user={me.get('name')} score={me.get('score')} solved={solved}/{len(rows)}")
    att = _attempts()
    if att:
        print("\nattempts:")
        for k, v in sorted(att.items(), key=lambda kv: int(kv[0])):
            print(f"  id {k:>3} correct={v.get('correct')} count={v.get('count')}")
    live = [f for f in os.listdir(CLAIMS)] if os.path.isdir(CLAIMS) else []
    if live:
        print("\nactive claims:")
        for f in sorted(live):
            cid = f.replace(".json", "")
            print(f"  id {cid:>3} by {_claim_owner(cid)}")


def cmd_sync(a):
    """Pre-fetch every unsolved challenge once, and write a manifest for the agents."""
    _ensure_dirs()
    rows = challenges()
    todo = [r for r in rows if not r.get("solved_by_me")]
    if a.category:
        todo = [r for r in todo if category_matches(a.category, r.get("category"))]
    todo.sort(key=lambda r: (r.get("category") or "", -(r.get("value") or 0)))
    man = ["# Wave manifest", "", f"synced {time.strftime('%Y-%m-%d %H:%M:%S')}", ""]
    for r in todo:
        cid = r.get("id")
        cat = (r.get("category") or "misc").lower()
        dest = os.path.join(ROOT, "workspace", cat, str(cid))
        ns = argparse.Namespace(id=cid, dest=dest)
        print(f"--- {cid} [{cat}] {r.get('name')} ({r.get('value')} pts)")
        try:
            cmd_pull(ns)
        except SystemExit:
            print("  pull failed")
        man.append(f"- **{cid}** `{cat}` {r.get('name')} ({r.get('value')} pts) -> `workspace/{cat}/{cid}`")
    open(os.path.join(ROOT, "workspace", "MANIFEST.md"), "w", encoding="utf-8").write("\n".join(man) + "\n")
    print(f"\n{len(todo)} unsolved challenge(s) synced. Manifest: workspace/MANIFEST.md")


def cmd_doctor(a):
    """Pre-flight: is every portal category actually owned by an agent?"""
    agents = {"web", "pwn", "crypto", "reverse", "forensics", "misc", "osint"}
    covered = {canonical_category(x) for x in agents}
    rc = 0

    st, me = _req("/api/v1/users/me")
    me = (me or {}).get("data", {}) if isinstance(me, dict) else {}
    print(f"session: user={me.get('name')} score={me.get('score')}  (HTTP {st})")
    if st != 200:
        print("  FAIL session is not valid - re-copy the cookie into .ctf/session.txt")
        rc = 1

    try:
        _nonce()
        print("csrf  : nonce OK")
    except SystemExit as e:
        print(f"csrf  : FAIL {e}")
        rc = 1

    if os.path.exists(os.path.join(STATE, "goedel2.key")):
        print("key2  : present")
    else:
        print("key2  : missing (all agents will use the primary key)")

    print(f"submit: cap={MAX_ATTEMPTS_PER_CHALLENGE} attempts/challenge, "
          f"interval={MIN_SECONDS_BETWEEN_SUBMITS}s")

    rows = challenges()
    cats = {}
    for r in rows:
        cats.setdefault(r.get("category") or "?", []).append(r)

    print("\nportal categories:")
    for c, items in sorted(cats.items()):
        unsolved = [i for i in items if not i.get("solved_by_me")]
        is_cov = canonical_category(c) in covered
        mark = "covered" if is_cov else "NO AGENT"
        print(f"  {c:<14} total={len(items):<3} unsolved={len(unsolved):<3} {mark}")
        if unsolved and not is_cov:
            rc = 1
            for i in unsolved:
                print(f"     ! id {i.get('id')} '{i.get('name')}' would be orphaned")

    print("\nagent categories:")
    display = {"reverse": "rev"}
    for c in sorted(agents):
        n = sum(1 for r in rows
                if category_matches(c, r.get("category")) and not r.get("solved_by_me"))
        print(f"  ctf-{display.get(c, c):<10} pending={n}")

    total_open = sum(1 for r in rows if not r.get("solved_by_me"))
    print(f"\n{total_open} unsolved challenge(s) across {len(rows)} total")
    if total_open == 0:
        print("nothing to do - all challenges solved")

    print("\nOK" if rc == 0 else "\nATTENTION NEEDED")
    return rc


def cmd_flags(a):
    if os.path.exists(FLAGS):
        print(open(FLAGS, encoding="utf-8").read())
    else:
        print("(no flags yet)")


def main():
    p = argparse.ArgumentParser(description="shared CTFd toolkit for parallel CTF agents")
    sub = p.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("list"); q.add_argument("--category"); q.add_argument("--all", action="store_true"); q.add_argument("--json", action="store_true"); q.set_defaults(fn=cmd_list)
    q = sub.add_parser("show"); q.add_argument("id", type=int); q.set_defaults(fn=cmd_show)
    q = sub.add_parser("pull"); q.add_argument("id", type=int); q.add_argument("--dest"); q.set_defaults(fn=cmd_pull)
    q = sub.add_parser("claim"); q.add_argument("id", type=int); q.add_argument("--as", dest="as_name", default=os.environ.get("CTF_AGENT", "agent")); q.set_defaults(fn=cmd_claim)
    q = sub.add_parser("release"); q.add_argument("id", type=int); q.set_defaults(fn=cmd_release)
    q = sub.add_parser("submit"); q.add_argument("id", type=int); q.add_argument("flag"); q.add_argument("--as", dest="as_name", default=os.environ.get("CTF_AGENT", "agent")); q.set_defaults(fn=cmd_submit)
    q = sub.add_parser("status"); q.set_defaults(fn=cmd_status)
    q = sub.add_parser("doctor"); q.set_defaults(fn=cmd_doctor)
    q = sub.add_parser("sync"); q.add_argument("--category"); q.set_defaults(fn=cmd_sync)
    q = sub.add_parser("flags"); q.set_defaults(fn=cmd_flags)
    q = sub.add_parser("heartbeat"); q.add_argument("id"); q.add_argument("note"); q.add_argument("--as", dest="as_name", default=os.environ.get("CTF_AGENT", "agent")); q.set_defaults(fn=cmd_heartbeat)

    a = p.parse_args()
    sys.exit(a.fn(a) or 0)


if __name__ == "__main__":
    main()
