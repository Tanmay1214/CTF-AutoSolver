#!/usr/bin/env python3
"""
verify_ctf.py - prove the shared toolkit behaves correctly BEFORE 9 pm.

Runs a mock CTFd on 127.0.0.1, points a COPY of ctf.py at it, and asserts the
guardrails that matter: attempt cap, duplicate refusal, malformed rejection,
global throttle, atomic claims, category aliasing, file pull.

Nothing here touches the real portal or the real .ctf/ state.

Usage:  python verify_ctf.py
Exit code 0 = all checks passed.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
NONCE = "deadbeefdeadbeefdeadbeef"

CHALLENGES = [
    {"id": 1, "name": "Alpha", "category": "reverse", "value": 100, "solves": 5,
     "description": "<p>Line one<br>Line two &amp; more</p>",
     "flag": "zensectf{alpha_flag}", "files": ["/files/alpha.txt"]},
    {"id": 2, "name": "Beta", "category": "web", "value": 50, "solves": 3,
     "description": "beta", "flag": "zensectf{beta_flag}", "files": []},
]

# --- mock server state -------------------------------------------------------
STATE = {"solved": set(), "submissions": [], "nonce_seen": []}
DISK = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/api/v1/users/me":
            return self._send(200, {"success": True, "data": {
                "name": "/root", "score": 100, "id": 98, "team_id": 67}})
        if p == "/api/v1/challenges":
            data = [{k: v for k, v in c.items() if k != "flag"} for c in CHALLENGES]
            for d in data:
                d["solved_by_me"] = d["id"] in STATE["solved"]
            return self._send(200, {"success": True, "data": data})
        m = re.match(r"^/api/v1/challenges/(\d+)$", p)
        if m:
            cid = int(m.group(1))
            for c in CHALLENGES:
                if c["id"] == cid:
                    d = {k: v for k, v in c.items() if k != "flag"}
                    d["solved_by_me"] = cid in STATE["solved"]
                    return self._send(200, {"success": True, "data": d})
            return self._send(404, {"success": False})
        if p == "/challenges":
            html = (f"<html><script>var csrfNonce = '{NONCE}';</script>"
                    "<body>challenges</body></html>")
            return self._send(200, html, "text/html")
        if p.startswith("/files/"):
            name = p.rsplit("/", 1)[-1]
            blob = DISK.get(name)
            if blob is None:
                return self._send(404, b"missing", "text/plain")
            return self._send(200, blob, "application/octet-stream")
        return self._send(404, {"success": False})

    def do_POST(self):
        if self.path.split("?")[0] != "/api/v1/challenges/attempt":
            return self._send(404, {"success": False})
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n) or b"{}")
        nonce = self.headers.get("CSRF-Token", "")
        STATE["nonce_seen"].append(nonce)
        if nonce != NONCE:
            return self._send(403, {"success": False, "errors": ["csrf"]})
        cid = int(body.get("challenge_id"))
        sub = body.get("submission", "")
        STATE["submissions"].append({"id": cid, "flag": sub, "t": time.time()})
        chal = next((c for c in CHALLENGES if c["id"] == cid), None)
        if chal is None:
            return self._send(404, {"success": False})
        if cid in STATE["solved"]:
            return self._send(200, {"success": True,
                                    "data": {"status": "already_solved", "message": "solved"}})
        if sub == chal["flag"]:
            STATE["solved"].add(cid)
            return self._send(200, {"success": True,
                                    "data": {"status": "correct", "message": "yes"}})
        return self._send(200, {"success": True,
                                "data": {"status": "incorrect", "message": "no"}})


# --- harness -----------------------------------------------------------------
def main():
    DISK["alpha.txt"] = b"alpha file contents\n" * 20
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}"

    tmp = tempfile.mkdtemp(prefix="ctfverify_")
    ctf = os.path.join(tmp, "ctf.py")
    shutil.copy2(os.path.join(HERE, "ctf.py"), ctf)

    results = []

    def run(*args, interval="0.2", cap="3"):
        env = dict(os.environ)
        env.update({"CTF_URL": url, "CTF_SESSION": "test-session",
                    "CTF_SUBMIT_INTERVAL": interval, "CTF_MAX_ATTEMPTS": cap})
        p = subprocess.run([sys.executable, ctf, *args], capture_output=True,
                           text=True, encoding="utf-8", errors="replace",
                           env=env, timeout=120)
        return p.returncode, (p.stdout or "") + (p.stderr or "")

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))
        print(("PASS  " if cond else "FAIL  ") + name + (("   " + detail) if detail and not cond else ""))

    # 1. status
    rc, out = run("status")
    check("status reads user + score", "score=100" in out and "solved=0/2" in out, out)

    # 2. list filters solved
    rc, out = run("list")
    check("list shows both unsolved", "Alpha" in out and "Beta" in out, out)

    # 3. category alias: rev must find the 'reverse' challenge
    rc, out = run("list", "--category", "rev")
    check("alias rev -> reverse in list", "Alpha" in out and "Beta" not in out, out)

    # 4. show renders description
    rc, out = run("show", "1")
    check("show strips html + shows files", "Line one" in out and "alpha.txt" in out, out)

    # 5. pull downloads the attachment
    dest = os.path.join(tmp, "pulled")
    rc, out = run("pull", "1", "--dest", dest)
    ok = os.path.exists(os.path.join(dest, "alpha.txt")) and \
        open(os.path.join(dest, "alpha.txt"), "rb").read() == DISK["alpha.txt"]
    check("pull downloads file intact", ok, out)

    # 6. claims are atomic
    rc, out = run("claim", "1", "--as", "agentA")
    check("claim as A succeeds", "CLAIMED" in out, out)
    rc, out = run("claim", "1", "--as", "agentB")
    check("claim as B gets BUSY", "BUSY" in out, out)
    rc, out = run("claim", "1", "--as", "agentA")
    check("re-claim by owner allowed", "CLAIMED" in out, out)
    rc, out = run("release", "1")
    check("release clears claim", "RELEASED" in out, out)
    rc, out = run("claim", "1", "--as", "agentB")
    check("claim works after release", "CLAIMED" in out, out)
    run("release", "1")

    # 7. malformed flag rejected locally (no HTTP)
    before = len(STATE["submissions"])
    rc, out = run("submit", "1", "not-a-flag")
    check("malformed flag rejected locally",
          "REJECT" in out and len(STATE["submissions"]) == before, out)

    # 8. duplicate refusal
    rc1, out1 = run("submit", "1", "zensectf{wrong1}")
    rc2, out2 = run("submit", "1", "zensectf{wrong1}")
    check("first wrong guess is submitted", "incorrect" in out1, out1)
    check("identical flag refused as DUPLICATE", "DUPLICATE" in out2, out2)

    # 9. attempt cap (cap=3 for speed)
    for f in ("zensectf{w2}", "zensectf{w3}", "zensectf{w4}",
              "zensectf{w5}", "zensectf{w6}"):
        run("submit", "1", f)
    rc, out = run("submit", "1", "zensectf{w7}")
    check("attempt cap stops the agent", "CAP_REACHED" in out, out)
    sent = [s for s in STATE["submissions"] if s["id"] == 1]
    check("cap actually limited network submissions", len(sent) == 3, f"sent={len(sent)}")

    # 10. correct flag accepted + logged
    rc, out = run("submit", "2", "zensectf{beta_flag}")
    check("correct flag accepted", "correct" in out, out)
    flags_md = os.path.join(tmp, ".ctf", "flags.md")
    check("flag written to flags.md",
          os.path.exists(flags_md) and "zensectf{beta_flag}" in open(flags_md, encoding="utf-8").read())
    rc, out = run("submit", "2", "zensectf{beta_flag}")
    check("resubmit of solved challenge short-circuits", "ALREADY_SOLVED" in out, out)

    # 11. throttle spacing at the REAL default (7 s)
    srv2_before = len(STATE["submissions"])
    t0 = time.time()
    run("submit", "1", "zensectf{t1}", interval="7.0", cap="99")
    t1 = time.time()
    run("submit", "1", "zensectf{t2}", interval="7.0", cap="99")
    t2 = time.time()
    # first call may block only if a recent submit happened; measure the second gap
    check("global throttle enforces >=7s between submits", (t2 - t1) >= 6.5,
          f"gap={t2 - t1:.2f}s")

    # 12. status now reports the solved challenge
    rc, out = run("status")
    check("status reflects solved state", "solved=1/2" in out, out)

    # 13. doctor pre-flight
    rc, out = run("doctor")
    check("doctor validates a healthy portal", rc == 0 and "OK" in out, out)
    check("doctor lists portal categories", "reverse" in out and "web" in out, out)

    srv.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
