#!/usr/bin/env python3
"""
supervisor.py - keeps work going unattended.

Every POLL seconds it:
  * checks each target port,
  * if a target is reachable AND its challenge is still unsolved AND no worker is
    running for it, launches a fresh OpenCode agent pinned to that challenge,
  * kills workers that exceed MAX_WORKER_SECONDS,
  * re-launches after a cooldown if a worker dies but the challenge is unsolved.

Runs until DEADLINE_MINUTES elapse or every target is solved.
Everything is logged to logs/supervisor.log.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
LOG = os.path.join(ROOT, "logs", "supervisor.log")
os.makedirs(os.path.join(ROOT, "logs"), exist_ok=True)

OPENCODE = os.path.join(os.environ.get("APPDATA", ""), "npm", "opencode.cmd")
MODEL = "goedel/deepseek-v4.1-flash"
POLL = 20
MAX_WORKER_SECONDS = 900
COOLDOWN = 240
DEADLINE = time.time() + 75 * 60

ECHO_PROMPT = (
    "You are assigned exactly ONE challenge: Echo Vault, id 5, category crypto. "
    "Work autonomously until you have the flag, then submit: python ctf.py submit 5 zensectf{...} --as ctf-crypto . "
    "Claim it: python ctf.py claim 5 --as ctf-crypto . "
    "Service: nc bore.pub 40017 - text protocol, send hex, read hex, q quits. It is flaky; retry on refusal. "
    "ESTABLISHED FACTS (do not re-derive): ECB with a fixed key within one connection; "
    "plaintext is the flag followed by your message plus random padding; ciphertext blocks are randomly permuted per query; "
    "each new connection starts fresh, so do ALL analysis on a single connection. "
    "Send msg = X repeated three times to obtain E(X) unambiguously (three equal ciphertext blocks). "
    "Open problem: the flag's ciphertext is NOT stable across queries even though repeated message blocks are, "
    "so the flag is re-masked with fresh randomness each query. Determine the actual construction and break it. "
    "Submit only a flag you can justify; ctf.py enforces a 6-attempt cap. Heavy compute goes in the Kali VM via ssh kali."
)

DIALECT_PROMPT = (
    "You are assigned exactly ONE challenge: Dialect, id 18, category misc. "
    "Work autonomously until you have the flag, then submit: python ctf.py submit 18 zensectf{...} --as ctf-misc . "
    "Claim it: python ctf.py claim 18 --as ctf-misc . "
    "It is a custom text protocol with no banner, no menu and no help. It often closes the connection on wrong input, "
    "so use a FRESH connection per experiment and capture whether the peer closes. "
    "The documented address is nc bore.pub 35382 but the tunnel was re-announced at nc bore.pub 51423; "
    "the port may be down or flapping, so retry both and treat refusal as transient. "
    "Probe systematically: length-prefixed input, single bytes, numeric commands, uppercase/lowercase, "
    "trailing newline vs no newline, and watch for any response that differs. "
    "Submit only a flag you can justify; ctf.py enforces a 6-attempt cap."
)

TARGETS = [
    {"id": 5, "name": "Echo Vault", "ports": [40017], "agent": "ctf-crypto",
     "title": "echo-vault-sup", "prompt": ECHO_PROMPT},
    {"id": 18, "name": "Dialect", "ports": [51423, 35382], "agent": "ctf-misc",
     "title": "dialect-sup", "prompt": DIALECT_PROMPT},
]


def log(msg):
    line = f"{time.strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def port_open(port):
    s = socket.socket()
    s.settimeout(4)
    try:
        s.connect(("bore.pub", port))
        return True
    except Exception:
        return False
    finally:
        s.close()


def solved(cid):
    try:
        env = dict(os.environ)
        p = subprocess.run([sys.executable, "ctf.py", "list", "--all", "--json"],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", env=env, timeout=60)
        rows = json.loads(p.stdout)
        return any(r.get("id") == cid and r.get("solved_by_me") for r in rows)
    except Exception as e:
        log(f"solved() check failed: {e}")
        return False


class Worker(threading.Thread):
    def __init__(self, tgt):
        super().__init__(daemon=True)
        self.tgt = tgt
        self.proc = None
        self.started = None

    def run(self):
        tgt = self.tgt
        out = os.path.join(ROOT, "logs", f"sup-{tgt['id']}.out")
        prompt = tgt["prompt"]
        cmd = [OPENCODE, "run", "--agent", tgt["agent"], "--model", MODEL,
               "--standalone", "--auto", "--title", tgt["title"], prompt]
        log(f"[{tgt['name']}] launching agent {tgt['agent']}")
        try:
            with open(out, "w", encoding="utf-8") as fh:
                self.proc = subprocess.Popen(cmd, cwd=ROOT, stdout=fh,
                                             stderr=subprocess.STDOUT)
                self.started = time.time()
                self.proc.wait()
            log(f"[{tgt['name']}] agent exited rc={self.proc.returncode}")
        except Exception as e:
            log(f"[{tgt['name']}] spawn failed: {e}")

    def kill(self):
        if self.proc and self.proc.poll() is None:
            try:
                subprocess.run(["taskkill", "/PID", str(self.proc.pid), "/T", "/F"],
                               capture_output=True)
                log(f"[{self.tgt['name']}] killed overlong worker")
            except Exception as e:
                log(f"[{self.tgt['name']}] kill failed: {e}")


log(f"supervisor start; deadline {time.strftime('%H:%M', time.localtime(DEADLINE))}")
workers = {}

while time.time() < DEADLINE:
    for tgt in TARGETS:
        cid = tgt["id"]
        w = workers.get(cid)

        if w and w.is_alive():
            if time.time() - w.started > MAX_WORKER_SECONDS:
                w.kill()
                workers.pop(cid, None)
            continue
        if w and not w.is_alive():
            workers.pop(cid, None)
            w = None

        if solved(cid):
            log(f"[{tgt['name']}] SOLVED - stopping supervision for it")
            tgt["done"] = True
            continue
        if tgt.get("done"):
            continue
        if w is None and tgt.get("last_exit") and time.time() - tgt["last_exit"] < COOLDOWN:
            continue

        up = [p for p in tgt["ports"] if port_open(p)]
        if not up:
            continue
        log(f"[{tgt['name']}] tunnel up on {up}")
        nw = Worker(tgt)
        nw.start()
        workers[cid] = nw

    if all(t.get("done") for t in TARGETS):
        log("all targets solved")
        break
    time.sleep(POLL)

for cid, w in list(workers.items()):
    if w.is_alive():
        w.kill()
log("supervisor stopping")

log("=== final board ===")
try:
    p = subprocess.run([sys.executable, "board.py"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=60)
    for line in p.stdout.splitlines():
        log(line)
except Exception as e:
    log(f"board failed: {e}")
