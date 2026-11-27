#!/usr/bin/env python3
"""
Wait for the Long Night chain to finish, decrypt dawn.enc, submit the flag.

Polls the VM for /tmp/m14/b.hex every 60 s (up to 5 h). When it appears:
  * runs dawn_decrypt.py on the VM (Crypto lives there)
  * extracts the flag, submits it via ctf.py as id 14
  * logs everything to logs/longnight_auto.log
"""
import re
import subprocess
import sys
import time

LOG = "logs/longnight_auto.log"
DEADLINE = time.time() + 5 * 3600
RESULT = "/tmp/m14/b.hex"


def log(msg):
    line = f"{time.strftime('%H:%M:%S')} {msg}"
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def sh(cmd, timeout=120):
    return subprocess.run(["ssh", "kali", cmd], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


log("longnight watcher armed; waiting for " + RESULT)

while time.time() < DEADLINE:
    try:
        r = sh(f"test -f {RESULT} && echo YES || echo NO", timeout=60)
        state = (r.stdout or "").strip().splitlines()[-1] if (r.stdout or "").strip() else "?"
    except Exception as e:
        log(f"ssh probe failed: {type(e).__name__}")
        time.sleep(60)
        continue

    if state != "YES":
        time.sleep(60)
        continue

    log("result file appeared - decrypting")
    time.sleep(3)
    try:
        r = sh("cd /tmp && python3 dawn_decrypt.py /tmp/m14/b.hex /tmp/m14/dawn.enc", timeout=180)
        out = (r.stdout or "") + (r.stderr or "")
        log("decrypt output:\n" + out)
    except Exception as e:
        log(f"decrypt failed: {e}")
        time.sleep(120)
        continue

    m = re.search(r"zensectf\{[^}\r\n]{3,120}\}", out)
    if not m:
        log("no flag in decrypt output; will retry")
        time.sleep(120)
        continue

    flag = m.group(0)
    log("FLAG " + flag)
    try:
        r = subprocess.run([sys.executable, "ctf.py", "submit", "14", flag,
                            "--as", "longnight-auto"],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=180)
        log("portal: " + (r.stdout or "").strip() + " " + (r.stderr or "").strip())
        if "correct" in (r.stdout or ""):
            log("submitted successfully")
    except Exception as e:
        log(f"submit error: {e}")

    # now run meta lock 1 with the Long Night flag injected
    try:
        r = sh(f"cd /tmp && CHASE_ENC=/tmp/chase.enc CHASE_FLAG_14={flag} python3 meta_solve.py",
               timeout=300)
        log("meta lock1 output:\n" + (r.stdout or "") + (r.stderr or ""))
    except Exception as e:
        log(f"meta run failed: {e}")
    sys.exit(0)

log("watcher deadline reached")
