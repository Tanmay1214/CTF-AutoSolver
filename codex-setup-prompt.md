# Prompt for Codex — CTF setup (CORRECTED)

> **Status: already configured. You do not need to run the old install prompt.**
> The 12 skills are installed at `~/.agents/skills/` (Codex's global skill path) and Codex
> verified it can see all of them. `C:\Users\tanma\.codex\AGENTS.md` now contains the full
> CTF environment notes. Use the prompt below only to re-verify at the start of a session.

---

## Verification prompt (paste into Codex)

```
Verify my CTF setup. Do not install anything. Report raw output.

1. Skills: confirm you have all 12 of these available, and list any that are missing:
   ctf-ai-ml, ctf-crypto, ctf-forensics, ctf-malware, ctf-misc, ctf-osint,
   ctf-pwn, ctf-reverse, ctf-similar-search, ctf-web, ctf-writeup, solve-challenge
   (They live at ~/.agents/skills/. Do NOT copy them to ~/.codex/skills — that is not
   a Codex skill path and writing there is unnecessary.)

2. VM: run exactly
     ssh -o BatchMode=yes -o ConnectTimeout=10 kali "echo SSH_OK; whoami; hostname"
   Expected: SSH_OK / kali / kali

3. Toolchain: run exactly
     ssh kali "export TERM=xterm-256color; python3 -c 'import pwn, Crypto, z3; print(\"libs OK\")'; sudo -n true && echo 'sudo OK'"
   Expected: libs OK / sudo OK

4. Read ~/.codex/AGENTS.md section "CTF ENVIRONMENT (Kali VM)" and summarize the
   5 gotchas in one line each, so you know them before touching a challenge.

Then report pass/fail for 1-4. Do not run anything inside `codex sandbox -- ...`.
```

---

## If SSH fails with "Permission denied" on port 22

That is **not** a VM problem. It means the command ran inside the restricted-token Windows
sandbox, which has no DNS and no outbound network. Symptoms seen in practice:

| Sandbox | Symptom |
|---|---|
| restricted-token (`codex sandbox -- ...`) | `Could not resolve hostname kali: No such host is known` |
| same, using the raw IP | `connect to host 192.168.134.128 port 22: Permission denied` |
| normal session (`sandbox: danger-full-access`) | works — `CODEX_SSH_OK` |

Fix: run in a normal session, or start the CLI with an explicit policy:

```
codex -s danger-full-access -a never
```

`~/.codex/config.toml` already has `sandbox_mode = "danger-full-access"` and
`approval_policy = "never"`, so the CLI honours it by default. Only the desktop app's
own sandbox setting can override it — set that to full access if it prompts.

Do not run `codex sandbox uninstall` unless the desktop app keeps forcing the restricted
sandbox; it is a machine-wide change.
