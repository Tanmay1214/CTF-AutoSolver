# Skills (playbooks)

These are the category playbooks the agents load. They are vendored here unchanged so a
teammate can clone one repo and have the full setup.

**Source:** [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills) — MIT, © 2026 Lukasz Jagiello.
See `LICENSE` in this directory. If you improve a playbook, consider sending it upstream.

## Install

```powershell
# Windows
.\install-skills.ps1
```

```bash
# Linux / macOS
./install-skills.sh
```

Both copy the folders into `~/.agents/skills/`, which is where the harness looks for them
(shared by OpenCode and other agent CLIs on the same machine).

## What each one is for

| Skill | Loaded by | Use when |
|---|---|---|
| `solve-challenge` | dispatcher | you have a bundle/service and don't know the category yet |
| `ctf-web` | ctf-web agent | HTTP app, API, auth flow, SSTI, SSRF, JWT, prototype pollution |
| `ctf-pwn` | ctf-pwn agent | memory corruption, ROP, heap, seccomp, kernel |
| `ctf-crypto` | ctf-crypto agent | RSA, AES modes, ECC, lattices, PRNG, padding oracles |
| `ctf-reverse` | ctf-rev agent | binaries, APKs, WASM, VMs, obfuscation, anti-debug |
| `ctf-forensics` | ctf-forensics agent | disk/memory images, PCAP, registry, stego, PDF, audio |
| `ctf-misc` | ctf-misc agent | encodings, pyjails, bash jails, esolangs, constraint solving |
| `ctf-osint` | ctf-osint agent | geolocation, usernames, DNS, archives, metadata |
| `ctf-malware` | any | obfuscated scripts, C2 traffic, PE/.NET, YARA |
| `ctf-ai-ml` | any | model extraction, adversarial input, prompt injection |
| `ctf-similar-search` | any | find prior writeups for a stuck challenge |
| `ctf-writeup` | any | produce a submission-style writeup afterwards |

## Naming note

The agent for the reversing category is `ctf-rev`, but the skill is **`ctf-reverse`**. That
mismatch silently breaks things if you generate agents yourself — `gen_agents.py` maps it
explicitly in its `SKILL` dict, and `ctf.py` maps the *portal* category `reverse` back to
`rev`. Keep both mappings if you rename anything.
