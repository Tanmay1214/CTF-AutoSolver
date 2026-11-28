# CTF AutoSolver

Turn [OpenCode](https://opencode.ai) into a parallel, autonomous CTF team: one agent per
category, a shared toolkit that serialises portal access, atomic challenge claims, a submit
throttle, and a supervisor that keeps working through tunnel outages.

Built and battle-tested during a live 24-hour CTF (23/24 challenges solved, ~19k autonomous
agent turns).

---

## What it does

```
CTFd portal  <-- ctf.py (shared state: claims, attempts, flags) <-- 7 agents
                                                                     |
                                                        OpenCode (one session per category)
```

- **`ctf.py`** — the only thing that talks to CTFd. `list / show / pull / claim / release /
  submit / sync / status / doctor / flags`. Handles the CSRF nonce, keeps a global submit
  throttle, enforces a per-challenge attempt cap, refuses duplicate flags, logs every win.
- **`.opencode/agents/ctf-*.md`** — seven primary agents (`web, pwn, crypto, rev, forensics,
  misc, osint`), each with a category playbook and a strict loop.
- **`launch.ps1`** — spawns the agents headless (`opencode run --auto`), with a worker pool.
- **`supervisor.py`** — watches for services to come back and relaunches an agent pinned to a
  challenge; kills overlong workers; stops when solved.
- **`verify_ctf.py` / `verify_agents.py`** — prove the toolkit and agents work *before* an
  event starts, against a local mock CTFd (no live submissions).

## Requirements

- Python 3.10+
- [OpenCode](https://opencode.ai) CLI (`opencode --version`)
- A CTFd instance with a session cookie for your team
- Optional: a Kali VM reachable as `ssh kali` for pwn/rev/forensics tooling
- Optional: `pip install pycryptodome` for the crypto helper scripts

## Quick start

```powershell
git clone https://github.com/Tanmay1214/CTF-AutoSolver.git
cd CTF-AutoSolver

python -m pip install -r requirements.txt

# 0. point the toolkit at YOUR event (required)
$env:CTF_URL = "https://ctf.your-event.example"

# 1. your CTFd session cookie (never committed - .ctf/ is gitignored)
New-Item -ItemType Directory -Force .ctf | Out-Null
Set-Content .ctf\session.txt -Value 'PASTE_SESSION_COOKIE_HERE' -NoNewline

# 2. sanity check: session, CSRF, categories, agent coverage
python ctf.py doctor

# 3. at wave start: download every unsolved challenge once
python ctf.py sync

# 4. launch all seven agents
.\launch.ps1

# monitor / stop
.\watch.ps1
.\stop.ps1
```

Run only the categories that matter for the current wave:

```powershell
.\launch.ps1 -Categories web,crypto,rev
```

## Install the playbooks (once)

The agents load their category playbooks from `skills/`. Vendor them into your global skills
directory first, or every agent starts blind:

```powershell
.\install-skills.ps1        # Windows -> ~/.agents/skills
```

```bash
./install-skills.sh         # Linux / macOS
```

12 skills: `solve-challenge`, `ctf-web`, `ctf-pwn`, `ctf-crypto`, `ctf-reverse`,
`ctf-forensics`, `ctf-misc`, `ctf-osint`, `ctf-malware`, `ctf-ai-ml`,
`ctf-similar-search`, `ctf-writeup`. MIT, vendored from
[ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills) — see `skills/README.md`.

## Reusing for a new event

Two things are event-specific by design — change them before the next CTF:

1. **`CTF_URL`** — always set it (the toolkit refuses to guess).
2. **Agent template** — `gen_agents.py` contains the flag format (`zensectf{{...}}`), the
   `ssh kali` tooling note, and the per-category playbooks. Edit `TEMPLATE` / `FOCUS`, then
   re-run `python gen_agents.py`. If your agents use a different model, update the `-Model`
   default in `launch.ps1`.

`supervisor.py` also has a hardcoded `TARGETS` list from the original event — edit it to the
challenge ids and ports you want it to babysit, or simply don't use it.

## Why the shared toolkit matters

Seven agents that each curl the portal will:

- re-enumerate and re-download the same files,
- race to submit the same flag (CTFd marks the loser *already solved*, wasting an attempt),
- trip CTFd's submission rate limit and get the whole team throttled.

`ctf.py` fixes all three:

| Guard | Implementation |
|---|---|
| No duplicated work | `claim <id>` writes a lock file; other agents see `BUSY` and skip |
| No rate-limit ban | one global throttle, shared across *processes* (`MIN_SECONDS_BETWEEN_SUBMITS`) |
| No flag shotgunning | hard cap of `MAX_ATTEMPTS_PER_CHALLENGE`, duplicate flags refused |
| No lost flags | every accepted submit appended to `.ctf/flags.md` |

Tune with env vars: `CTF_SUBMIT_INTERVAL` (default 7.0 s), `CTF_MAX_ATTEMPTS` (default 6),
`CTF_URL`, `CTF_SESSION`.

## The agent loop

Each agent repeats:

```
python ctf.py list --category <cat>      # unsolved, highest value first
python ctf.py claim <id> --as ctf-<cat>  # skip if BUSY
python ctf.py show <id>                  # description + files + connection info
python ctf.py pull <id>                  # into workspace/<cat>/<id>/
... solve, using the ctf-<cat> skill and the Kali VM ...
python ctf.py submit <id> "zensectf{...}" --as ctf-<cat>
python ctf.py release <id>               # if stuck - don't block the team
```

`submit` prints `correct`, `incorrect`, `ALREADY_SOLVED`, `DUPLICATE`, `CAP_REACHED`.

## Adding a category

1. `python gen_agents.py` generates `.opencode/agents/ctf-<cat>.md` for every entry in `FOCUS`.
   Add your category there (guidance text included).
2. If the portal's category name differs from your agent name (e.g. portal says `reverse`,
   agent is `rev`), add it to `PORTAL_CATEGORY` / `SKILL` in `gen_agents.py` and to `_CANON`
   in `ctf.py`. **This is the #1 silent failure** — an agent whose category doesn't match
   prints `CLEAR` while challenges sit unsolved.
3. Re-run `python ctf.py doctor` — it lists every portal category and flags orphans.

## Adding a second model key

`launch.ps1` can split categories across two providers (e.g. two accounts = two rate-limit
pools). Put the second key in `.ctf/goedel2.key` and define a `goedel2` provider in
`~/.config/opencode/opencode.jsonc` (see `add_second_provider.py`), then:

```powershell
.\launch.ps1 -SecondaryCategories web,crypto,misc -SecondaryModel goedel2/deepseek-v4.1-flash
```

Agents are launched with `--standalone` on purpose: OpenCode's `env` credential field is read
by the *server* process, and the long-lived background server won't see a variable you set
afterwards.

## Verifying before an event

```powershell
python verify_ctf.py     # 22 checks against a local mock CTFd: cap, throttle, claims, aliasing
python verify_agents.py  # all agents load as primary, shell allowed
python ctf.py doctor     # session, CSRF, keys, caps, and every portal category is owned
```

## Layout

```
ctf.py                  shared CTFd toolkit (the core)
gen_agents.py           generates the 7 agent definitions
launch.ps1 / stop.ps1 / watch.ps1
supervisor.py           unattended challenge supervisor (edit TARGETS per event)
verify_ctf.py           mock-CTFd regression suite
verify_agents.py        agent wiring check
install-skills.ps1/.sh  install the playbooks into ~/.agents/skills
skills/                 12 CTF playbooks (MIT, from ljagiello/ctf-skills)
.opencode/agents/       ctf-web, ctf-pwn, ctf-crypto, ctf-rev,
                        ctf-forensics, ctf-misc, ctf-osint
README-CTF-OPS.md       the long-form runbook from the live event
*.py (examples)         solvers from a real event: crypto, pwn, osint, meta,
                        plus Long Night's checkpointed Montgomery squaring chain
.ctf/                   session cookie, keys, claims, attempts, flags  (gitignored)
workspace/              downloaded challenge files                       (gitignored)
logs/                   per-agent output                                (gitignored)
```

## Security

- `.ctf/` holds your session cookie and any API keys. It is **gitignored** — never commit it,
  never paste it into chat or a writeup.
- Rotate your CTFd session after the event.
- The attempt cap is there for a reason: an agent that shotguns guessed flags can get a team
  rate-limited or banned.

## Lessons baked in

- Category aliasing (`rev` vs `reverse`) and skill naming (`ctf-reverse`, not `ctf-rev`).
- CTFd `connection_info` is a **separate API field** from the description — print it or your
  agents will never find the remote service.
- Salted/rewritten PNG chunks, decoy flags and "organizer QA notes" are common traps: never
  submit a flag that only appears as a string in an attachment.
- Long computations need checkpoints + resume; verify resume produces identical state.
- A valid PKCS#7 pad is *not* proof of a correct key (1/256 by chance) — require printable
  plaintext or a known magic.

## License

MIT — use it, fork it, improve it.
