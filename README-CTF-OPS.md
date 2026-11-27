# CTF Ops — parallel category agents

One agent per category, all sharing one toolkit and one portal session.

## What's here

| File | Purpose |
|---|---|
| `ctf.py` | Shared toolkit: list / show / pull / claim / submit / status / sync / doctor / flags |
| `verify_ctf.py` | 22-check regression suite against a mock CTFd (safe, no live submissions) |
| `verify_agents.py` | Confirms all 7 agents load as `primary` with shell allowed |
| `.opencode/agents/ctf-<cat>.md` | 7 primary agents (web, pwn, crypto, rev, forensics, misc, osint) |
| `launch.ps1` | Spawn the agents headless, one per category |
| `stop.ps1` | Kill them all |
| `watch.ps1` | Live view: flags, attempts, process state, portal score |
| `.ctf/session.txt` | CTFd session cookie (do not share/commit) |
| `.ctf/goedel2.key` | Friend's Gödel key — second quota pool (do not share/commit) |
| `workspace/<cat>/<id>/` | Downloaded challenge files |
| `logs/ctf-<cat>.out` | Per-agent output |

## Why the toolkit exists

Seven agents that each curl the portal will:
- re-enumerate and re-download the same files (wasteful),
- race to submit the same flag (CTFd marks the 2nd as already solved, wasting an attempt),
- trip CTFd's submission rate limit and get throttled as a team.

`ctf.py` fixes all three:
- **atomic claims** — `claim <id>` writes a lock file; other agents see `BUSY` and skip it.
- **global throttle** — every process shares `MIN_SECONDS_BETWEEN_SUBMITS = 7.0`, keeping the
  team under CTFd's ~10/min limit no matter how many agents run.
- **attempt cap** — 6 submissions per challenge, enforced in `.ctf/attempts.json`. Duplicate
  flags are refused. This is the guardrail that stops an agent from brute-forcing and getting
  the team flagged.
- **one flag log** — `.ctf/flags.md`.

## Usage

```powershell
cd "C:\Users\tanma\Documents\IIIT CTF"

# 1. the session cookie must be in .ctf/session.txt (already set)
python ctf.py doctor        # session, csrf, keys, caps, and every category is owned

# 2. at wave start: pre-fetch all new challenges once
python ctf.py sync

# 3. launch all seven
.\launch.ps1

#    or only the categories in this wave
.\launch.ps1 -Categories web,crypto,rev

#    stronger model for the hard ones
.\launch.ps1 -Categories pwn -Model goedel/deepseek-v4.1-flash
```

Then `.\watch.ps1` to monitor, `.\stop.ps1` to halt.

## Agent loop (what each one does)

```
python ctf.py list --category <cat>     # unsolved, highest value first
python ctf.py claim <id> --as ctf-<cat> # skip if BUSY
python ctf.py show <id>                 # description + files
python ctf.py pull <id>                 # into workspace/<cat>/<id>/
# ... solve, using the ctf-<cat> skill and the Kali VM ...
python ctf.py submit <id> "zensectf{...}" --as ctf-<cat>
python ctf.py release <id>              # if stuck - don't block the team
```

## Model choice

Default is **`goedel/deepseek-v4.1-flash`**, and by default traffic is split across **two**
Gödel accounts (yours + your friend's) — roughly 8 lanes instead of 4.
Measured 2026-11-14: 7 concurrent agents split across both keys, all clean, no 429s.

Pricing: $0.30/M input, $1.20/M output, $0.006/M cache read. A hard challenge that reads a lot
of tool output and iterates might run $0.05–0.20; easy ones are cents. A whole wave across
seven agents is a few dollars, not a few hundred.

Reasoning variants exist — use `#high` on the hard categories:

```powershell
.\launch.ps1 -Categories pwn,rev -Model "goedel/deepseek-v4.1-flash#high"
.\launch.ps1 -Categories web,crypto,misc,osint   # default variant is fine here
```

Fallbacks if you ever want free: `opencode/deepseek-v4.1-flash-free` (tested working, weaker).

The OpenCode Console default (`gemini-4-hydrogen`) has **no balance**. To stop that from breaking
manual agent runs, the global default model in `~/.config/opencode/opencode.jsonc` is now
`goedel/deepseek-v4.1-flash` (change it with `python set_default_model.py <provider/model>`).
A CLI `--model` still overrides it — verified, so `launch.ps1` can keep routing half the agents
to `goedel2` while the default stays `goedel`.

Re-verify concurrency any time with `.\test_concurrency.ps1`.

## Gödel Machines Student pass — the real limits

| Limit | Value | What it means for us |
|---|---|---|
| Requests in flight | **4 at a time** | caps HTTP concurrency, NOT agent count. Agents idle while tools run, so 7 agents still keeps 4 lanes busy. |
| Request rate | **120/min** | ~30 model turns/min per lane. A tool-heavy agent uses 1 per turn. |
| New input tokens | **200k/min**, burst 524k | cached input is **free** and doesn't count. |
| Daily (this key, created 8 Nov) | **30M input / 3M output** until 1 Dec | generous; a wave costs a few hundred thousand. |
| New keys (created after 13 Nov 02:52 IST) | 1.8M input / 450k output per day | 16x smaller — **do not recreate the key**. |
| Context / output | 1,048,576 / 235,929 | plenty. |

**Keep the existing key.** It was created 8 Nov, so it keeps the 30M/3M daily allowance until
1 Dec. A freshly created key drops to 1.8M/450k per day.

**Cached input is free**, so long-lived sessions are cheap: the system prompt and earlier context
get served from cache at $0.006/M and don't burn the "new input" quota. Don't restart agents
needlessly mid-challenge — it destroys the cache and re-bills the whole context.

### About creating more keys

The dashboard says the Student pass gives "the same **shared capacity**... on its free keys".
That reads as account-level: 4 lanes and 120 req/min are shared across all your keys, so a second
key under **the same email** will not double throughput. "1 of 5 active" is for rotation/revocation.

A key under a **different student's account** (your friend's) is a different quota pool, so it
genuinely adds 4 lanes + 120 req/min. Two caveats before you do that:

1. **Key sharing may violate the provider's terms.** The key is tied to your friend's student
   status. Whether that's allowed is their call, not a technical question — read their ToS.
2. **A key created after 13 Nov gets the small tier**: 1.8M input / 450k output per day, versus
   your 30M/3M. So it's useful for *concurrency*, not for volume.

**Better pattern — don't share the key, share the session.** Have your friend run the same setup
on their own machine with their own key, and give them the CTFd session cookie (`.ctf/session.txt`).
You both submit to the same team. Assign **disjoint categories** so nothing races:

```
you:     pwn, rev, forensics, osint
friend:  web, crypto, misc
```

That doubles lanes with no key sharing and no ToS question. Two things to change on each machine:

- Bump the submit throttle in `ctf.py`: `MIN_SECONDS_BETWEEN_SUBMITS = 12.0` on both, so the
  combined rate stays under CTFd's limit.
- Never run the same category on both machines — claims are local files, not shared state.

If you do want one machine with two keys, that is **already the default**. See
"Two keys, one machine" below.

## Two keys, one machine (current setup)

`.\launch.ps1` with no arguments now uses **both** accounts:

| Provider | Key | Categories | Lanes |
|---|---|---|---|
| `goedel` | your key (stored in the OpenCode auth store) | pwn, rev, forensics, osint | 4 |
| `goedel2` | second key (read from `.ctf/goedel2.key`) | web, crypto, misc | 4 |

Verified 2026-11-14: 7 agents launched, 4 primary + 3 secondary, all exited cleanly, no auth
or quota errors.

```powershell
.\launch.ps1                       # 7 categories, both keys
.\launch.ps1 -SecondaryCategories ""   # force everything onto your key
.\launch.ps1 -SecondaryCategories web,pwn   # different split
```

**Why `--standalone` is mandatory.** OpenCode's `env` credential field is read from the
*server process's* environment. `opencode run` normally connects to the long-lived background
server, which started before `GOEDEL_API_KEY_2` existed — so the second key silently resolved
to "no API key sent". Every agent is therefore launched with `--standalone`, which starts a
private server per agent that inherits the variable. Do not remove that flag from `launch.ps1`
without re-testing the second key.

The key is injected from `.ctf/goedel2.key` into the launch process, never via `setx`. `setx`
would put the secret in the registry and in every process on the machine for every program to
read; a file read at launch keeps it scoped to the run.

**Caveat — the friend's key is a shared credential.** It is tied to their student status, so
whether it may be used here is a policy question, not a technical one. It is also probably on
the **1.8M input / 450k output per day** tier if created recently, versus your 30M/3M. Treat it
as burst capacity, not as volume: if a wave burns through it, `launch.ps1` falls back cleanly
by passing `-SecondaryCategories ""`.

## Reality check (read this)

1. **Seven agents do not mean 7x speed.** Two keys give ~8 lanes, and I measured 7 agents across
   both running clean — but *throughput* is still the limit: each agent runs one model turn at a
   time, and a hard challenge may take dozens of turns. The win is that seven categories progress
   simultaneously instead of queueing behind each other.
2. **The model is cheap but not free.** Budget a few dollars per wave. Route `#high` only to
   pwn/rev; use the default variant elsewhere.
3. **Never let an agent guess flags.** The 6-attempt cap is there because a model that starts
   shotgunning `zensectf{candidate}` gets a team rate-limited or banned, and burns the time of
   everyone else. If an agent hits `CAP_REACHED`, that challenge needs a human.
4. **Claims are advisory.** Always run one agent per category; two on the same category will
   still race on release/re-claim.
5. **Session cookie = full account access.** Anything holding `.ctf/session.txt` can submit
   flags and read your solves. It's in `.ctf/`, not committed anywhere.
6. **Verify the platform before trusting automation.** `python ctf.py status` must succeed
   before you launch; `launch.ps1` preflights this and aborts otherwise.

## Verification (run 2026-11-14)

Two real bugs were found and fixed while verifying, both of which would have silently cost
categories on the night:

1. **Category name mismatch.** The portal calls the reversing category `reverse`, but the agent
   and its prompt used `rev`. `python ctf.py list --category rev` returned `(nothing)`, so the
   rev agent would have printed `CATEGORY rev CLEAR` and never opened a single reverse challenge.
   Fixed with an alias table in `ctf.py` (`rev`/`reversing`/`re` all normalise to `reverse`) and
   the agent prompt now uses the portal's own name.
2. **Skill name mismatch.** The installed skill is `ctf-reverse`, not `ctf-rev`, so the rev agent
   would have found no skill to load. The generated agent now names `ctf-reverse` explicitly.

Also fixed: a crashed agent could leave `submit.gate.lock` behind and deadlock every later
submission; stale locks are now cleared after 60 s.

What the suite covers (`python verify_ctf.py`, 22 checks, mock CTFd, no live submissions):

| Area | Checks |
|---|---|
| Portal reads | status, list filtering, show renders description, pull downloads intact |
| Category aliasing | `rev` finds `reverse` challenges |
| Claims | claim, BUSY for a second agent, re-claim by owner, release, re-claim |
| Submission safety | malformed rejected locally, duplicate refused, 6-attempt cap enforced, resubmit of a solved challenge short-circuits |
| Throttle | two submits at the real 7 s default are actually >= 6.5 s apart |
| Logging | correct flag written to `.ctf/flags.md` |

Agent-level checks (`python verify_agents.py`): all 7 load as `primary`, `steps: 250`,
shell allowed, subagents denied. A live `ctf-rev` agent was then run for real and correctly
executed `ssh kali` (returned `AGENT_VM_OK`) and `python ctf.py list --category reverse`.

Re-run both any time, and run `python ctf.py doctor` before each wave.

### Category names must match the portal

`python ctf.py doctor` prints every portal category, how many are unsolved, and whether an agent
owns it. If a new wave introduces a category no agent covers (say `blockchain`), doctor exits
non-zero and names the orphaned challenges. Add the category to `Categories` in `launch.ps1`,
create `.opencode/agents/ctf-<name>.md`, and add a `ctf-<name>` skill — otherwise nobody picks
it up and it sits unsolved while every agent reports CLEAR.

## Suggested wave routine

At 9 pm when the wave drops:

```powershell
python ctf.py sync                 # ~10s, grabs everything
.\launch.ps1 -Categories web,crypto,rev,forensics
# 2 min later, if pwn/misc/osint appeared:
.\launch.ps1 -Categories pwn,misc,osint
```

Keep one normal OpenCode session open for yourself — that's where you handle anything an agent
releases or hits `CAP_REACHED` on.
