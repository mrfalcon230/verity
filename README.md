# Verity

**Proof-first security. No claim without a working exploit.**

Verity is a local security agent that attacks your project, proves what it found, then patches
it and proves the patch. It reads the source, builds an exploit, runs it against a copy of the
app on loopback, and keeps the server response, a sha256-stamped evidence file and a screenshot
whose rendered DOM matches the claim. Whatever it cannot prove is labelled SUSPECTED instead of
being reported as a vulnerability.

No MCP server, no cloud service, no API key. The agent calls its own tools in-process, and the
whole thing runs on the Python standard library.

## Why another security tool

Most tools in this space end at a suggestion. They print a finding, mark it "high", and leave
the proof, the fix and the re-test to you. Verity inverts that: a finding only exists once an
exploit has actually run, and a fix only exists once a *different* payload fails against the
patched code. That is the whole design, and every rule below follows from it.

## The rules

1. **No claim without an exploit.** A confirmed finding needs a payload that ran, the server
   response, an evidence file with its sha256, and a screenshot verified against the rendered
   DOM.
2. **No fix without a failed re-attack.** The blue team edits the source, the target restarts,
   and the red team comes back with a payload it has not used before. If that still works, the
   patch is recorded as failed.
3. **No cheating.** The attacker has no write tool against the target: HTTP and a browser, that
   is all. The blue team may edit application files inside the target copy, and may not widen an
   allowlist or mark anything "accepted".
4. **Loopback only.** Any target that is not on `127.0.0.0/8` is refused before a byte leaves
   the machine (`verity/scope.py`).
5. **Unproven means SUSPECTED.** There are no "likely" findings. A claim is either proven with
   artifacts on disk or labelled as a hypothesis with the reason it could not be tested.

## How a run works

1. **Stack detection.** Python, Node, PHP/Laravel or Next.js, then the target is started on a
   free loopback port with its own log.
2. **Recon.** Routes come from the framework itself (for Laravel, `php artisan route:list
   --json`), not from grepping for middleware.
3. **Static pass.** 29 rules over PHP, Next.js, JavaScript and Python, plus dependency parsing
   (`composer.lock`, `package.json`, `requirements.txt`) and an OSV lookup for published CVEs.
4. **Attack.** The red team turns a hit into a payload, sends it, reads the response, and writes
   the evidence.
5. **Chains.** Low-severity findings that combine into a critical impact are proven end to end.
6. **Patch.** The blue team edits the source in the target copy, lints it (`php -l`, compile
   checks), and restarts the app on a fresh port.
7. **Re-attack.** The same class of attack, a different payload. Success here means the patch
   failed.
8. **Review.** An independent reviewer re-runs the attack itself and its verdict overrides the
   defender's.
9. **Report.** One self-contained HTML file, bilingual, with the evidence inlined.

## Roles

| Component | File | What it does |
|---|---|---|
| Orchestrator | `verity/duel.py` | Runs rounds: red, chains, blue, red again, until a full sweep confirms nothing new |
| Red, white-box | `verity/red.py` | Reads source, applies the static rules, builds and runs exploits |
| Red, black-box | `verity/blackbox.py` | Separate process that gets only a URL: crawls `robots.txt`, the JS bundle and `/api` |
| Logic analyst | `verity/patterns.py` | Six patterns taken from published research, applied to a live target |
| Fuzzer | `verity/fuzzer.py` | Aggressive black-box pass over a running target |
| Blue | `verity/blue.py`, `patches*.py` | Real source patches, lint, restart, re-attack with a different payload |
| Chains | `verity/chains.py` | Links low-severity findings into a proven critical impact |
| Proof gate | `verity/verify.py` | Named, falsifiable checks that re-read artifacts from disk |
| Evidence | `verity/evidence.py` | Every artifact stored with its sha256 in an index |
| Screenshots | `verity/shot.py` | Headless Chrome; a shot is kept only if the rendered DOM shows the claim |
| Reviewer | `verity/reviewer.py` | Independent re-run of the attack, with veto power |
| Manager | `verity/manager.py` | Decides when the sweep is exhausted, and says so explicitly |
| HR | `verity/hr.py` | Scores each agent: repeated attempts, unproven claims, error rate |
| Quality | `verity/quality.py` | App defects that are not vulnerabilities, kept out of the security report |
| Report | `verity/report.py` | Bilingual (AR/EN) single-file HTML |

## Install

Python 3.10 or newer. Nothing else is required:

```bash
git clone https://github.com/mrfalcon230/verity.git
cd verity
python3 -m verity scan --project /path/to/project     # no install needed
```

Or install the `verity` command:

```bash
pip install -e .
verity --help
```

Optional, only for the parts that shell out:

| Needs | For |
|---|---|
| Google Chrome or Chromium | screenshot proof (`verity/shot.py`) |
| `php` + `composer` | running a PHP or Laravel target |
| `node` | running a Node target |

## Quick start

```bash
# static pass, no target started
python3 -m verity scan --project /path/to/project

# the full red/blue duel against a local target
python3 -m verity duel --target /path/to/project --rounds 2

# black-box only, against an app you already have running on loopback
python3 -m verity blackbox --base-url http://127.0.0.1:8099 --run-dir /tmp/bb

# re-render a finished run in English
python3 -m verity report --run-dir runs/duel-<id> --lang en
```

The report language defaults to Arabic; `--lang en` switches it. `--silent` keeps the console
quiet, and `--background` detaches the run and prints its PID.

### The one command

```bash
python3 -m verity duel --target /path/to/project
```

Point it at a local project and it detects the stack, starts the app itself, runs every role,
and writes the report to `runs/duel-<timestamp>/report.html`. `examples/run.sh /path/to/project`
is the same thing with the defaults filled in.

### When it stops

The loop does not run until it gets bored. It stops when the **manager** says the work is
exhausted: every vector available for this target has been tried, the blind pass has run, and
the last round produced nothing new. Anything still open is recorded as open with its reason,
and the report says "exhausted" or "still open" plainly.

## Verdicts

| Verdict | Meaning |
|---|---|
| **CONFIRMED** | An exploit ran, the response proves impact, evidence is on disk and the screenshot was verified |
| **SUSPECTED** | The pattern is there, but no working exploit yet. Reported as a hypothesis, never as a vulnerability |
| **NOT_TESTABLE** | The path could not be exercised: broken app code, a 419, a dead server. Recorded with the reason |

A 403 on a row that does not exist proves nothing, and a 500 from the app's own broken code is
not a vulnerability. Both are recorded as NOT_TESTABLE, and app defects go to the separate
quality report instead.

## Skills library

`knowledge/skills-library/` holds **1,210 skills** vendored from **18 open-source
repositories**, in **12 sections**:

| Section | Skills | Section | Skills |
|---|---|---|---|
| security | 408 | build | 117 |
| engineering | 197 | quality | 60 |
| performance | 149 | planning | 40 |
| review | 126 | payloads | 36 |
| design | 26 | frontend-ui | 25 |
| payment | 17 | anti-ai-trace | 9 |

Every file is a verbatim copy of an upstream skill with a header recording its source URL,
license and last upstream commit. The licenses are MIT (281), Apache-2.0 (819) and CC-BY-SA-4.0
(110); the full list is in `NOTICE`, and `knowledge/skills-library/index.json` is the
machine-readable index, including the repositories that were skipped because their license could
not be established.

```bash
python3 -m verity skills --section payment --search webhook
```

## Layers

`verity/layers/` holds non-security layers that sit under the core: `delta`, `arena`,
`designkit`, `visualqa`, `guard`, `performance` and friends. They can measure, describe and
compare. They may not raise a security verdict; that happens in `verify.py` only.

```bash
python3 -m verity layers delta start /path/to/app
```

The difference from the rest of the field: other tools comment, Verity requests changes, and the
request is backed by a re-test rather than an opinion. That gate lives in `verity/verify.py`,
with `verity/reviewer.py` holding the veto.

## What a run leaves on disk

```
runs/duel-<timestamp>/
  report.html            # final report, bilingual, screenshots inlined
  duel.json              # everything: rounds, findings, attempts, evidence
  attempts.jsonl         # one line per attempt: who, which round, what happened
  evidence/              # evidence files, screenshots, rendered DOM
  evidence-index.json    # every file with its sha256
  target.log             # the target server's own log
  target/                # the target copy, after patching
```

## Repository layout

| Path | What is in it |
|---|---|
| `verity/` | The engine: 32 modules, one per role or subsystem, plus `verity/layers/` |
| `knowledge/skills-library/` | The 1,210 vendored skills, 12 sections, with `index.json` and `INDEX.md` |
| `knowledge/methodology.json` | The six logic patterns and their published sources |
| `examples/run.sh` | The one-command entry point: `./examples/run.sh /path/to/project` |
| `scripts/verify_publish.py` | Fails if anything private or unlicensed would be committed; run it before publishing |
| `tools/selftest.py` | Self-test over the two bundled labs, expects a failed re-attack after patching |

The labs (`targets/lab`, `targets/node-api`) are not published. They are local test apps with
deliberate vulnerabilities, and they do not belong in a public repository; `tools/selftest.py`
expects them to exist if you keep a private copy.

## Honest limits

- The static rules are a small readable set (29 rules), not a full dataflow engine.
- Exploit templates cover the classes the labs exercise. A target that needs a different
  technique is reported as SUSPECTED, not confirmed.
- The decision logic is deterministic heuristics, with no LLM in the loop: same target, same
  result. Nothing here calls an API or needs a key.
- The lab's dashboard prints its own session id, which is how a screenshot is tied to the
  session that produced it.

## Scope and safety

Verity is for your own code, on your own machine. `verity/scope.py` refuses every target outside
`127.0.0.0/8` before a single byte is sent, and `SECURITY.md` says not to remove that check.
Running it against systems you do not own is not what it is built for and not something the
project supports.

## License

MIT, see `LICENSE`. The vendored skills keep their own licenses, listed in `NOTICE`.
