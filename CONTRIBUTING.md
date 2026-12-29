# Contributing

## Adding a skill

1. It must be **read, not guessed**. A skill that is only a name is worse than no skill.
2. It must have a **clear license**. No license file, no entry. CC-BY-SA and Apache-2.0 are fine; record them per file.
3. Every vendored file carries a header with: source URL, license, upstream last push date.
4. Put it in `knowledge/skills-library/<section>/<id>/SKILL.md` and add the entry to `knowledge/skills-library/index.json` (`vendored: true`).
5. Run `python3 scripts/verify_publish.py`. It must pass.

## Adding a source repository

Add it to NOTICE with repo, license, last commit date and files copied. No license means no vendoring - it may only be listed as a verified reference.

## The rule that never bends

No claim without a working exploit, and no "fixed" without a failed re-attack. Only `verity/verify.py` decides a verdict.
