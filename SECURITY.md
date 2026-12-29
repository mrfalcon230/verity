# Security policy

## Scope

Verity is a local-only tool. `verity/scope.py` refuses any target that is not on 127.0.0.0/8 before a single byte is sent. Do not remove that check.

## Reporting a problem in this tool

Open a private security advisory on the repository. Do not open a public issue for a working exploit. Include the command you ran, the run directory, and the smallest reproduction you have.

## What this tool will not do

- It will not claim a vulnerability without a working exploit and evidence on disk.
- It will not mark a fix as effective without a failed re-attack using a different payload.
- It will not scan anything outside loopback.

## Secrets

`.env`, keys, screenshots and run output are excluded by `.gitignore` and by `scripts/verify_publish.py`. If you believe a secret was committed, rotate it first, then tell us.
