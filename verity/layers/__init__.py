"""Non-security layers absorbed from Verity V8.

V8 shipped design, visual-QA, delta and benchmark tooling but no proof gate.
These modules are copied verbatim (imports adjusted) and sit *under* the
security core:

  - The security core's rule wins every conflict: no claim without a working
    exploit, and no "fixed" without a failed re-attack.
  - A layer may describe, measure or compare. It may never upgrade a finding's
    verdict. Only verity.verify does that.
  - Each module keeps V8's own limits (e.g. visual diff counts pixels; it does
    not judge design quality).

Provenance: Verity V8 package: arena.py, guard.py, performance.py,
designkit.py, visualqa.py, delta.py.
"""
