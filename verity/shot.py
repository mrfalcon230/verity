"""Headless-browser screenshots, used as visual proof.

Chrome runs with its own throwaway profile, no GPU, no sandbox and no
window; nothing is drawn on the user's screen.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from typing import Any

CHROME_CANDIDATES = (
    "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome",
)


def find_chrome() -> str | None:
    for name in CHROME_CANDIDATES:
        path = shutil.which(name)
        if path:
            return path
    return None


def capture(url: str, out_path: str, *, width: int = 1280, height: int = 860,
            timeout: float = 20.0, profile_dir: str | None = None,
            virtual_time_ms: int = 2500) -> dict[str, Any]:
    chrome = find_chrome()
    if not chrome:
        return {"ok": False, "error": "no chrome binary found", "path": ""}
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    profile = profile_dir or tempfile.mkdtemp(prefix="cdx-chrome-")
    cmd = [
        chrome, "--headless=new", "--no-sandbox", "--disable-gpu",
        "--disable-dev-shm-usage", "--hide-scrollbars", "--mute-audio",
        "--no-first-run", "--no-default-browser-check", "--disable-crash-reporter",
        f"--window-size={width},{height}",
        f"--user-data-dir={profile}",
        f"--virtual-time-budget={virtual_time_ms}",
        f"--screenshot={out_path}",
        url,
    ]
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "chrome timed out", "path": ""}
    ok = os.path.exists(out_path) and os.path.getsize(out_path) > 1200
    return {
        "ok": ok,
        "path": out_path if ok else "",
        "bytes": os.path.getsize(out_path) if os.path.exists(out_path) else 0,
        "error": "" if ok else proc.stderr.decode("utf-8", "replace")[-400:],
    }


def dump_dom(url: str, *, timeout: float = 20.0, profile_dir: str | None = None,
             virtual_time_ms: int = 2500) -> dict[str, Any]:
    chrome = find_chrome()
    if not chrome:
        return {"ok": False, "dom": "", "error": "no chrome binary found"}
    profile = profile_dir or tempfile.mkdtemp(prefix="cdx-chrome-")
    cmd = [
        chrome, "--headless=new", "--no-sandbox", "--disable-gpu",
        "--disable-dev-shm-usage", "--mute-audio",
        "--no-first-run", "--no-default-browser-check", "--disable-crash-reporter",
        f"--user-data-dir={profile}", f"--virtual-time-budget={virtual_time_ms}",
        "--dump-dom", url,
    ]
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "dom": "", "error": "chrome timed out"}
    dom = proc.stdout.decode("utf-8", "replace")
    return {"ok": bool(dom.strip()), "dom": dom,
            "error": "" if dom.strip() else proc.stderr.decode("utf-8", "replace")[-400:]}


_STATE = {"checked": False, "ok": True, "reason": ""}


def available(force: bool = False) -> dict:
    """One cheap health check per process: if Chrome cannot render, the run
    says so and keeps going with response evidence instead of stalling."""
    global _STATE
    if _STATE["checked"] and not force:
        return _STATE
    probe = os.path.join(tempfile.gettempdir(), "cdx-health.png")
    result = capture("data:text/html,<h1>ok</h1>", probe, timeout=15.0, virtual_time_ms=200)
    _STATE = {"checked": True, "ok": bool(result.get("ok")),
              "reason": "" if result.get("ok") else (result.get("error", "") or "render failed")}
    return _STATE


def capture_verified(url: str, out_path: str, expect: tuple[str, ...] = (), **kwargs) -> dict:
    """Capture, then prove the picture shows what the claim says it shows.

    The rendered DOM is checked for every expected marker. A screenshot that
    fails the check is deleted, so it can never become evidence.
    """
    health = available()
    if not health["ok"]:
        return {"ok": False, "path": "", "missing": list(expect),
                "error": f"browser unavailable: {health['reason'][:200]}", "dom_excerpt": ""}
    dom = dump_dom(url, virtual_time_ms=kwargs.pop("virtual_time_ms", 2500))
    body = dom.get("dom", "")
    missing = [item for item in expect if item not in body]
    cap = capture(url, out_path, **kwargs)
    ok = bool(cap.get("ok")) and not missing
    if not ok and os.path.exists(out_path):
        try:
            os.remove(out_path)
        except OSError:
            pass
    return {
        "ok": ok,
        "path": out_path if ok else "",
        "missing": missing,
        "error": cap.get("error", "") or (f"page did not show {missing}" if missing else ""),
        "dom_excerpt": body[:4000],
    }
