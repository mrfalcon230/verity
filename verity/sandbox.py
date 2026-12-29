"""Silent execution layer.

Everything the agent spawns (target server, shell commands, chrome) goes
through here so one place owns: no console windows, rlimits, niceness,
process groups, and clean teardown.
"""
from __future__ import annotations

import os
import resource
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any

from .scope import port_open

DEFAULT_LIMITS = {
    "as_bytes": 1536 * 1024 * 1024,  # 1.5 GB address space per child
    "cpu_seconds": 900,
    "nice": 10,
    "nofile": 1024,
}


def _limiter(limits: dict[str, int]):
    as_bytes = limits.get("as_bytes", DEFAULT_LIMITS["as_bytes"])
    cpu = limits.get("cpu_seconds", DEFAULT_LIMITS["cpu_seconds"])
    nice = limits.get("nice", DEFAULT_LIMITS["nice"])
    nofile = limits.get("nofile", DEFAULT_LIMITS["nofile"])

    def _inner() -> None:
        for res, value in (
            (resource.RLIMIT_AS, as_bytes),
            (resource.RLIMIT_CPU, cpu),
            (resource.RLIMIT_NOFILE, nofile),
            (resource.RLIMIT_CORE, 0),
        ):
            try:
                resource.setrlimit(res, (value, value))
            except (ValueError, OSError):
                pass
        try:
            os.nice(nice)
        except OSError:
            pass

    return _inner


def run(
    cmd: list[str] | str,
    *,
    cwd: str | None = None,
    timeout: float = 120.0,
    env: dict[str, str] | None = None,
    limits: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Run a command with limits, capturing output. Never opens a window."""
    merged = {**DEFAULT_LIMITS, **(limits or {})}
    shell = isinstance(cmd, str)
    started = time.monotonic()
    child_env = {**os.environ, **(env or {})}
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=child_env,
            shell=shell,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=_limiter(merged),
        )
        return {
            "ok": proc.returncode == 0,
            "rc": proc.returncode,
            "stdout": proc.stdout.decode("utf-8", "replace"),
            "stderr": proc.stderr.decode("utf-8", "replace"),
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "cmd": cmd if isinstance(cmd, str) else " ".join(cmd),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "ok": False,
            "rc": -9,
            "stdout": (exc.stdout or b"").decode("utf-8", "replace") if exc.stdout else "",
            "stderr": f"timeout after {timeout}s",
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "cmd": cmd if isinstance(cmd, str) else " ".join(cmd),
        }
    except FileNotFoundError as exc:
        return {"ok": False, "rc": 127, "stdout": "", "stderr": str(exc), "elapsed_ms": 0,
                "cmd": cmd if isinstance(cmd, str) else " ".join(cmd)}


@dataclass
class ServerHandle:
    pid: int
    port: int
    log_path: str
    cmd: list[str]
    started_at: float = field(default_factory=time.time)
    _log_file: Any = None

    def alive(self) -> bool:
        try:
            os.kill(self.pid, 0)
            return True
        except OSError:
            return False

    def stop(self, timeout: float = 5.0) -> None:
        if not self.alive():
            return
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(os.getpgid(self.pid), sig)
            except OSError:
                try:
                    os.kill(self.pid, sig)
                except OSError:
                    pass
            deadline = time.time() + timeout / 2
            while time.time() < deadline:
                if not self.alive():
                    break
                time.sleep(0.05)
            if not self.alive():
                break
        if self._log_file:
            try:
                self._log_file.close()
            except OSError:
                pass

    def as_dict(self) -> dict[str, Any]:
        return {"pid": self.pid, "port": self.port, "log_path": self.log_path,
                "cmd": self.cmd, "alive": self.alive()}


def start_server(
    cmd: list[str],
    *,
    cwd: str,
    port: int,
    log_path: str,
    env: dict[str, str] | None = None,
    wait_seconds: float = 30.0,
    host: str = "127.0.0.1",
) -> tuple[ServerHandle | None, dict[str, Any]]:
    """Start a local server with stdio detached to a log file, wait for the port."""
    os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
    log = open(log_path, "ab", buffering=0)
    child_env = {**os.environ, "PYTHONUNBUFFERED": "1", **(env or {})}
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            preexec_fn=_limiter(DEFAULT_LIMITS),
        )
    except OSError as exc:
        log.close()
        return None, {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    deadline = time.time() + wait_seconds
    while time.time() < deadline:
        if port_open(host, port):
            return ServerHandle(pid=proc.pid, port=port, log_path=log_path, cmd=cmd,
                                _log_file=log), {"ok": True, "port": port, "pid": proc.pid}
        if proc.poll() is not None:
            break
        time.sleep(0.15)
    tail = ""
    try:
        with open(log_path, "rb") as handle:
            tail = handle.read()[-2000:].decode("utf-8", "replace")
    except OSError:
        pass
    handle = ServerHandle(pid=proc.pid, port=port, log_path=log_path, cmd=cmd, _log_file=log)
    handle.stop()
    return None, {"ok": False, "error": "server did not open its port", "log_tail": tail}


def daemonize(log_path: str) -> int:
    """Detach into the background (silent mode). Returns pid of the worker."""
    os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid > 0:
        os.close(write_fd)
        with os.fdopen(read_fd) as handle:
            child = handle.read().strip()
        return int(child or 0)
    # first child
    os.close(read_fd)
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    # grandchild: the worker
    devnull = os.open(os.devnull, os.O_RDONLY)
    log = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    os.dup2(devnull, 0)
    os.dup2(log, 1)
    os.dup2(log, 2)
    os.close(devnull)
    os.close(log)
    os.write(write_fd, str(os.getpid()).encode())
    os.close(write_fd)
    return 0


def health(pid: int) -> dict[str, Any]:
    alive = False
    try:
        os.kill(pid, 0)
        alive = True
    except OSError:
        alive = False
    return {"pid": pid, "alive": alive}


def python_exe(root: str) -> str:
    """Prefer a project venv interpreter so pinned (vulnerable) versions are used."""
    for rel in (".venv/bin/python", "venv/bin/python", "env/bin/python"):
        candidate = os.path.join(root, rel)
        if os.path.isfile(candidate):
            return candidate
    return sys.executable
