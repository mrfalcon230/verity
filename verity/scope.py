"""Scope enforcement.

V3 keeps the V2 constraint: the agent may only ever talk to loopback
targets. Every network call in the agent goes through assert_in_scope()
first, and the check resolves DNS so a hostname cannot smuggle a public
address past it.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

_LOOPBACK_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


class OutOfScope(Exception):
    """Raised when a target is not on loopback."""


def _is_loopback_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    return any(ip in net for net in _LOOPBACK_NETS)


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip("[]").lower()
    if h in ("localhost", "localhost.localdomain", "ip6-localhost"):
        return True
    if _is_loopback_ip(h):
        return True
    try:
        infos = socket.getaddrinfo(h, None)
    except (socket.gaierror, UnicodeError):
        return False
    addrs = {info[4][0] for info in infos}
    return bool(addrs) and all(_is_loopback_ip(a) for a in addrs)


def assert_in_scope(url: str) -> str:
    """Return the url unchanged, or raise OutOfScope."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise OutOfScope(f"scheme not allowed: {parts.scheme!r} (http/https only)")
    if not is_loopback_host(parts.hostname):
        raise OutOfScope(
            f"target {parts.hostname!r} is not loopback - V3 is local-only by design"
        )
    return url


def port_open(host: str, port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])
