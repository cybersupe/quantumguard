"""Outbound network guard: SSRF protection for every user-supplied host."""

import ipaddress
import re
import socket

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])$"
)
_REPO_RE = re.compile(
    r"^https://(?:www\.)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$"
)


class BlockedTarget(ValueError):
    """Target is malformed, unresolvable or not on the public internet."""


def normalize_domain(value: str) -> str:
    """Reduce user input to a bare public DNS name. IP literals and ports are refused."""
    host = re.sub(r"^https?://", "", (value or "").strip().lower()).split("/")[0].rstrip(".")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise BlockedTarget("Enter a valid domain name")
    if not _HOST_RE.match(host):
        raise BlockedTarget("Enter a valid domain name, such as example.com")
    return host


def is_public_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    # Unwrap forms that smuggle an IPv4 address inside IPv6
    if ip.version == 6:
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is None and ip in ipaddress.ip_network("64:ff9b::/96"):
            embedded = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            return is_public_ip(str(embedded))
    return ip.is_global and not ip.is_multicast


def resolve_public(host: str, port: int) -> list[str]:
    """Resolve once and return the addresses. Refuse if ANY of them is not public.

    Callers must connect to a returned address, never to the name again: a second
    lookup could return a different, internal address (DNS rebinding).
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise BlockedTarget(f"Cannot resolve: {host}")
    addresses = list(dict.fromkeys(info[4][0] for info in infos))
    if not addresses or not all(is_public_ip(a) for a in addresses):
        raise BlockedTarget("URL resolves to a private address")
    return addresses


def connect_public(host: str, port: int, timeout: float = 10) -> socket.socket:
    last_error: OSError = OSError("no address")
    for address in resolve_public(host, port)[:3]:
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            last_error = exc
    raise last_error


def parse_github_url(url: str) -> tuple[str, str]:
    match = _REPO_RE.match((url or "").strip())
    if not match or match.group(2) in {".", ".."}:
        raise BlockedTarget("Invalid GitHub URL")
    return match.group(1), match.group(2)
