"""SSRF-hardened URL inspector.

Threat model
------------
The application accepts arbitrary URLs from untrusted users. Fetching them
naively from the API process would expose internal networks, cloud metadata
endpoints (169.254.169.254) and local services.

Mitigations implemented here
----------------------------
* only ``http``/``https`` schemes
* hostname resolved first; every resolved address must be public
* the connection is *pinned* to the validated IP while TLS SNI / certificate
  validation still uses the real hostname (blocks DNS-rebinding races)
* redirects are followed manually, re-validating every hop
* hard limits on redirects, wall-clock time, response size and content type
* fetching is disabled by default (``SCAMSHIELD_ALLOW_LIVE_FETCH``)

In production this belongs in an isolated worker with egress filtering.
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from ..config import settings
from ..detection.rules import NetworkObservation
from ..detection.types import IntelHit  # noqa: F401  (re-exported for convenience)

BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "2001:db8::/32",
        "64:ff9b::/96",
    )
)

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_ALLOWED_CONTENT = ("text/html", "text/plain", "application/xhtml+xml")


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return False
    if ip.is_reserved or ip.is_unspecified:
        return False
    return not any(ip in network for network in BLOCKED_NETWORKS)


def resolve_host(host: str, timeout: float | None = None) -> tuple[list[str], str]:
    """Resolve ``host`` to addresses using dnspython, then the system resolver."""
    timeout = timeout or settings.url_fetch_timeout
    addresses: list[str] = []
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = min(timeout, 3.0)
        for record_type in ("A", "AAAA"):
            try:
                answers = resolver.resolve(host, record_type, raise_on_no_answer=False)
                for answer in answers or ():
                    addresses.append(str(answer))
            except Exception:
                continue
    except Exception:
        pass

    if not addresses:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            addresses = [info[4][0] for info in infos]
        except (socket.gaierror, UnicodeError):
            return [], "Domain did not resolve"

    unique: list[str] = []
    for addr in addresses:
        if addr not in unique:
            unique.append(addr)
    return unique, ""


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a fixed IP with hostname-based SNI + cert checks."""

    def __init__(self, host: str, ip: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip

    def connect(self) -> None:  # pragma: no cover - network path
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self) -> None:  # pragma: no cover - network path
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


def _validate_target(url: str, timeout: float) -> tuple[NetworkObservation | None, str, str, int]:
    """Return (observation_on_failure, host, ip, port)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return NetworkObservation(blocked_reason="Malformed URL"), "", "", 0
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return NetworkObservation(blocked_reason=f"Scheme '{scheme}' is not allowed"), "", "", 0
    host = parts.hostname or ""
    if not host:
        return NetworkObservation(blocked_reason="Missing hostname"), "", "", 0
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        return NetworkObservation(blocked_reason="Invalid port"), "", "", 0

    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
        resolve_error = ""
    except ValueError:
        addresses, resolve_error = resolve_host(host, timeout)

    if not addresses:
        return (
            NetworkObservation(hostname=host, resolves=False, error=resolve_error or "DNS failure"),
            host,
            "",
            0,
        )
    blocked = [addr for addr in addresses if not is_public_ip(addr)]
    if blocked:
        return (
            NetworkObservation(
                hostname=host,
                resolves=True,
                resolved_ips=tuple(addresses),
                blocked_reason=f"{host} resolves to non-public address {blocked[0]}",
            ),
            host,
            "",
            0,
        )
    return None, host, addresses[0], port


def inspect_url(url: str, *, allow_fetch: bool | None = None) -> NetworkObservation:
    """Resolve (and optionally fetch) a URL inside the safety envelope."""
    allow_fetch = settings.allow_live_url_fetch if allow_fetch is None else allow_fetch
    timeout = settings.url_fetch_timeout
    observation, host, ip, port = _validate_target(url, timeout)
    if observation is not None:
        return observation

    resolved_ips: tuple[str, ...] = (ip,)
    if not allow_fetch:
        # Passive mode: DNS only. Deliberately does not contact the host.
        return NetworkObservation(hostname=host, resolves=True, resolved_ips=resolved_ips)

    if not settings.dns_lookup_enabled:
        return NetworkObservation(hostname=host, resolves=True, resolved_ips=resolved_ips)

    deadline = time.monotonic() + timeout * (settings.url_max_redirects + 1)
    chain: list[str] = []
    current = url
    for _hop in range(settings.url_max_redirects + 1):
        if time.monotonic() > deadline:
            return NetworkObservation(
                hostname=host,
                resolves=True,
                resolved_ips=resolved_ips,
                redirect_chain=tuple(chain),
                error="Inspection deadline exceeded",
            )
        failure, hop_host, hop_ip, hop_port = _validate_target(current, timeout)
        if failure is not None:
            failure.redirect_chain = tuple(chain)
            return failure
        try:
            status, headers, body, tls_valid = _fetch_once(current, hop_host, hop_ip, hop_port, timeout)
        except ssl.SSLCertVerificationError as exc:
            return NetworkObservation(
                hostname=hop_host,
                resolves=True,
                resolved_ips=(hop_ip,),
                redirect_chain=tuple(chain),
                tls_valid=False,
                final_url=current,
                error=f"TLS verification failed: {exc.reason or 'invalid certificate'}",
            )
        except (TimeoutError, socket.timeout):
            return NetworkObservation(
                hostname=hop_host,
                resolves=True,
                resolved_ips=(hop_ip,),
                redirect_chain=tuple(chain),
                final_url=current,
                error="Request timed out",
            )
        except (OSError, http.client.HTTPException) as exc:
            return NetworkObservation(
                hostname=hop_host,
                resolves=True,
                resolved_ips=(hop_ip,),
                redirect_chain=tuple(chain),
                final_url=current,
                error=f"Connection failed: {exc.__class__.__name__}",
            )

        location = headers.get("location", "")
        if status in {301, 302, 303, 307, 308} and location:
            chain.append(current)
            current = urljoin(current, location)
            continue

        title = ""
        match = _TITLE_RE.search(body)
        if match:
            title = re.sub(rb"\s+", b" ", match.group(1)).decode("utf-8", "ignore").strip()[:200]
        return NetworkObservation(
            hostname=hop_host,
            resolves=True,
            resolved_ips=(hop_ip,),
            http_status=status,
            final_url=current,
            redirect_chain=tuple(chain),
            title=title,
            tls_valid=tls_valid,
        )

    return NetworkObservation(
        hostname=host,
        resolves=True,
        resolved_ips=resolved_ips,
        redirect_chain=tuple(chain),
        error="Too many redirects",
    )


def _fetch_once(url: str, host: str, ip: str, port: int, timeout: float) -> tuple[int, dict, bytes, bool | None]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    headers = {
        "Host": host if port in (80, 443) else f"{host}:{port}",
        "User-Agent": settings.user_agent,
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.1",
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    if scheme == "https":
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(host, ip, port, timeout, context)
        tls_valid: bool | None = True
    else:
        conn = _PinnedHTTPConnection(host, ip, port, timeout)
        tls_valid = None

    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        content_type = (response.getheader("content-type") or "").split(";")[0].strip().lower()
        if content_type and content_type not in _ALLOWED_CONTENT:
            # Do not pull arbitrary binary payloads into the app process.
            return response.status, {k.lower(): v for k, v in response.getheaders()}, b"", tls_valid
        body = response.read(settings.url_max_bytes)
        header_map = {k.lower(): v for k, v in response.getheaders()}
        return response.status, header_map, body, tls_valid
    finally:
        conn.close()
