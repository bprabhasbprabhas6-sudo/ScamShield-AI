"""SSRF hardening tests for the URL inspector."""

from __future__ import annotations

from scamshield.intel.safe_fetch import (
    _validate_target,
    inspect_url,
    is_public_ip,
    resolve_host,
)


def test_public_ip_allowlist() -> None:
    assert is_public_ip("8.8.8.8")
    assert is_public_ip("1.1.1.1")
    assert is_public_ip("2606:4700:4700::1111")


def test_private_and_reserved_addresses_are_blocked() -> None:
    for value in (
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",  # cloud metadata
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "not-an-ip",
    ):
        assert not is_public_ip(value), value


def test_validate_target_rejects_non_http_schemes() -> None:
    observation, *_ = _validate_target("ftp://example.com/file", 2.0)
    assert observation is not None
    assert "not allowed" in observation.blocked_reason


def test_validate_target_rejects_missing_host_and_bad_ports() -> None:
    observation, *_ = _validate_target("http:///path", 2.0)
    assert observation is not None
    assert observation.blocked_reason == "Missing hostname"

    observation, *_ = _validate_target("http://example.com:99999/", 2.0)
    assert observation is not None
    assert observation.blocked_reason == "Invalid port"


def test_validate_target_blocks_private_ip_literals() -> None:
    observation, host, ip, port = _validate_target("http://169.254.169.254/latest/meta-data", 2.0)
    assert observation is not None
    assert "non-public address" in observation.blocked_reason
    assert host == "169.254.169.254"
    assert ip == "" and port == 0


def test_inspect_url_passive_mode_never_fetches() -> None:
    observation = inspect_url("https://8.8.8.8/", allow_fetch=False)
    assert observation.resolves is True
    assert observation.resolved_ips == ("8.8.8.8",)
    assert observation.http_status is None


def test_inspect_url_blocks_loopback_even_when_fetch_allowed() -> None:
    observation = inspect_url("http://127.0.0.1/admin", allow_fetch=True)
    assert "non-public address" in observation.blocked_reason


def test_resolve_host_invalid_domain() -> None:
    addresses, error = resolve_host("this-host-should-not-exist.invalid", timeout=1.0)
    assert addresses == []
    assert error
