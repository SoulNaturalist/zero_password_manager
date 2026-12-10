"""
Client-IP resolution behind reverse proxies (X-Forwarded-For).

The brute-force lockout, the failed-attempt counter and the /login rate
limiter are all keyed on the client IP. When the immediate peer is a trusted
proxy, the real client is the RIGHTMOST X-Forwarded-For hop that is not
itself a trusted proxy. Everything to the left of it was supplied by the
client and must never be used, otherwise the caller picks the key that the
lockout counts against (and can pick a whitelisted address such as
127.0.0.1 to never be counted at all).
"""
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from server.config import settings
from server.main import app
from server.utils import get_client_ip

pytestmark = pytest.mark.security

STRONG_PASSWORD = "Correct-Horse-Battery-77!"
PROXY = "127.0.0.1"          # default TRUSTED_PROXY_RANGES and WHITELIST_IPS
REAL_CLIENT = "203.0.113.50"  # what the proxy appends for the attacker


def _request(client_host: str, xff: str | list[str] | None) -> Request:
    if xff is None:
        lines = []
    else:
        lines = [xff] if isinstance(xff, str) else xff
    headers = [(b"x-forwarded-for", v.encode()) for v in lines]
    return Request({
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": headers,
        "client": (client_host, 12345),
        "scheme": "http",
        "server": ("testserver", 80),
        "query_string": b"",
    })


# --------------------------------------------------------------------------
# Unit: get_client_ip
# --------------------------------------------------------------------------

def test_spoofed_leftmost_hop_is_ignored():
    # Client sent "X-Forwarded-For: 198.51.100.7"; nginx appended the real peer.
    req = _request(PROXY, f"198.51.100.7, {REAL_CLIENT}")
    assert get_client_ip(req) == REAL_CLIENT


def test_spoofed_whitelisted_address_is_ignored():
    # Spoofing a whitelisted IP must not make the caller exempt from lockout.
    req = _request(PROXY, f"127.0.0.1, {REAL_CLIENT}")
    assert get_client_ip(req) == REAL_CLIENT


def test_separate_header_lines_are_joined_in_order():
    # HAProxy `option forwardfor` adds its own line after the client's:
    #   x-forwarded-for: 127.0.0.1        <- client-supplied
    #   x-forwarded-for: 203.0.113.50     <- added by the proxy
    req = _request(PROXY, ["127.0.0.1", REAL_CLIENT])
    assert get_client_ip(req) == REAL_CLIENT


def test_chain_of_trusted_proxies_resolves_to_real_client(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXY_RANGES", ["127.0.0.1", "10.0.0.0/8"])
    # client -> edge proxy 10.0.0.5 -> local nginx 127.0.0.1 -> app
    req = _request(PROXY, f"198.51.100.7, {REAL_CLIENT}, 10.0.0.5")
    assert get_client_ip(req) == REAL_CLIENT


def test_untrusted_peer_header_is_ignored():
    req = _request("192.0.2.10", f"127.0.0.1, {REAL_CLIENT}")
    assert get_client_ip(req) == "192.0.2.10"


def test_all_hops_trusted_returns_leftmost(monkeypatch):
    monkeypatch.setattr(settings, "TRUSTED_PROXY_RANGES", ["127.0.0.1", "10.0.0.0/8"])
    req = _request(PROXY, "10.0.0.9, 10.0.0.5")
    assert get_client_ip(req) == "10.0.0.9"


def test_invalid_rightmost_hop_does_not_fall_through_to_spoofed_hops():
    # A malformed hop added downstream of the client ends the walk; we must
    # not skip it and land on client-controlled values further left.
    req = _request(PROXY, "198.51.100.7, not-an-ip")
    assert get_client_ip(req) == PROXY


# --------------------------------------------------------------------------
# End-to-end: the lockout behind a trusted proxy
# --------------------------------------------------------------------------

@pytest.fixture()
def proxied_client(client):
    """TestClient whose TCP peer is the local reverse proxy (127.0.0.1)."""
    from server.auth.router import rate_limiter
    rate_limiter.locks.clear()
    with TestClient(app, client=(PROXY, 50000)) as c:
        yield c
    rate_limiter.locks.clear()


def _login(c, password, xff):
    return c.post(
        "/login",
        json={"login": "victim", "password": password},
        headers={"X-Forwarded-For": xff},
    )


def test_rotating_spoofed_xff_still_locks_out_real_client(proxied_client):
    c = proxied_client
    assert c.post("/register", json={"login": "victim", "password": STRONG_PASSWORD}).status_code == 201

    statuses = []
    for i in range(4):
        r = _login(c, "wrong-password", f"10.9.9.{i}, {REAL_CLIENT}")
        statuses.append(r.status_code)

    r = _login(c, STRONG_PASSWORD, f"10.9.9.99, {REAL_CLIENT}")
    assert r.status_code == 429, (statuses, r.status_code, r.text)
    assert r.json()["detail"] == "IP temporarily blocked"


def test_spoofed_whitelisted_xff_does_not_bypass_lockout(proxied_client, db_session):
    from server.models import FailedAttempt

    c = proxied_client
    assert c.post("/register", json={"login": "victim", "password": STRONG_PASSWORD}).status_code == 201

    for _ in range(4):
        _login(c, "wrong-password", f"127.0.0.1, {REAL_CLIENT}")

    counted = {a.ip: a.count for a in db_session.query(FailedAttempt).all()}
    assert counted.get(REAL_CLIENT) == 4, counted

    r = _login(c, STRONG_PASSWORD, f"127.0.0.1, {REAL_CLIENT}")
    assert r.status_code == 429
    assert r.json()["detail"] == "IP temporarily blocked"
