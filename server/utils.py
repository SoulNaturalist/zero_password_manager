import urllib.parse
import ipaddress
from typing import Optional

from fastapi import Request

from .config import settings


# NOTE: the legacy `EncryptionService` (server-side seed-phrase encryption)
# was REMOVED as part of the zero-knowledge audit. The server must not hold
# a key capable of decrypting user secrets — that's the recovery-bypass
# anti-pattern flagged by the 2026 ETH Zurich password-manager research.
# All seed phrases are now stored exclusively as client-encrypted blobs
# (see /profile/seed-phrase in main.py and the `client:` storage prefix).
# The SEED_PHRASE_KEY env var is retained only because legacy DB rows from
# before this migration still exist; they are no longer decrypted server-side.


def is_trusted_proxy(ip: str) -> bool:
    """True if ``ip`` is listed in (or inside a range of) TRUSTED_PROXY_RANGES."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in settings.TRUSTED_PROXY_RANGES:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def resolve_client_ip(peer_ip: Optional[str], forwarded_for: Optional[str]) -> Optional[str]:
    """
    Resolve the real client IP from the TCP peer and an X-Forwarded-For header.

    Each proxy APPENDS the address it received the request from, so only the
    right-hand end of the header is written by infrastructure we trust; the
    left-hand end is whatever the client sent. Walk from the right, skipping
    trusted proxies, and return the first hop that is not one: that is the
    address our own proxy saw. Never read further left than that.

    - Peer is not a trusted proxy: the header is ignored, the peer is the client.
    - A hop is not a valid IP: stop and return the last address we could
      attribute (the proxy that forwarded it) rather than skipping past it
      onto client-controlled values.
    - Every hop is a trusted proxy: return the leftmost one.
    """
    if peer_ip is not None and not is_trusted_proxy(peer_ip):
        return peer_ip
    if not forwarded_for:
        return peer_ip

    resolved = peer_ip
    for hop in reversed(forwarded_for.split(",")):
        candidate = hop.strip()
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return resolved
        if not is_trusted_proxy(candidate):
            return candidate
        resolved = candidate
    return resolved


def forwarded_for_header(request: Request) -> Optional[str]:
    """
    All X-Forwarded-For values as one comma-separated chain, in order.

    Some proxies (e.g. HAProxy's ``option forwardfor``) add their own header
    line instead of appending to the client's, so the client-supplied line
    comes first. Reading only the first line would hand the client the whole
    chain; join every line, as uvicorn's ProxyHeadersMiddleware does.
    """
    values = request.headers.getlist("x-forwarded-for")
    return ", ".join(values) if values else None


def get_client_ip(request: Request) -> str:
    """Return the real client IP, trusting X-Forwarded-For only from trusted proxies."""
    peer_ip = request.client.host if request.client else None
    resolved = resolve_client_ip(peer_ip, forwarded_for_header(request))
    return resolved or "unknown"


def get_favicon_url(site_url: Optional[str]) -> Optional[str]:
    """Return a Clearbit logo URL for a domain, or None if the URL is unusable."""
    if not site_url:
        return None
    try:
        if not site_url.startswith(("http://", "https://")):
            site_url = "https://" + site_url
        parsed = urllib.parse.urlparse(site_url)
        domain = parsed.netloc.lower() or parsed.path.split("/")[0].lower()
        domain = domain.removeprefix("www.")
        if not domain or "." not in domain:
            return None
        # Switch to Icon Horse for higher quality (256px)
        return f"https://icon.horse/icon/{domain}?size=large"
    except Exception:
        return None


def attach_favicons(entries: list) -> None:
    """Attach a transient favicon_url to each item in a list of password-like objects."""
    for entry in entries:
        entry.favicon_url = get_favicon_url(entry.site_url)
