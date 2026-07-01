"""DNS-over-HTTPS upstream (RFC 8484).

Sends the query's raw wire bytes as an ``application/dns-message`` POST to a DoH
endpoint (Cloudflare by default) and returns the wire response. This mirrors a
real Pi-hole + cloudflared deployment: the sinkhole's own upstream traffic is
encrypted, so an on-path observer cannot see or tamper with the lookups.
"""

from __future__ import annotations

import requests

from upstream.forward import UpstreamError

DNS_MESSAGE = "application/dns-message"


def forward_doh(
    wire: bytes,
    url: str,
    session: requests.Session | None = None,
    timeout: float = 5.0,
) -> bytes:
    """POST ``wire`` to a DoH endpoint and return the raw wire response.

    Raises :class:`UpstreamError` on any HTTP or transport failure so the caller
    can treat DoH and plain forwarding failures the same way.
    """
    session = session or requests.Session()
    try:
        resp = session.post(
            url,
            data=wire,
            headers={"Content-Type": DNS_MESSAGE, "Accept": DNS_MESSAGE},
            timeout=timeout,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        raise UpstreamError(f"DoH request failed: {exc}") from exc
    if resp.headers.get("Content-Type", "").split(";")[0].strip() != DNS_MESSAGE:
        raise UpstreamError("DoH response was not application/dns-message")
    return resp.content
