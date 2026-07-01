"""Plain UDP/TCP forwarding to upstream resolvers with failover.

Given a query's raw wire bytes, try each configured upstream in order over UDP;
if a server times out or a UDP reply is truncated (TC bit), retry that server
over TCP. The first good answer wins. This is the workhorse for a miss that is
not blocked; DoH (upstream/doh.py) is the encrypted alternative.
"""

from __future__ import annotations

import socket
import struct

from core.config import parse_upstream
from dnslib import DNSRecord


class UpstreamError(RuntimeError):
    """Raised when no configured upstream returned a usable answer."""


def _query_udp(host: str, port: int, wire: bytes, timeout: float) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(wire, (host, port))
        data, _ = sock.recvfrom(65535)
        return data


def _query_tcp(host: str, port: int, wire: bytes, timeout: float) -> bytes:
    # DNS over TCP frames each message with a 2-byte big-endian length prefix.
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(wire)) + wire)
        header = _recv_exactly(sock, 2)
        (length,) = struct.unpack("!H", header)
        return _recv_exactly(sock, length)


def _recv_exactly(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise UpstreamError("upstream closed the connection early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _is_truncated(wire: bytes) -> bool:
    try:
        return bool(DNSRecord.parse(wire).header.tc)
    except Exception:
        return False


def forward(wire: bytes, upstreams, timeout: float = 3.0) -> bytes:
    """Forward ``wire`` to the first upstream that answers; return its response.

    Falls back UDP -> TCP on truncation, and upstream -> next upstream on any
    socket error. Raises :class:`UpstreamError` if every upstream fails.
    """
    last_error: Exception | None = None
    for spec in upstreams:
        host, port = parse_upstream(spec)
        try:
            data = _query_udp(host, port, wire, timeout)
            if _is_truncated(data):
                data = _query_tcp(host, port, wire, timeout)
            return data
        except (OSError, UpstreamError) as exc:
            last_error = exc
            continue
    raise UpstreamError(f"all upstreams failed: {last_error}")
