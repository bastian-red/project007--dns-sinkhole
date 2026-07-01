"""Thin wrappers over :mod:`dnslib` for the sinkhole's wire handling.

The resolver deals in three moves: read the question out of an incoming query,
craft a sinkhole answer for a blocked name, and restamp a cached upstream
response so it can be replayed to a new client. Everything wire-format lives
here so the rest of the code never touches raw bytes.
"""

from __future__ import annotations

from dnslib import AAAA, QTYPE, RCODE, RR, A, DNSRecord

# Null-route addresses used when block_mode == "null" (Pi-hole's default).
NULL_IP4 = "0.0.0.0"
NULL_IP6 = "::"


def parse(data: bytes) -> DNSRecord:
    """Parse raw DNS wire bytes into a :class:`dnslib.DNSRecord`."""
    return DNSRecord.parse(data)


def normalize_name(qname) -> str:
    """Return a lower-cased domain name with no trailing dot for matching."""
    return str(qname).rstrip(".").lower()


def question_of(record: DNSRecord) -> tuple[str, str]:
    """Return ``(normalized_name, qtype_string)`` for a query's question."""
    return normalize_name(record.q.qname), QTYPE[record.q.qtype]


def build_block_response(request: DNSRecord, mode: str = "null", ttl: int = 60) -> bytes:
    """Craft the sinkhole answer for a blocked query.

    ``mode == "nxdomain"`` replies NXDOMAIN. ``mode == "null"`` answers A with
    0.0.0.0 and AAAA with ::; any other qtype gets NODATA (empty NOERROR), which
    is what a real null-block resolver returns for, say, an MX lookup.
    """
    reply = request.reply()
    if mode == "nxdomain":
        reply.header.rcode = RCODE.NXDOMAIN
        return reply.pack()

    qname = request.q.qname
    qtype = request.q.qtype
    if qtype == QTYPE.A:
        reply.add_answer(RR(qname, QTYPE.A, ttl=ttl, rdata=A(NULL_IP4)))
    elif qtype == QTYPE.AAAA:
        reply.add_answer(RR(qname, QTYPE.AAAA, ttl=ttl, rdata=AAAA(NULL_IP6)))
    # Other qtypes: leave the answer section empty -> NODATA / NOERROR.
    return reply.pack()


def min_ttl_of(record: DNSRecord) -> int:
    """Smallest TTL across a response's answer records (0 if there are none)."""
    if not record.rr:
        return 0
    return min(rr.ttl for rr in record.rr)


def restamp(wire: bytes, request_id: int, elapsed: int) -> bytes:
    """Adapt a cached upstream response for replay to a new client.

    Sets the DNS transaction id to ``request_id`` and decrements every record's
    TTL by ``elapsed`` seconds (floored at 0), so a client sees the remaining
    lifetime rather than the value captured at cache time.
    """
    record = DNSRecord.parse(wire)
    record.header.id = request_id
    for section in (record.rr, record.auth, record.ar):
        for rr in section:
            rr.ttl = max(0, rr.ttl - elapsed)
    return record.pack()
