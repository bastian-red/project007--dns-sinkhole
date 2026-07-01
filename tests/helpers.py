"""Shared helpers for the test suite: build DNS wire messages with dnslib."""

from __future__ import annotations

from dnslib import QTYPE, RR, A, DNSRecord


def query_wire(name: str, qtype: str = "A") -> bytes:
    return DNSRecord.question(name, qtype).pack()


def upstream_answer(name: str, ip: str = "93.184.216.34", ttl: int = 300,
                    qtype: str = "A") -> bytes:
    """A realistic upstream response wire for ``name`` -> ``ip``."""
    request = DNSRecord.question(name, qtype)
    reply = request.reply()
    reply.add_answer(RR(name, QTYPE.A, ttl=ttl, rdata=A(ip)))
    return reply.pack()
