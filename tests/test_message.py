from dnslib import QTYPE, RCODE, DNSRecord

from core import message
from tests.helpers import query_wire, upstream_answer


def test_question_of_normalizes():
    record = message.parse(query_wire("ADS.Example.COM", "AAAA"))
    name, qtype = message.question_of(record)
    assert name == "ads.example.com"
    assert qtype == "AAAA"


def test_block_null_a_returns_zero_ip():
    request = message.parse(query_wire("ads.example.com", "A"))
    reply = DNSRecord.parse(message.build_block_response(request, "null"))
    assert reply.header.rcode == RCODE.NOERROR
    assert str(reply.rr[0].rdata) == "0.0.0.0"


def test_block_null_aaaa_returns_unspecified():
    request = message.parse(query_wire("ads.example.com", "AAAA"))
    reply = DNSRecord.parse(message.build_block_response(request, "null"))
    assert str(reply.rr[0].rdata) == "::"


def test_block_null_other_type_is_nodata():
    request = message.parse(query_wire("ads.example.com", "MX"))
    reply = DNSRecord.parse(message.build_block_response(request, "null"))
    assert reply.header.rcode == RCODE.NOERROR
    assert len(reply.rr) == 0


def test_block_nxdomain_mode():
    request = message.parse(query_wire("ads.example.com", "A"))
    reply = DNSRecord.parse(message.build_block_response(request, "nxdomain"))
    assert reply.header.rcode == RCODE.NXDOMAIN


def test_min_ttl_of():
    wire = upstream_answer("example.com", ttl=120)
    assert message.min_ttl_of(message.parse(wire)) == 120
    empty = message.parse(query_wire("example.com"))
    assert message.min_ttl_of(empty) == 0


def test_restamp_sets_id_and_decrements_ttl():
    wire = upstream_answer("example.com", ttl=300)
    out = message.restamp(wire, request_id=0x1234, elapsed=100)
    record = DNSRecord.parse(out)
    assert record.header.id == 0x1234
    assert record.rr[0].ttl == 200


def test_restamp_floors_ttl_at_zero():
    wire = upstream_answer("example.com", ttl=10)
    record = DNSRecord.parse(message.restamp(wire, 1, elapsed=999))
    assert record.rr[0].ttl == 0
