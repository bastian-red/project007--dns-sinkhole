from dnslib import QTYPE, RCODE, DNSRecord

from cache.dnscache import DNSCache
from core.config import SinkholeConfig
from core.resolver import Resolver
from filtering.blocklist import Blocklist
from tests.helpers import query_wire, upstream_answer


def make_resolver(forwarder, block=("ads.example.com",), allow=(), cache=True):
    config = SinkholeConfig(cache_enabled=cache)
    config.detect.enabled = False  # isolate resolver behavior from detection
    bl = Blocklist()
    bl.load_lines(block)
    bl.load_lines(allow, allow=True)
    dcache = DNSCache() if cache else None
    return Resolver(config, blocklist=bl, cache=dcache, store=None, forwarder=forwarder)


def test_blocked_name_returns_null_ip_and_never_forwards():
    calls = []

    def forwarder(wire):
        calls.append(wire)
        return upstream_answer("ads.example.com")

    resolver = make_resolver(forwarder)
    reply = DNSRecord.parse(resolver.resolve(query_wire("ads.example.com", "A")))
    assert str(reply.rr[0].rdata) == "0.0.0.0"
    assert calls == []  # blocked before upstream


def test_allowed_name_forwards_and_relays():
    resolver = make_resolver(lambda w: upstream_answer("example.com", "1.2.3.4"))
    reply = DNSRecord.parse(resolver.resolve(query_wire("example.com", "A")))
    assert str(reply.rr[0].rdata) == "1.2.3.4"


def test_cache_hit_avoids_second_forward():
    calls = []

    def forwarder(wire):
        calls.append(wire)
        return upstream_answer("example.com", "1.2.3.4", ttl=300)

    resolver = make_resolver(forwarder)
    resolver.resolve(query_wire("example.com", "A"))
    resolver.resolve(query_wire("example.com", "A"))
    assert len(calls) == 1  # second served from cache
    assert resolver.cache.stats()["hits"] == 1


def test_cache_hit_restamps_transaction_id():
    resolver = make_resolver(lambda w: upstream_answer("example.com", "1.2.3.4"))
    resolver.resolve(query_wire("example.com", "A"))
    q = DNSRecord.question("example.com", "A")
    q.header.id = 0x4242
    reply = DNSRecord.parse(resolver.resolve(q.pack()))
    assert reply.header.id == 0x4242


def test_allowlist_bypasses_block():
    resolver = make_resolver(
        lambda w: upstream_answer("stats.ads.example.com", "9.9.9.9"),
        block=("*.example.com",), allow=("stats.ads.example.com",),
    )
    reply = DNSRecord.parse(resolver.resolve(query_wire("stats.ads.example.com", "A")))
    assert str(reply.rr[0].rdata) == "9.9.9.9"


def test_upstream_failure_returns_servfail():
    from upstream.forward import UpstreamError

    def forwarder(wire):
        raise UpstreamError("boom")

    resolver = make_resolver(forwarder)
    reply = DNSRecord.parse(resolver.resolve(query_wire("example.com", "A")))
    assert reply.header.rcode == RCODE.SERVFAIL


def test_subscribers_receive_events():
    events = []
    resolver = make_resolver(lambda w: upstream_answer("example.com"))
    resolver.subscribe(lambda kind, payload: events.append((kind, payload["action"])))
    resolver.resolve(query_wire("example.com", "A"))
    resolver.resolve(query_wire("ads.example.com", "A"))
    actions = [a for _, a in events]
    assert "allowed" in actions and "blocked" in actions
