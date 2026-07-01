import asyncio
import socket

from dnslib import DNSRecord

from core.config import SinkholeConfig
from core.resolver import Resolver
from filtering.blocklist import Blocklist
from server.listener import DNSListener
from tests.helpers import query_wire, upstream_answer


def test_listener_udp_roundtrip_block_and_allow():
    async def run():
        config = SinkholeConfig(cache_enabled=False)
        config.detect.enabled = False
        bl = Blocklist()
        bl.load_lines(["ads.example.com"])
        resolver = Resolver(
            config, blocklist=bl, cache=None, store=None,
            forwarder=lambda w: upstream_answer("example.com", "1.2.3.4"),
        )
        listener = DNSListener(resolver, "127.0.0.1", 0, tcp=False)
        await listener.start()
        port = listener._transport.get_extra_info("sockname")[1]
        loop = asyncio.get_running_loop()

        def do_query(wire):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                s.sendto(wire, ("127.0.0.1", port))
                data, _ = s.recvfrom(65535)
                return data

        blocked = await loop.run_in_executor(None, do_query, query_wire("ads.example.com", "A"))
        allowed = await loop.run_in_executor(None, do_query, query_wire("example.com", "A"))
        await listener.stop()
        return blocked, allowed

    blocked, allowed = asyncio.run(run())
    assert str(DNSRecord.parse(blocked).rr[0].rdata) == "0.0.0.0"
    assert str(DNSRecord.parse(allowed).rr[0].rdata) == "1.2.3.4"
