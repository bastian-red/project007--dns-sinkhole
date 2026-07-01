"""The resolver: the decision pipeline every query flows through.

Order of operations for one query:

1. Run the exfil detector (so tunneling to any domain is caught, blocked or not).
2. If the name is on the blocklist, return the sinkhole answer.
3. Otherwise try the cache; on a hit, restamp TTLs and reply.
4. On a miss, forward upstream (DoH or plain), cache the answer, reply.
5. On upstream failure, return SERVFAIL.

Every step logs to the store (if present) and fans a structured event out to any
subscribers (the CLI printer, the dashboard emitter). The resolver owns no
sockets; :mod:`server.listener` feeds it raw bytes and sends back its bytes.
"""

from __future__ import annotations

import time

import requests
from dnslib import RCODE

from cache.dnscache import DNSCache
from core import message
from core.config import SinkholeConfig
from detect.exfil import ExfilDetector
from filtering.blocklist import Blocklist
from storage.store import SinkholeStore
from upstream.doh import forward_doh
from upstream.forward import UpstreamError, forward


def _servfail(request) -> bytes:
    reply = request.reply()
    reply.header.rcode = RCODE.SERVFAIL
    return reply.pack()


class Resolver:
    """Wires filtering, caching, upstream and detection into one call."""

    def __init__(
        self,
        config: SinkholeConfig,
        blocklist: Blocklist | None = None,
        cache: DNSCache | None = None,
        store: SinkholeStore | None = None,
        detector: ExfilDetector | None = None,
        forwarder=None,
    ) -> None:
        self.config = config
        self.blocklist = blocklist if blocklist is not None else Blocklist.from_config(config)
        self.cache = cache if cache is not None else (
            DNSCache(config.cache_max, config.min_ttl, config.max_ttl)
            if config.cache_enabled else None
        )
        self.store = store
        self.detector = detector if detector is not None else ExfilDetector(config.detect)
        self._session = requests.Session() if config.use_doh else None
        self._forwarder = forwarder or self._default_forwarder
        self._subscribers: list = []

    def subscribe(self, callback) -> None:
        """Register ``callback(kind, payload)`` for 'query' and 'alert' events."""
        self._subscribers.append(callback)

    def _emit(self, kind: str, payload: dict) -> None:
        for callback in self._subscribers:
            try:
                callback(kind, payload)
            except Exception:
                # A broken subscriber must never take the resolver down.
                pass

    def _default_forwarder(self, wire: bytes) -> bytes:
        if self.config.use_doh:
            return forward_doh(wire, self.config.doh_url, self._session,
                               self.config.upstream_timeout)
        return forward(wire, self.config.upstreams, self.config.upstream_timeout)

    def resolve(self, wire: bytes, client: str = "127.0.0.1") -> bytes:
        """Resolve a raw query and return the raw response to send back."""
        request = message.parse(wire)
        qname, qtype = message.question_of(request)

        # 1. Detection runs on every query, before any short-circuit.
        alert = self.detector.observe(qname, qtype)
        if alert is not None:
            payload = {
                "ts": time.time(), "client": client, "kind": alert.kind,
                "domain": alert.domain, "detail": alert.detail,
            }
            if self.store:
                self.store.log_alert(client, alert.kind, alert.domain, alert.detail)
            self._emit("alert", payload)

        # 2. Blocklist.
        if self.blocklist.is_blocked(qname):
            response = message.build_block_response(
                request, self.config.block_mode, self.config.block_ttl)
            self._record(client, qname, qtype, "blocked", "BLOCKED", 0.0)
            return response

        key = (qname, qtype)

        # 3. Cache.
        if self.cache is not None:
            cached = self.cache.get(key)
            if cached is not None:
                wire_resp, elapsed = cached
                response = message.restamp(wire_resp, request.header.id, elapsed)
                self._record(client, qname, qtype, "cached", "NOERROR", 0.0)
                return response

        # 4. Upstream.
        start = time.perf_counter()
        try:
            response = self._forwarder(wire)
        except UpstreamError:
            self._record(client, qname, qtype, "error", "SERVFAIL", None)
            return _servfail(request)
        latency_ms = (time.perf_counter() - start) * 1000.0

        parsed = message.parse(response)
        rcode = RCODE[parsed.header.rcode]
        if self.cache is not None and parsed.header.rcode == RCODE.NOERROR:
            self.cache.put(key, response, message.min_ttl_of(parsed))
        self._record(client, qname, qtype, "allowed", rcode, latency_ms)
        return response

    def _record(self, client: str, qname: str, qtype: str, action: str,
                rcode: str | None, latency_ms: float | None) -> None:
        if self.store:
            self.store.log_query(client, qname, qtype, action, rcode, latency_ms)
        self._emit("query", {
            "ts": time.time(), "client": client, "qname": qname, "qtype": qtype,
            "action": action, "rcode": rcode, "latency_ms": latency_ms,
        })
