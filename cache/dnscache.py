"""TTL-aware LRU cache for upstream DNS responses.

Keyed by ``(qname, qtype)``. Each entry stores the raw upstream wire response
and the time it was cached, so the resolver can restamp TTLs on the way out.
Entries expire at their (clamped) TTL and the cache evicts least-recently-used
entries once it exceeds ``maxsize``. A monotonic clock is injected so tests can
drive expiry deterministically without sleeping.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass


@dataclass
class _Entry:
    wire: bytes
    stored: float   # monotonic timestamp when cached
    expires: float  # monotonic timestamp when the entry goes stale


class DNSCache:
    """A bounded, TTL-expiring LRU keyed by (name, qtype)."""

    def __init__(self, maxsize: int = 10000, min_ttl: int = 0, max_ttl: int = 86400,
                 clock=time.monotonic) -> None:
        self.maxsize = maxsize
        self.min_ttl = min_ttl
        self.max_ttl = max_ttl
        self._clock = clock
        self._data: "OrderedDict[tuple[str, str], _Entry]" = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.expirations = 0

    def _clamp(self, ttl: int) -> int:
        return max(self.min_ttl, min(self.max_ttl, ttl))

    def get(self, key: tuple[str, str]) -> tuple[bytes, int] | None:
        """Return ``(wire, elapsed_seconds)`` for a live entry, else ``None``.

        Records a hit or miss, drops the entry if it has expired, and marks a
        served entry as most-recently-used.
        """
        entry = self._data.get(key)
        now = self._clock()
        if entry is None:
            self.misses += 1
            return None
        if now >= entry.expires:
            del self._data[key]
            self.expirations += 1
            self.misses += 1
            return None
        self._data.move_to_end(key)
        self.hits += 1
        return entry.wire, int(now - entry.stored)

    def put(self, key: tuple[str, str], wire: bytes, ttl: int) -> None:
        """Cache ``wire`` under ``key`` for a clamped ``ttl``; TTL 0 is not cached."""
        ttl = self._clamp(ttl)
        if ttl <= 0:
            return
        now = self._clock()
        self._data[key] = _Entry(wire=wire, stored=now, expires=now + ttl)
        self._data.move_to_end(key)
        while len(self._data) > self.maxsize:
            self._data.popitem(last=False)
            self.evictions += 1

    def clear(self) -> None:
        self._data.clear()

    def __len__(self) -> int:
        return len(self._data)

    def stats(self) -> dict:
        total = self.hits + self.misses
        return {
            "size": len(self._data),
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "expirations": self.expirations,
            "hit_ratio": round(self.hits / total, 4) if total else 0.0,
        }
