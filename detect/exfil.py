"""Heuristic DNS-tunneling / exfiltration detector.

Tunneling encodes payload into subdomain labels and fans many unique names out
under one attacker-controlled domain, often over TXT/NULL records. This detector
looks at three orthogonal signals in a sliding time window per registered
domain:

1. **Encoded label** — a very long subdomain label with high Shannon entropy
   (base32/base64/hex payload rather than a real hostname).
2. **Subdomain fan-out** — an unusual number of distinct subdomains under one
   registered domain.
3. **Payload flood** — a high query rate to one domain using payload-carrying
   qtypes (TXT/NULL/CNAME).

Any single signal is enough to flag a query; that keeps recall high while the
length/entropy thresholds keep ordinary CDN hashes and long-but-real hostnames
from tripping it. Thresholds live in :class:`core.config.DetectConfig`.
"""

from __future__ import annotations

import math
import time
from collections import Counter, deque
from dataclasses import dataclass

from core.config import DetectConfig


@dataclass
class Detection:
    """Per-query verdict from the detector."""

    suspicious: bool
    reason: str = ""
    score: float = 0.0
    domain: str = ""


@dataclass
class Alert:
    """A deduplicated, emittable alert for the store / dashboard."""

    kind: str
    domain: str
    detail: str
    score: float


def shannon_entropy(text: str) -> float:
    """Shannon entropy of ``text`` in bits per character (0.0 for empty)."""
    if not text:
        return 0.0
    n = len(text)
    counts = Counter(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def split_domain(name: str) -> tuple[str, list[str]]:
    """Split a name into ``(registered_domain, subdomain_labels)``.

    Registered domain is approximated as the last two labels (eTLD+1 without a
    public-suffix list, which is plenty for lab detection).
    """
    labels = name.rstrip(".").lower().split(".")
    if len(labels) <= 2:
        return ".".join(labels), []
    return ".".join(labels[-2:]), labels[:-2]


class ExfilDetector:
    """Sliding-window tunneling detector over a stream of queries."""

    def __init__(self, config: DetectConfig | None = None, clock=time.monotonic) -> None:
        self.cfg = config or DetectConfig()
        self._clock = clock
        # (ts, sld, subdomain) events, pruned to the window on each observe.
        self._events: deque[tuple[float, str, str]] = deque()
        # Last time we emitted an alert for a given registered domain.
        self._last_alert: dict[str, float] = {}

    def _prune(self, now: float) -> None:
        cutoff = now - self.cfg.window_seconds
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()

    def classify(self, name: str, qtype: str, now: float | None = None) -> Detection:
        """Update the window with this query and return a per-query verdict."""
        now = self._clock() if now is None else now
        sld, sub_labels = split_domain(name)
        subdomain = ".".join(sub_labels)
        self._prune(now)
        self._events.append((now, sld, subdomain))

        longest = max((len(lbl) for lbl in sub_labels), default=0)
        longest_label = max(sub_labels, key=len) if sub_labels else ""
        entropy = shannon_entropy(longest_label)

        # Aggregate signals for this registered domain within the window.
        same = [e for e in self._events if e[1] == sld]
        query_rate = len(same)
        unique_subs = len({e[2] for e in same if e[2]})

        cfg = self.cfg
        if longest > cfg.max_label_length and entropy > cfg.entropy_threshold:
            return Detection(True, "encoded-label", entropy, sld)
        if unique_subs > cfg.unique_subdomains:
            return Detection(True, "subdomain-fanout", float(unique_subs), sld)
        if query_rate > cfg.query_rate and qtype in cfg.payload_qtypes:
            return Detection(True, "payload-flood", float(query_rate), sld)
        return Detection(False, "", 0.0, sld)

    def observe(self, name: str, qtype: str, now: float | None = None) -> Alert | None:
        """Classify a query and return an :class:`Alert` on a new detection.

        Alerts for the same registered domain are throttled to once per window
        so a sustained tunnel produces one alert, not thousands.
        """
        if not self.cfg.enabled:
            return None
        now = self._clock() if now is None else now
        verdict = self.classify(name, qtype, now)
        if not verdict.suspicious:
            return None
        last = self._last_alert.get(verdict.domain)
        if last is not None and now - last < self.cfg.window_seconds:
            return None
        self._last_alert[verdict.domain] = now
        detail = f"{verdict.reason} (score={verdict.score:.2f}, qtype={qtype})"
        return Alert("dns-exfil", verdict.domain, detail, verdict.score)
