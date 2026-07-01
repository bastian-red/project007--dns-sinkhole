"""Domain blocklist matching for the sinkhole.

Loads block entries from one or more files in either hosts format
(``0.0.0.0 ads.example.com``) or plain-domain format (``ads.example.com``), plus
optional wildcard entries (``*.doubleclick.net``) that match a domain and all of
its subdomains. An allowlist of the same shape always wins, so a user can carve
an exception out of a broad list.

Matching is a set lookup on the exact name plus a walk up the domain's ancestors
for wildcard suffixes, so it stays O(labels) per query regardless of list size.
"""

from __future__ import annotations

import re

from core.config import SinkholeConfig

# Conservative hostname validation: labels of letters/digits/hyphen, dot-joined.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)
# Sink IPs commonly used as the first token in hosts-format blocklists.
_SINK_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def _ancestors(name: str):
    """Yield ``name`` then each parent suffix: a.b.c -> a.b.c, b.c, c."""
    parts = name.split(".")
    for i in range(len(parts)):
        yield ".".join(parts[i:])


def parse_line(line: str) -> tuple[str, bool] | None:
    """Parse one blocklist line into ``(domain, is_wildcard)`` or ``None``.

    Handles comments (``#`` and ``!``), blank lines, hosts-format IP prefixes,
    inline comments, and ``*.`` wildcard prefixes. Invalid domains are dropped.
    """
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith("!"):
        return None
    tokens = line.split()
    domain = tokens[1] if len(tokens) >= 2 and tokens[0] in _SINK_IPS else tokens[0]
    domain = domain.strip().rstrip(".").lower()
    wildcard = False
    if domain.startswith("*."):
        domain, wildcard = domain[2:], True
    if not _DOMAIN_RE.match(domain):
        return None
    return domain, wildcard


class Blocklist:
    """Compiled block + allow rules with fast per-query matching."""

    def __init__(self) -> None:
        self.exact: set[str] = set()
        self.wildcards: set[str] = set()
        self.allow_exact: set[str] = set()
        self.allow_wildcards: set[str] = set()

    def add(self, domain: str, wildcard: bool = False, allow: bool = False) -> None:
        if allow:
            (self.allow_wildcards if wildcard else self.allow_exact).add(domain)
        else:
            (self.wildcards if wildcard else self.exact).add(domain)

    def load_lines(self, lines, allow: bool = False) -> int:
        """Add entries from an iterable of raw lines; return the count added."""
        added = 0
        for line in lines:
            parsed = parse_line(line)
            if parsed is None:
                continue
            self.add(parsed[0], wildcard=parsed[1], allow=allow)
            added += 1
        return added

    def load_file(self, path: str, allow: bool = False) -> int:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return self.load_lines(handle, allow=allow)

    def is_allowed(self, name: str) -> bool:
        """True if an allowlist rule exempts ``name`` from blocking."""
        name = name.rstrip(".").lower()
        for anc in _ancestors(name):
            if anc in self.allow_wildcards:
                return True
        return name in self.allow_exact

    def is_blocked(self, name: str) -> bool:
        """True if ``name`` should be sinkholed (allowlist takes precedence)."""
        name = name.rstrip(".").lower()
        if self.is_allowed(name):
            return False
        if name in self.exact:
            return True
        for anc in _ancestors(name):
            if anc in self.wildcards:
                return True
        return False

    def __len__(self) -> int:
        return len(self.exact) + len(self.wildcards)

    @classmethod
    def from_config(cls, config: SinkholeConfig) -> "Blocklist":
        """Build a blocklist from every path plus the inline allowlist in config."""
        bl = cls()
        for path in config.blocklist_paths:
            try:
                bl.load_file(path)
            except FileNotFoundError:
                continue
        bl.load_lines(config.allowlist, allow=True)
        return bl
