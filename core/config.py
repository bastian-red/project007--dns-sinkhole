"""Runtime configuration for the DNS sinkhole.

Defaults bind to an unprivileged port (5353 on loopback) so the resolver runs
without root. To serve real clients on port 53, run privileged or redirect with
iptables (see the README). Every knob here has a sane default; the CLI and the
dashboard build a :class:`SinkholeConfig` and override only what the user asks
for.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# Project root, used to anchor data/ and logs/ regardless of the working
# directory the sinkhole is launched from.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Default public upstream resolvers (Cloudflare, Google) as host:port strings.
DEFAULT_UPSTREAMS = ("1.1.1.1:53", "8.8.8.8:53")

# Cloudflare's RFC 8484 DNS-over-HTTPS endpoint, used when doh is enabled.
DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"

# The starter blocklist bundled with the repo (works offline, zero network).
DEFAULT_BLOCKLIST = os.path.join(ROOT, "blocklists", "starter.txt")


@dataclass
class DetectConfig:
    """Thresholds for the DNS-exfiltration / tunneling detector (detect/exfil.py)."""

    enabled: bool = True
    window_seconds: float = 60.0
    # A single label longer than this many chars is tunneling-suspicious.
    max_label_length: int = 40
    # Shannon entropy (bits/char) above this on the longest label looks encoded.
    entropy_threshold: float = 3.7
    # More distinct subdomains than this under one registered domain in the
    # window is high-cardinality (tunneling fans out subdomains).
    unique_subdomains: int = 20
    # More queries than this to one registered domain in the window is a flood.
    query_rate: int = 40
    # qtypes that tunneling favors for carrying payload.
    payload_qtypes: tuple[str, ...] = ("TXT", "NULL", "CNAME")


@dataclass
class SinkholeConfig:
    """Top-level configuration for the resolver, filtering, cache and storage."""

    # --- listener ---
    host: str = "127.0.0.1"
    port: int = 5353
    tcp: bool = True

    # --- upstream ---
    upstreams: list[str] = field(default_factory=lambda: list(DEFAULT_UPSTREAMS))
    upstream_timeout: float = 3.0
    use_doh: bool = False
    doh_url: str = DEFAULT_DOH_URL

    # --- blocking ---
    # "null" answers blocked names with 0.0.0.0 / :: (Pi-hole default);
    # "nxdomain" replies NXDOMAIN instead.
    block_mode: str = "null"
    block_ttl: int = 60
    blocklist_paths: list[str] = field(default_factory=lambda: [DEFAULT_BLOCKLIST])
    allowlist: list[str] = field(default_factory=list)

    # --- cache ---
    cache_enabled: bool = True
    cache_max: int = 10000
    min_ttl: int = 0
    max_ttl: int = 86400

    # --- persistence ---
    data_dir: str = field(default_factory=lambda: os.path.join(ROOT, "data"))
    log_dir: str = field(default_factory=lambda: os.path.join(ROOT, "logs"))
    db_path: str = field(default_factory=lambda: os.path.join(ROOT, "data", "sinkhole.db"))

    # --- detection ---
    detect: DetectConfig = field(default_factory=DetectConfig)

    def ensure_dirs(self) -> None:
        """Create the data and log directories if they do not exist yet."""
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.log_dir, exist_ok=True)


def parse_upstream(spec: str, default_port: int = 53) -> tuple[str, int]:
    """Split a ``host`` or ``host:port`` upstream spec into ``(host, port)``.

    IPv6 literals may be wrapped in brackets: ``[2606:4700:4700::1111]:53``.
    """
    spec = spec.strip()
    if spec.startswith("["):
        # Bracketed IPv6, optionally with :port after the closing bracket.
        host, _, rest = spec[1:].partition("]")
        if rest.startswith(":") and rest[1:]:
            return host, int(rest[1:])
        return host, default_port
    if spec.count(":") == 1:
        host, _, port = spec.partition(":")
        return host, int(port)
    # Bare host, or a bare IPv6 with no port.
    return spec, default_port
