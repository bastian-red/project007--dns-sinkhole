#!/usr/bin/env python3
"""Top-level assembly of the DNS sinkhole.

Builds a :class:`~core.config.SinkholeConfig` from CLI arguments, wires the
store, blocklist, cache, detector and resolver together, and runs the asyncio
listener. Both ``cli.py run`` and the dashboard import from here so they share
one configuration and one engine.
"""

from __future__ import annotations

import argparse
import asyncio

from core.config import DEFAULT_DOH_URL, SinkholeConfig
from core.resolver import Resolver
from filtering.blocklist import Blocklist
from server.listener import DNSListener
from storage.store import SinkholeStore


def add_run_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach the shared bind/upstream/blocking flags to a parser."""
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5353, help="bind port (default 5353)")
    parser.add_argument("--no-tcp", action="store_true", help="disable the TCP listener")
    parser.add_argument("--upstream", action="append", metavar="HOST[:PORT]",
                        help="upstream resolver (repeatable); default 1.1.1.1 and 8.8.8.8")
    parser.add_argument("--doh", nargs="?", const=DEFAULT_DOH_URL, metavar="URL",
                        help="use DNS-over-HTTPS upstream (default Cloudflare)")
    parser.add_argument("--block-mode", choices=("null", "nxdomain"), default="null",
                        help="how to answer blocked names (default null -> 0.0.0.0/::)")
    parser.add_argument("--blocklist", action="append", metavar="PATH",
                        help="blocklist file (repeatable); default blocklists/starter.txt")
    parser.add_argument("--allow", action="append", metavar="DOMAIN",
                        help="allowlist entry that overrides the blocklist (repeatable)")
    parser.add_argument("--no-cache", action="store_true", help="disable the answer cache")


def build_config(args: argparse.Namespace) -> SinkholeConfig:
    """Translate a parsed argparse namespace into a SinkholeConfig."""
    config = SinkholeConfig(
        host=args.host,
        port=args.port,
        tcp=not args.no_tcp,
        block_mode=args.block_mode,
        cache_enabled=not args.no_cache,
    )
    if args.upstream:
        config.upstreams = list(args.upstream)
    if args.doh:
        config.use_doh = True
        config.doh_url = args.doh
    if args.blocklist:
        config.blocklist_paths = list(args.blocklist)
    if args.allow:
        config.allowlist = list(args.allow)
    return config


class Sinkhole:
    """The running engine: store + resolver + listener for one config."""

    def __init__(self, config: SinkholeConfig) -> None:
        self.config = config
        config.ensure_dirs()
        self.store = SinkholeStore(config.db_path)
        self.blocklist = Blocklist.from_config(config)
        self.resolver = Resolver(config, blocklist=self.blocklist, store=self.store)
        self.listener = DNSListener(self.resolver, config.host, config.port, config.tcp)

    async def serve_forever(self) -> None:
        await self.listener.serve_forever()

    def close(self) -> None:
        self.store.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run the DNS sinkhole.")
    add_run_arguments(parser)
    args = parser.parse_args(argv)
    config = build_config(args)
    sinkhole = Sinkhole(config)
    proto = "DoH" if config.use_doh else ",".join(config.upstreams)
    print(f"DNS sinkhole on {config.host}:{config.port} "
          f"(blocklist={len(sinkhole.blocklist)} domains, upstream={proto})")
    try:
        asyncio.run(sinkhole.serve_forever())
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        sinkhole.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
