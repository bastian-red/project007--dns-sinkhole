#!/usr/bin/env python3
"""Command-line interface for the DNS sinkhole.

    cli.py run [--host H] [--port P] [--upstream ..] [--doh] [--block-mode ..]
    cli.py query <name> [--type A] [--host 127.0.0.1] [--port 5353]
    cli.py stats
    cli.py blocklist update [--sources FILE] [--dest FILE]
    cli.py attack tunnel --domain D [--data S | --file F] [--i-understand-lab]
    cli.py attack spoof  --target N --spoof-ip IP [--attempts N] [--i-understand-lab]

``run`` shares the engine with dns_sinkhole.py. ``query`` and ``stats`` are
read-only views. ``attack`` runs the lab offensive tools, guarded to lab targets.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import socket

from dnslib import QTYPE, DNSRecord

from core.config import DEFAULT_BLOCKLIST, ROOT, SinkholeConfig
from dns_sinkhole import Sinkhole, add_run_arguments, build_config


def _cmd_run(args: argparse.Namespace) -> int:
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


def _cmd_query(args: argparse.Namespace) -> int:
    query = DNSRecord.question(args.name, args.type).pack()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(args.timeout)
        sock.sendto(query, (args.host, args.port))
        try:
            data, _ = sock.recvfrom(65535)
        except socket.timeout:
            print("No response (timeout). Is the sinkhole running?")
            return 1
    record = DNSRecord.parse(data)
    print(f"; rcode={record.header.get_rcode_str()}  answers={len(record.rr)}")
    for rr in record.rr:
        print(f"{str(rr.rname).rstrip('.')}\t{rr.ttl}\t{QTYPE[rr.rtype]}\t{rr.rdata}")
    if not record.rr:
        print("(no answer records)")
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    from storage.store import SinkholeStore
    config = SinkholeConfig()
    if not os.path.exists(config.db_path):
        print("No data yet. Run the sinkhole first (cli.py run).")
        return 1
    store = SinkholeStore(config.db_path)
    s = store.stats()
    print(f"Total queries : {s['total']}")
    print(f"Blocked       : {s['blocked']}  ({s['block_rate'] * 100:.1f}%)")
    print(f"Allowed       : {s['allowed']}   Cached: {s['cached']}   Errors: {s['errors']}")
    print(f"Unique domains: {s['unique_domains']}   Unique clients: {s['unique_clients']}")
    print(f"Alerts        : {s['alert_count']}")
    _print_top("Top blocked", s["top_blocked"])
    _print_top("Top queried", s["top_queried"])
    _print_top("Top clients", s["top_clients"])
    if s["recent_alerts"]:
        print("\nRecent alerts:")
        for a in s["recent_alerts"]:
            print(f"  [{a['kind']}] {a['domain']}  {a['detail']}")
    store.close()
    return 0


def _print_top(title: str, rows) -> None:
    if not rows:
        return
    print(f"\n{title}:")
    for r in rows:
        print(f"  {r['count']:>6}  {r['key']}")


def _cmd_blocklist_update(args: argparse.Namespace) -> int:
    from filtering.updater import DEFAULT_SOURCES, read_sources, update
    sources = read_sources(args.sources) if args.sources else list(DEFAULT_SOURCES)
    print(f"Fetching {len(sources)} source(s)...")
    result = update(args.dest, sources=sources)
    print(f"Sources OK/failed : {result.sources_ok}/{result.sources_failed}")
    print(f"Lines seen        : {result.lines_seen}")
    print(f"Unique domains    : {result.unique_domains}")
    print(f"Written to        : {result.dest}")
    return 0 if result.sources_ok else 1


def _cmd_attack_tunnel(args: argparse.Namespace) -> int:
    from offensive.guard import LabGuardError
    from offensive.tunnel import send
    if args.file:
        with open(args.file, "rb") as handle:
            data = handle.read()
    else:
        data = (args.data or "hello from the lab").encode()
    try:
        result = send(data, args.domain, host=args.host, port=args.port,
                      qtype=args.type, allow_public=args.i_understand_lab)
    except LabGuardError as exc:
        print(f"blocked: {exc}")
        return 2
    print(f"Tunneled {len(data)} bytes as {result.sent} queries to "
          f"{args.host}:{args.port} under {result.domain} "
          f"({result.answered} answered). Check `cli.py stats` for the alert.")
    return 0


def _cmd_attack_spoof(args: argparse.Namespace) -> int:
    from offensive.guard import LabGuardError
    from offensive.spoof import race, success_probability
    prob = success_probability(args.attempts, port_random=True)
    prob_weak = success_probability(args.attempts, port_random=False)
    print(f"Estimated success in one race with {args.attempts} forgeries: "
          f"{prob:.2e} (randomized port) vs {prob_weak:.4f} (fixed port).")
    try:
        result = race(args.host, args.port, args.target, args.spoof_ip,
                      attempts=args.attempts, allow_public=args.i_understand_lab)
    except LabGuardError as exc:
        print(f"blocked: {exc}")
        return 2
    verdict = "POISONED" if result.poisoned else "not poisoned"
    print(f"Race result: {verdict}. Resolver returned {result.observed_ip} for "
          f"{result.target} after {result.forged_sent} forged packets.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DNS sinkhole control CLI.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="run the sinkhole resolver")
    add_run_arguments(p_run)
    p_run.set_defaults(func=_cmd_run)

    p_query = sub.add_parser("query", help="send one query to a running sinkhole")
    p_query.add_argument("name")
    p_query.add_argument("--type", default="A", help="query type (default A)")
    p_query.add_argument("--host", default="127.0.0.1")
    p_query.add_argument("--port", type=int, default=5353)
    p_query.add_argument("--timeout", type=float, default=3.0)
    p_query.set_defaults(func=_cmd_query)

    p_stats = sub.add_parser("stats", help="summarize the SQLite query log")
    p_stats.set_defaults(func=_cmd_stats)

    p_bl = sub.add_parser("blocklist", help="manage blocklists")
    bl_sub = p_bl.add_subparsers(dest="blocklist_command", required=True)
    p_update = bl_sub.add_parser("update", help="fetch and compile public blocklists")
    p_update.add_argument("--sources", default=os.path.join(ROOT, "blocklists", "sources.txt"),
                          help="file of source URLs (default blocklists/sources.txt)")
    p_update.add_argument("--dest", default=os.path.join(ROOT, "blocklists", "compiled.txt"),
                          help="output path (default blocklists/compiled.txt)")
    p_update.set_defaults(func=_cmd_blocklist_update)

    p_attack = sub.add_parser("attack", help="lab offensive tools (own resolver only)")
    at_sub = p_attack.add_subparsers(dest="attack_command", required=True)

    p_tun = at_sub.add_parser("tunnel", help="DNS exfiltration / tunneling client")
    p_tun.add_argument("--domain", required=True, help="attacker-controlled base domain")
    p_tun.add_argument("--data", help="literal string to exfiltrate")
    p_tun.add_argument("--file", help="file whose bytes to exfiltrate")
    p_tun.add_argument("--type", default="TXT", help="query type (default TXT)")
    p_tun.add_argument("--host", default="127.0.0.1")
    p_tun.add_argument("--port", type=int, default=5353)
    p_tun.add_argument("--i-understand-lab", action="store_true",
                       help="allow targeting a non-lab host (authorized tests only)")
    p_tun.set_defaults(func=_cmd_attack_tunnel)

    p_spoof = at_sub.add_parser("spoof", help="cache-poisoning race demo")
    p_spoof.add_argument("--target", required=True, help="victim name to poison")
    p_spoof.add_argument("--spoof-ip", required=True, help="attacker IP to inject")
    p_spoof.add_argument("--attempts", type=int, default=200)
    p_spoof.add_argument("--host", default="127.0.0.1")
    p_spoof.add_argument("--port", type=int, default=5353)
    p_spoof.add_argument("--i-understand-lab", action="store_true",
                         help="allow targeting a non-lab host (authorized tests only)")
    p_spoof.set_defaults(func=_cmd_attack_spoof)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
