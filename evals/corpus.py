"""Deterministic labelled corpus for the exfil-detection eval.

Generates a mixed stream of benign lookups and encoded DNS-tunneling queries,
each tagged with ground truth. Everything is seeded so the eval is reproducible:
same seed, same corpus, same score. Benign names use short, real-shaped labels
(the discriminator is that legitimate DNS labels are short and low-entropy while
tunneling labels are long base32/base64 payload). The eval targets encoded-
payload exfiltration, the primary tunneling technique; fan-out and flood signals
are covered by the unit tests.
"""

from __future__ import annotations

import base64
import random
from dataclasses import dataclass

BENIGN_DOMAINS = [
    "google.com", "github.com", "cloudflare.com", "wikipedia.org", "amazon.com",
    "microsoft.com", "apple.com", "netflix.com", "protonmail.com", "debian.org",
    "python.org", "mozilla.org", "stackoverflow.com", "reddit.com", "nytimes.com",
]
BENIGN_SUBS = ["www", "api", "cdn", "mail", "static", "img", "app", "m",
               "assets", "login", "auth", "media", "edge", "gateway"]
BENIGN_QTYPES = (["A"] * 60) + (["AAAA"] * 20) + (["MX"] * 8) + (["TXT"] * 7) + (["CNAME"] * 5)
TUNNEL_DOMAINS = ["c2.exfil.example", "data.tun.example", "beacon.leak.example",
                  "x.covert.example"]


@dataclass
class Sample:
    name: str
    qtype: str
    malicious: bool


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _encoded_label(rng: random.Random, nbytes: int, cap: int) -> str:
    raw = bytes(rng.getrandbits(8) for _ in range(nbytes))
    return base64.b32encode(raw).decode().rstrip("=").lower()[:cap]


def generate(seed: int = 1337, benign: int = 400, tunnels: int = 4,
             per_tunnel: int = 40) -> list[Sample]:
    rng = random.Random(seed)
    samples: list[Sample] = []

    for _ in range(benign):
        domain = rng.choice(BENIGN_DOMAINS)
        sub = rng.choice(BENIGN_SUBS)
        roll = rng.random()
        if roll < 0.15:
            # CDN-style short hex hash label (well under the length threshold).
            sub = f"{sub}-{_hex(rng, rng.randint(8, 16))}"
        elif roll < 0.25:
            # Two-label real hostname.
            sub = f"{rng.choice(BENIGN_SUBS)}.{sub}"
        qtype = rng.choice(BENIGN_QTYPES)
        samples.append(Sample(f"{sub}.{domain}", qtype, False))

    for t in range(tunnels):
        domain = TUNNEL_DOMAINS[t % len(TUNNEL_DOMAINS)]
        for i in range(per_tunnel):
            chunk = _encoded_label(rng, nbytes=40, cap=rng.randint(45, 60))
            samples.append(Sample(f"{i:x}.{chunk}.{domain}", "TXT", True))

    rng.shuffle(samples)
    return samples
