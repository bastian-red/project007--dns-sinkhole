import base64
import os

from core.config import DetectConfig
from detect.exfil import ExfilDetector, shannon_entropy, split_domain


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_shannon_entropy_bounds():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    # Uniform over 4 symbols -> 2 bits/char.
    assert abs(shannon_entropy("abcd") - 2.0) < 1e-9


def test_split_domain():
    assert split_domain("a.b.example.com") == ("example.com", ["a", "b"])
    assert split_domain("example.com") == ("example.com", [])


def _encoded_label(nbytes=40):
    raw = os.urandom(nbytes)
    return base64.b32encode(raw).decode().rstrip("=").lower()


def test_encoded_label_is_flagged():
    det = ExfilDetector(DetectConfig(), clock=Clock())
    name = f"{_encoded_label(50)}.tunnel.example"
    verdict = det.classify(name, "TXT")
    assert verdict.suspicious
    assert verdict.reason == "encoded-label"


def test_benign_hostnames_not_flagged():
    det = ExfilDetector(DetectConfig(), clock=Clock())
    for name in ["www.google.com", "api.github.com", "cdn.example.org",
                 "mail.protonmail.com", "d1a2b3c4.cloudfront.net"]:
        assert not det.classify(name, "A").suspicious, name


def test_subdomain_fanout_flagged():
    cfg = DetectConfig(max_label_length=63, entropy_threshold=9.0, query_rate=10_000)
    det = ExfilDetector(cfg, clock=Clock())
    flagged = False
    for i in range(cfg.unique_subdomains + 2):
        v = det.classify(f"host{i}.fanout.example", "A")
        flagged = flagged or (v.reason == "subdomain-fanout")
    assert flagged


def test_payload_flood_flagged():
    cfg = DetectConfig(max_label_length=63, entropy_threshold=9.0,
                       unique_subdomains=10_000, query_rate=5)
    det = ExfilDetector(cfg, clock=Clock())
    flagged = False
    for _ in range(cfg.query_rate + 2):
        v = det.classify("static.flood.example", "TXT")
        flagged = flagged or (v.reason == "payload-flood")
    assert flagged


def test_observe_deduplicates_alerts_per_window():
    clock = Clock()
    det = ExfilDetector(DetectConfig(window_seconds=60), clock=clock)
    name = f"{_encoded_label(50)}.tunnel.example"
    first = det.observe(name, "TXT")
    second = det.observe(f"{_encoded_label(50)}.tunnel.example", "TXT")
    assert first is not None and first.kind == "dns-exfil"
    assert second is None  # throttled within the window
    clock.t += 61
    third = det.observe(f"{_encoded_label(50)}.tunnel.example", "TXT")
    assert third is not None  # new window, alerts again


def test_disabled_detector_emits_nothing():
    det = ExfilDetector(DetectConfig(enabled=False))
    assert det.observe(f"{_encoded_label(50)}.tunnel.example", "TXT") is None
