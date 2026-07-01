from filtering.blocklist import Blocklist, parse_line


def test_parse_hosts_and_plain_and_comments():
    assert parse_line("0.0.0.0 ads.example.com") == ("ads.example.com", False)
    assert parse_line("127.0.0.1  tracker.net  # inline") == ("tracker.net", False)
    assert parse_line("plain-domain.org") == ("plain-domain.org", False)
    assert parse_line("*.doubleclick.net") == ("doubleclick.net", True)
    assert parse_line("# comment") is None
    assert parse_line("! adblock comment") is None
    assert parse_line("   ") is None
    assert parse_line("not_a_domain") is None  # single label, no dot


def test_normalization_lowercases_and_strips_dot():
    assert parse_line("ADS.Example.COM.") == ("ads.example.com", False)


def test_exact_match():
    bl = Blocklist()
    bl.load_lines(["ads.example.com"])
    assert bl.is_blocked("ads.example.com")
    assert bl.is_blocked("ADS.example.com.")  # normalized
    assert not bl.is_blocked("sub.ads.example.com")  # exact does not cover subdomains
    assert not bl.is_blocked("example.com")


def test_wildcard_blocks_apex_and_subdomains():
    bl = Blocklist()
    bl.load_lines(["*.doubleclick.net"])
    assert bl.is_blocked("doubleclick.net")
    assert bl.is_blocked("ads.doubleclick.net")
    assert bl.is_blocked("a.b.doubleclick.net")
    assert not bl.is_blocked("notdoubleclick.net")
    assert not bl.is_blocked("doubleclick.net.evil.com")


def test_allowlist_overrides_block():
    bl = Blocklist()
    bl.load_lines(["*.doubleclick.net"])
    bl.load_lines(["stats.doubleclick.net"], allow=True)
    assert not bl.is_blocked("stats.doubleclick.net")
    assert bl.is_blocked("ads.doubleclick.net")


def test_allowlist_wildcard_overrides():
    bl = Blocklist()
    bl.load_lines(["*.tracker.net"])
    bl.load_lines(["*.tracker.net"], allow=True)
    assert not bl.is_blocked("a.tracker.net")


def test_len_counts_block_rules_only():
    bl = Blocklist()
    added = bl.load_lines(["a.com", "*.b.com", "# x", "c.com"])
    assert added == 3
    assert len(bl) == 3
