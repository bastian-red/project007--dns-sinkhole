import os

import responses

from filtering.blocklist import Blocklist
from filtering.updater import compile_lists, read_sources, update

HOSTS_BODY = """
# a hosts-format list
0.0.0.0 ads.example.com
0.0.0.0 track.example.com
127.0.0.1 ads.example.com
"""

DOMAIN_BODY = """
! adblock header
plain.example.net
*.wild.example.net
"""


def test_compile_lists_dedupes_and_keeps_wildcards():
    domains = compile_lists([HOSTS_BODY, DOMAIN_BODY])
    assert "ads.example.com" in domains
    assert "track.example.com" in domains
    assert "plain.example.net" in domains
    assert "*.wild.example.net" in domains
    # ads.example.com appeared twice but is deduped.
    assert len([d for d in domains if d == "ads.example.com"]) == 1


def test_read_sources_skips_comments(tmp_path):
    path = os.path.join(tmp_path, "sources.txt")
    with open(path, "w") as f:
        f.write("# header\nhttps://a.test/list\n\nhttps://b.test/list # inline\n")
    assert read_sources(path) == ["https://a.test/list", "https://b.test/list"]


@responses.activate
def test_update_writes_reloadable_file(tmp_path):
    responses.add(responses.GET, "https://a.test/hosts", body=HOSTS_BODY, status=200)
    responses.add(responses.GET, "https://b.test/domains", body=DOMAIN_BODY, status=200)
    dest = os.path.join(tmp_path, "compiled.txt")
    result = update(dest, sources=["https://a.test/hosts", "https://b.test/domains"])

    assert result.sources_ok == 2
    assert result.sources_failed == 0
    assert result.unique_domains == 4
    # The written file reloads through the blocklist parser.
    bl = Blocklist()
    bl.load_file(dest)
    assert bl.is_blocked("ads.example.com")
    assert bl.is_blocked("sub.wild.example.net")  # wildcard round-tripped


@responses.activate
def test_update_tolerates_a_failed_source(tmp_path):
    responses.add(responses.GET, "https://ok.test/hosts", body=HOSTS_BODY, status=200)
    responses.add(responses.GET, "https://dead.test/list", status=500)
    dest = os.path.join(tmp_path, "compiled.txt")
    result = update(dest, sources=["https://ok.test/hosts", "https://dead.test/list"])
    assert result.sources_ok == 1
    assert result.sources_failed == 1
