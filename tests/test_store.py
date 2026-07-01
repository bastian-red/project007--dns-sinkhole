import os

from storage.store import SinkholeStore


def make_store(tmp_path):
    return SinkholeStore(os.path.join(tmp_path, "test.db"))


def test_log_and_aggregate_stats(tmp_path):
    store = make_store(tmp_path)
    store.log_query("10.0.0.1", "example.com", "A", "allowed", "NOERROR", 12.0)
    store.log_query("10.0.0.1", "ads.example.com", "A", "blocked", "BLOCKED", 0.0)
    store.log_query("10.0.0.2", "ads.example.com", "A", "blocked", "BLOCKED", 0.0)
    store.log_query("10.0.0.2", "example.com", "A", "cached", "NOERROR", 0.0)

    s = store.stats()
    assert s["total"] == 4
    assert s["blocked"] == 2
    assert s["allowed"] == 1
    assert s["cached"] == 1
    assert s["block_rate"] == 0.5
    assert s["unique_domains"] == 2
    assert s["unique_clients"] == 2
    assert s["top_blocked"][0] == {"key": "ads.example.com", "count": 2}
    store.close()


def test_alerts_logged_and_recent(tmp_path):
    store = make_store(tmp_path)
    store.log_alert("10.0.0.9", "dns-exfil", "tunnel.example", "encoded-label")
    s = store.stats()
    assert s["alert_count"] == 1
    assert s["recent_alerts"][0]["domain"] == "tunnel.example"
    store.close()


def test_persists_across_reopen(tmp_path):
    path = os.path.join(tmp_path, "p.db")
    store = SinkholeStore(path)
    store.log_query("1.1.1.1", "x.com", "A", "allowed", "NOERROR", 1.0)
    store.close()
    reopened = SinkholeStore(path)
    assert reopened.stats()["total"] == 1
    reopened.close()
