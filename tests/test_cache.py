from cache.dnscache import DNSCache


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def test_hit_and_miss_accounting():
    clock = FakeClock()
    cache = DNSCache(clock=clock)
    key = ("example.com", "A")
    assert cache.get(key) is None
    cache.put(key, b"wire", ttl=300)
    hit = cache.get(key)
    assert hit is not None
    wire, elapsed = hit
    assert wire == b"wire" and elapsed == 0
    assert cache.stats()["hits"] == 1
    assert cache.stats()["misses"] == 1


def test_elapsed_reported_for_restamping():
    clock = FakeClock()
    cache = DNSCache(clock=clock)
    key = ("example.com", "A")
    cache.put(key, b"wire", ttl=300)
    clock.advance(42)
    _, elapsed = cache.get(key)
    assert elapsed == 42


def test_ttl_expiry_drops_entry():
    clock = FakeClock()
    cache = DNSCache(clock=clock)
    key = ("example.com", "A")
    cache.put(key, b"wire", ttl=10)
    clock.advance(11)
    assert cache.get(key) is None
    assert cache.stats()["expirations"] == 1
    assert len(cache) == 0


def test_zero_ttl_not_cached():
    cache = DNSCache()
    cache.put(("x.com", "A"), b"w", ttl=0)
    assert len(cache) == 0


def test_ttl_clamped_to_max():
    clock = FakeClock()
    cache = DNSCache(max_ttl=60, clock=clock)
    key = ("x.com", "A")
    cache.put(key, b"w", ttl=100000)
    clock.advance(59)
    assert cache.get(key) is not None
    clock.advance(2)
    assert cache.get(key) is None  # clamped to 60s


def test_lru_eviction():
    cache = DNSCache(maxsize=2)
    cache.put(("a", "A"), b"a", 300)
    cache.put(("b", "A"), b"b", 300)
    cache.get(("a", "A"))          # a is now most-recently-used
    cache.put(("c", "A"), b"c", 300)  # evicts b (least recent)
    assert cache.get(("b", "A")) is None
    assert cache.get(("a", "A")) is not None
    assert cache.get(("c", "A")) is not None
    assert cache.stats()["evictions"] == 1
