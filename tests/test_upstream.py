import socket
import threading

import pytest
import responses

from upstream.doh import DNS_MESSAGE, forward_doh
from upstream.forward import UpstreamError, forward
from tests.helpers import query_wire, upstream_answer


class UDPEcho:
    """Tiny loopback UDP DNS server that answers every query with a canned wire."""

    def __init__(self, response: bytes):
        self.response = response
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        self.sock.settimeout(0.2)
        while not self._stop:
            try:
                _, addr = self.sock.recvfrom(65535)
                self.sock.sendto(self.response, addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self._stop = True
        self.sock.close()


def test_forward_returns_upstream_answer():
    canned = upstream_answer("example.com", "5.6.7.8")
    with UDPEcho(canned) as echo:
        out = forward(query_wire("example.com"), [f"127.0.0.1:{echo.port}"], timeout=1.0)
    assert out == canned


def test_forward_fails_over_to_next_upstream():
    canned = upstream_answer("example.com", "5.6.7.8")
    with UDPEcho(canned) as echo:
        # First upstream: a port with nobody listening -> timeout -> failover.
        upstreams = ["127.0.0.1:1", f"127.0.0.1:{echo.port}"]
        out = forward(query_wire("example.com"), upstreams, timeout=0.4)
    assert out == canned


def test_forward_raises_when_all_fail():
    with pytest.raises(UpstreamError):
        forward(query_wire("example.com"), ["127.0.0.1:1"], timeout=0.3)


@responses.activate
def test_doh_posts_and_returns_wire():
    canned = upstream_answer("example.com", "1.1.1.1")
    responses.add(
        responses.POST, "https://doh.test/dns-query",
        body=canned, content_type=DNS_MESSAGE, status=200,
    )
    out = forward_doh(query_wire("example.com"), "https://doh.test/dns-query")
    assert out == canned


@responses.activate
def test_doh_http_error_raises_upstream_error():
    responses.add(responses.POST, "https://doh.test/dns-query", status=502)
    with pytest.raises(UpstreamError):
        forward_doh(query_wire("example.com"), "https://doh.test/dns-query")


@responses.activate
def test_doh_wrong_content_type_raises():
    responses.add(responses.POST, "https://doh.test/dns-query",
                  body=b"nope", content_type="text/html", status=200)
    with pytest.raises(UpstreamError):
        forward_doh(query_wire("example.com"), "https://doh.test/dns-query")
