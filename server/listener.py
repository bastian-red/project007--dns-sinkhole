"""asyncio UDP + TCP DNS listener that feeds the resolver.

The resolver does blocking work (upstream sockets, DoH HTTP), so each query is
resolved in the default thread-pool executor and the event loop only shuttles
bytes. UDP uses a :class:`asyncio.DatagramProtocol`; TCP uses ``start_server``
with the standard 2-byte length framing.
"""

from __future__ import annotations

import asyncio
import struct

from core.resolver import Resolver


class _UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, resolver: Resolver, loop: asyncio.AbstractEventLoop) -> None:
        self._resolver = resolver
        self._loop = loop
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        future = self._loop.run_in_executor(None, self._resolver.resolve, data, addr[0])
        future.add_done_callback(lambda f: self._send(f, addr))

    def _send(self, future, addr) -> None:
        try:
            response = future.result()
        except Exception:
            return
        if self.transport is not None:
            self.transport.sendto(response, addr)


class DNSListener:
    """Owns the UDP transport and optional TCP server for one bind address."""

    def __init__(self, resolver: Resolver, host: str, port: int, tcp: bool = True) -> None:
        self.resolver = resolver
        self.host = host
        self.port = port
        self.tcp = tcp
        self._transport: asyncio.DatagramTransport | None = None
        self._tcp_server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPProtocol(self.resolver, loop),
            local_addr=(self.host, self.port),
        )
        if self.tcp:
            self._tcp_server = await asyncio.start_server(
                self._handle_tcp, self.host, self.port)

    async def _handle_tcp(self, reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter) -> None:
        loop = asyncio.get_running_loop()
        peer = writer.get_extra_info("peername")
        client = peer[0] if peer else "?"
        try:
            header = await reader.readexactly(2)
            (length,) = struct.unpack("!H", header)
            query = await reader.readexactly(length)
            response = await loop.run_in_executor(None, self.resolver.resolve, query, client)
            writer.write(struct.pack("!H", len(response)) + response)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    async def serve_forever(self) -> None:
        await self.start()
        # Sleep forever; cancellation (Ctrl-C) unwinds through stop().
        try:
            await asyncio.Event().wait()
        finally:
            await self.stop()

    async def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None
        if self._tcp_server is not None:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None
