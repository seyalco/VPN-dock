"""Cross-namespace asyncio TCP bridge exposing the private proxy on 127.0.0.1."""

import asyncio
import os
import signal
import socket
import sys
import time

MAX_CONNECTIONS = 512
WRITE_HIGH = 262144
WRITE_LOW = 65536
HANDSHAKE_TIMEOUT = 4.0
MAX_HANDSHAKE_BUF = 1024
READY_TIMEOUT = 10.0
_UDP_REJECT = b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00"


def _set_nodelay(transport):
    sock = transport.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


def _safe_close(transport):
    if transport is not None and not transport.is_closing():
        transport.close()


class UpstreamProtocol(asyncio.Protocol):
    """Receive bytes from the private namespace proxy and backpressure the host socket."""

    def __init__(self, client):
        self.client = client
        self.transport = None
        self.buf = bytearray()
        self.socks_wait = False
        self.eof_seen = False

    def connection_made(self, transport):
        self.transport = transport
        _set_nodelay(transport)
        transport.set_write_buffer_limits(high=WRITE_HIGH, low=WRITE_LOW)
        self.client.upstream_connected(self)

    def data_received(self, data):
        if self.socks_wait:
            self.buf.extend(data)
            if len(self.buf) > MAX_HANDSHAKE_BUF:
                self.client._close()
                return
            if len(self.buf) < 2:
                return
            selected = bytes(self.buf[:2])
            del self.buf[:2]
            trailing = bytes(self.buf)
            self.buf.clear()
            self.socks_wait = False
            self.client.on_socks_method_reply(selected, trailing)
            return
        if self.client.transport and not self.client.transport.is_closing():
            self.client.transport.write(data)

    def pause_writing(self):
        if self.client.transport and not self.client.transport.is_closing():
            self.client.transport.pause_reading()

    def resume_writing(self):
        if (self.client.transport and not self.client.transport.is_closing()
                and self.client.state != "socks_method_wait"):
            self.client.transport.resume_reading()

    def eof_received(self):
        if self.socks_wait or self.client.state != "relay":
            self.client._close()
            return False
        self.eof_seen = True
        peer = self.client.transport
        if peer is not None and not peer.is_closing() and peer.can_write_eof():
            peer.write_eof()
        if self.client.eof_seen:
            self.client._close()
            return False
        return True

    def connection_lost(self, exc):
        self.client._close()


class ClientProtocol(asyncio.Protocol):
    """Relay one host connection after verifying it is HTTP or TCP-only SOCKS5."""

    def __init__(self, loop, target_host, target_port, active_clients):
        self.loop = loop
        self.target_host = target_host
        self.target_port = target_port
        self.active_clients = active_clients
        self.transport = None
        self.upstream = None
        self.state = "init"
        self.buf = bytearray()
        self.eof_seen = False
        self.closed = False
        self._timer = None
        self._connect_task = None

    def connection_made(self, transport):
        if len(self.active_clients) >= MAX_CONNECTIONS:
            transport.close()
            return
        self.active_clients.add(self)
        self.transport = transport
        _set_nodelay(transport)
        transport.set_write_buffer_limits(high=WRITE_HIGH, low=WRITE_LOW)
        transport.pause_reading()
        self._timer = self.loop.call_later(HANDSHAKE_TIMEOUT, self._abort_handshake)
        self._connect_task = self.loop.create_task(self._connect_upstream())

    async def _connect_upstream(self):
        try:
            await asyncio.wait_for(
                self.loop.create_connection(
                    lambda: UpstreamProtocol(self), self.target_host, self.target_port,
                ),
                timeout=HANDSHAKE_TIMEOUT,
            )
        except Exception:
            self._close()

    def upstream_connected(self, upstream):
        self.upstream = upstream
        if self.closed or not self.transport or self.transport.is_closing():
            _safe_close(upstream.transport)
            return
        self.transport.resume_reading()

    def _cancel_timer(self):
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _abort_handshake(self):
        self._timer = None
        if self.state != "relay":
            self._close()

    def _close(self):
        self.closed = True
        self._cancel_timer()
        self.active_clients.discard(self)
        _safe_close(self.transport)
        if self.upstream is not None:
            _safe_close(self.upstream.transport)

    def force_close(self):
        self.closed = True
        self._cancel_timer()
        self.active_clients.discard(self)
        if self._connect_task is not None and not self._connect_task.done():
            self._connect_task.cancel()
        if self.transport is not None and not self.transport.is_closing():
            self.transport.abort()
        if self.upstream is not None and self.upstream.transport is not None and not self.upstream.transport.is_closing():
            self.upstream.transport.abort()

    def data_received(self, data):
        if self.state == "relay":
            if self.upstream and self.upstream.transport and not self.upstream.transport.is_closing():
                self.upstream.transport.write(data)
            return
        self.buf.extend(data)
        if len(self.buf) > MAX_HANDSHAKE_BUF:
            self._close()
            return
        if self.state == "init":
            if self.buf[0] != 0x05:
                self._cancel_timer()
                self.state = "relay"
                self.upstream.transport.write(bytes(self.buf))
                self.buf.clear()
                return
            self.state = "socks_greeting"
        if self.state == "socks_greeting":
            if len(self.buf) < 2:
                return
            need = 2 + self.buf[1]
            if len(self.buf) < need:
                return
            greeting = bytes(self.buf[:need])
            del self.buf[:need]
            self.state = "socks_method_wait"
            self.upstream.socks_wait = True
            self.transport.pause_reading()
            self.upstream.transport.write(greeting)
            return
        if self.state == "socks_req":
            self._process_socks_req()

    def on_socks_method_reply(self, selected, trailing):
        if self.closed or not self.transport or self.transport.is_closing():
            return
        self.transport.write(selected)
        if selected != b"\x05\x00":
            self._close()
            return
        if trailing:
            self.transport.write(trailing)
        self.state = "socks_req"
        self.transport.resume_reading()
        if self.buf:
            self._process_socks_req()

    def _process_socks_req(self):
        if len(self.buf) < 4:
            return
        if self.buf[:3] != b"\x05\x01\x00":
            self.transport.write(_UDP_REJECT)
            self._close()
            return
        self._cancel_timer()
        self.state = "relay"
        self.upstream.transport.write(bytes(self.buf))
        self.buf.clear()
        if self.eof_seen and self.upstream.transport.can_write_eof():
            self.upstream.transport.write_eof()

    def pause_writing(self):
        if self.upstream and self.upstream.transport and not self.upstream.transport.is_closing():
            self.upstream.transport.pause_reading()

    def resume_writing(self):
        if self.upstream and self.upstream.transport and not self.upstream.transport.is_closing():
            self.upstream.transport.resume_reading()

    def eof_received(self):
        self.eof_seen = True
        if self.state != "relay":
            if self.state == "socks_method_wait":
                return True
            self._close()
            return False
        peer = self.upstream.transport if self.upstream else None
        if peer is not None and not peer.is_closing() and peer.can_write_eof():
            peer.write_eof()
        if self.upstream is not None and self.upstream.eof_seen:
            self._close()
            return False
        return True

    def connection_lost(self, exc):
        self._cancel_timer()
        self.active_clients.discard(self)
        if self._connect_task is not None and not self._connect_task.done():
            self._connect_task.cancel()
        self.closed = True
        if self.upstream is not None:
            _safe_close(self.upstream.transport)


async def _wait_upstream_ready(host, port, stop):
    deadline = time.monotonic() + READY_TIMEOUT
    while not stop.is_set() and time.monotonic() < deadline:
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=0.5)
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            reply = await asyncio.wait_for(reader.readexactly(2), timeout=0.5)
            if reply == b"\x05\x00":
                return True
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            if writer is not None:
                writer.close()
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.05)
        except asyncio.TimeoutError:
            pass
    return False


async def run_bridge(listen_fd, ready_fd, target_host, target_port):
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass

    if not await _wait_upstream_ready(target_host, target_port, stop):
        for fd in (listen_fd, ready_fd):
            try:
                os.close(fd)
            except OSError:
                pass
        return 0 if stop.is_set() else 1

    lsock = socket.fromfd(listen_fd, socket.AF_INET, socket.SOCK_STREAM)
    os.close(listen_fd)
    lsock.listen(MAX_CONNECTIONS)
    lsock.setblocking(False)

    active_clients = set()
    server = await loop.create_server(
        lambda: ClientProtocol(loop, target_host, target_port, active_clients),
        sock=lsock,
    )
    try:
        os.write(ready_fd, b"READY\n")
    finally:
        os.close(ready_fd)

    try:
        await stop.wait()
    finally:
        server.close()
        for client in list(active_clients):
            client.force_close()
    return 0


def main():
    if len(sys.argv) != 5:
        raise SystemExit("Usage: bridge_worker.py LISTEN_FD READY_FD TARGET_HOST TARGET_PORT")
    listen_fd = int(sys.argv[1])
    ready_fd = int(sys.argv[2])
    target_host = sys.argv[3]
    target_port = int(sys.argv[4])
    return asyncio.run(run_bridge(listen_fd, ready_fd, target_host, target_port))


if __name__ == "__main__":
    raise SystemExit(main())
