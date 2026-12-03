#!/usr/bin/env python3
"""Public seed relays on the Helsinki host (5.78.142.246).

v12 :19312 is that host's own node, so it is not relayed.
v1 :19301 is the archive. Observers pull the join snapshot from it.

2.11.25: timeouts. Before, a pair whose far side died (joiner gone, NAT
dropped, seat restarted) stayed open with no limit: the pipe waited forever
on read, or on drain() into a dead peer, and the seat kept writing into the
half-dead session. Now:

* connect to the seat times out after CONNECT_TIMEOUT s;
* both sockets get TCP keepalive and TCP_USER_TIMEOUT (dead path ~30 s);
* a drain() stuck longer than DRAIN_TIMEOUT s closes the pair;
* a pair with no bytes either way for IDLE_TIMEOUT s is closed (seats send
  a Pong every tick, so a live session is never that quiet);
* when one direction ends, the other is closed too (was: left half-open).

Env overrides (rehearsal only): FPL_RELAY_ROUTES="listen:host:port,...",
FPL_RELAY_BIND, FPL_RELAY_CONNECT_TIMEOUT, FPL_RELAY_DRAIN_TIMEOUT,
FPL_RELAY_IDLE_TIMEOUT.
"""
import asyncio
import os
import socket
import time

ROUTES = (
    (19301, "100.64.0.1", 19301),
    (19303, "100.64.0.3", 19303),
    (19306, "100.64.0.6", 19306),
    (19307, "100.64.0.7", 19307),
    (19311, "100.64.0.3", 19311),
    (19313, "100.64.0.4", 19313),
)

CONNECT_TIMEOUT = float(os.environ.get("FPL_RELAY_CONNECT_TIMEOUT", "10"))
DRAIN_TIMEOUT = float(os.environ.get("FPL_RELAY_DRAIN_TIMEOUT", "30"))
IDLE_TIMEOUT = float(os.environ.get("FPL_RELAY_IDLE_TIMEOUT", "180"))
READ_SIZE = 1 << 16

KEEPIDLE, KEEPINTVL, KEEPCNT, USER_TIMEOUT_MS = 15, 5, 3, 30_000


def routes_from_env(raw, default=ROUTES):
    if not raw:
        return default
    out = []
    for part in raw.split(","):
        listen, host, port = part.strip().rsplit(":", 2)
        out.append((int(listen), host, int(port)))
    return tuple(out)


def set_liveness(writer):
    """Keepalive + TCP_USER_TIMEOUT on the socket under an asyncio writer."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return 0
    n = 0
    opts = [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
    for name, val in (
        ("TCP_KEEPIDLE", KEEPIDLE),
        ("TCP_KEEPINTVL", KEEPINTVL),
        ("TCP_KEEPCNT", KEEPCNT),
        ("TCP_USER_TIMEOUT", USER_TIMEOUT_MS),
    ):
        if hasattr(socket, name):
            opts.append((socket.IPPROTO_TCP, getattr(socket, name), val))
    for level, opt, val in opts:
        try:
            sock.setsockopt(level, opt, val)
            n += 1
        except OSError:
            pass
    return n


class Pair:
    """Last-activity clock shared by both directions of one relayed session."""

    def __init__(self):
        self.last = time.monotonic()

    def touch(self):
        self.last = time.monotonic()

    def idle_for(self):
        return time.monotonic() - self.last


def _close(writer):
    try:
        writer.close()
    except Exception:
        pass


async def pipe(reader, writer, pair, drain_timeout=None):
    drain_timeout = DRAIN_TIMEOUT if drain_timeout is None else drain_timeout
    try:
        while True:
            data = await reader.read(READ_SIZE)
            if not data:
                break
            pair.touch()
            writer.write(data)
            await asyncio.wait_for(writer.drain(), drain_timeout)
            pair.touch()
    except Exception:
        pass
    finally:
        _close(writer)


async def idle_watch(pair, idle_timeout, tick=None):
    tick = tick if tick is not None else max(0.05, min(5.0, idle_timeout / 4))
    while pair.idle_for() < idle_timeout:
        await asyncio.sleep(tick)


async def relay_pair(client_r, client_w, up_r, up_w, idle_timeout=None, drain_timeout=None):
    """Run both directions; when either ends (or the pair idles), close both."""
    idle_timeout = IDLE_TIMEOUT if idle_timeout is None else idle_timeout
    pair = Pair()
    tasks = [
        asyncio.ensure_future(pipe(client_r, up_w, pair, drain_timeout)),
        asyncio.ensure_future(pipe(up_r, client_w, pair, drain_timeout)),
        asyncio.ensure_future(idle_watch(pair, idle_timeout)),
    ]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        _close(client_w)
        _close(up_w)
        await asyncio.gather(*tasks, return_exceptions=True)


async def handle(client_r, client_w, host, port):
    set_liveness(client_w)
    try:
        up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), CONNECT_TIMEOUT)
    except Exception:
        _close(client_w)
        return
    set_liveness(up_w)
    await relay_pair(client_r, client_w, up_r, up_w)


async def main():
    servers = []
    bind = os.environ.get("FPL_RELAY_BIND", "0.0.0.0")
    for listen, host, port in routes_from_env(os.environ.get("FPL_RELAY_ROUTES", "")):
        server = await asyncio.start_server(
            lambda r, w, h=host, p=port: handle(r, w, h, p), bind, listen
        )
        print(f"relay {bind}:{listen} -> {host}:{port}", flush=True)
        servers.append(server)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
