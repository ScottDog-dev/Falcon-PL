#!/usr/bin/env python3
"""Tests for pl-seat-relay.py timeouts (2.11.25). Run: python3 test_pl_seat_relay.py"""
import asyncio
import importlib.util
import os
import unittest

_spec = importlib.util.spec_from_file_location(
    "pl_seat_relay", os.path.join(os.path.dirname(os.path.abspath(__file__)), "pl-seat-relay.py")
)
relay = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(relay)


async def _pair_of_sockets():
    """(client side r/w as seen by relay, far client r/w) over loopback."""
    accepted = asyncio.get_running_loop().create_future()

    async def on_conn(r, w):
        accepted.set_result((r, w))

    srv = await asyncio.start_server(on_conn, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    far_r, far_w = await asyncio.open_connection("127.0.0.1", port)
    near_r, near_w = await accepted
    return srv, (near_r, near_w), (far_r, far_w)


class RelayTimeouts(unittest.TestCase):
    def test_routes_default_and_env(self):
        self.assertEqual(relay.routes_from_env(""), relay.ROUTES)
        self.assertEqual(
            relay.routes_from_env("29301:127.0.0.1:39301, 29303:10.0.0.3:19303"),
            ((29301, "127.0.0.1", 39301), (29303, "10.0.0.3", 19303)),
        )

    def test_bytes_flow_and_one_side_close_closes_other(self):
        async def run():
            s1, (c_r, c_w), (joiner_r, joiner_w) = await _pair_of_sockets()
            s2, (u_r, u_w), (seat_r, seat_w) = await _pair_of_sockets()
            self.assertGreaterEqual(relay.set_liveness(c_w), 1)
            task = asyncio.ensure_future(relay.relay_pair(c_r, c_w, u_r, u_w, idle_timeout=30))
            joiner_w.write(b"need\n")
            await joiner_w.drain()
            self.assertEqual(await asyncio.wait_for(seat_r.readline(), 2), b"need\n")
            seat_w.write(b"chunk\n")
            await seat_w.drain()
            self.assertEqual(await asyncio.wait_for(joiner_r.readline(), 2), b"chunk\n")
            # Seat side goes away: the joiner side must be closed too.
            seat_w.close()
            await asyncio.wait_for(task, 3)
            self.assertEqual(await asyncio.wait_for(joiner_r.read(), 2), b"")
            s1.close()
            s2.close()

        asyncio.run(run())

    def test_idle_pair_is_closed(self):
        async def run():
            s1, (c_r, c_w), (joiner_r, _jw) = await _pair_of_sockets()
            s2, (u_r, u_w), (seat_r, _sw) = await _pair_of_sockets()
            t0 = asyncio.get_running_loop().time()
            await asyncio.wait_for(relay.relay_pair(c_r, c_w, u_r, u_w, idle_timeout=0.4), 3)
            self.assertLess(asyncio.get_running_loop().time() - t0, 2.5)
            self.assertEqual(await asyncio.wait_for(joiner_r.read(), 2), b"")
            self.assertEqual(await asyncio.wait_for(seat_r.read(), 2), b"")
            s1.close()
            s2.close()

        asyncio.run(run())

    def test_stuck_drain_closes_pair(self):
        async def run():
            s1, (c_r, c_w), (joiner_r, joiner_w) = await _pair_of_sockets()
            s2, (u_r, u_w), (seat_r, seat_w) = await _pair_of_sockets()
            # Joiner never reads: shrink buffers so drain() blocks.
            c_w.transport.set_write_buffer_limits(high=1024)
            task = asyncio.ensure_future(
                relay.relay_pair(c_r, c_w, u_r, u_w, idle_timeout=60, drain_timeout=0.5)
            )
            blob = b"x" * (1 << 20)

            async def flood():
                try:
                    for _ in range(64):
                        seat_w.write(blob)
                        await seat_w.drain()
                except Exception:
                    pass

            f = asyncio.ensure_future(flood())
            await asyncio.wait_for(task, 10)
            f.cancel()
            s1.close()
            s2.close()

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
