# test_bridge.py: unprivileged unit tests for bridge/bridge.py. Run anywhere:
#   python3 -m unittest tests/test_bridge.py
# Contracts: ARCHITECTURE.md Contract 3 (input events), Contract 4 (WebSocket protocol).
#
# Ported from the `solo` branch's tests (which targeted a different bridge implementation).
# Drives Bridge directly with in-memory fake clients; no sockets, no guard, no bcc.
import asyncio
import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bridge"))
try:
    import bridge
    from bridge import Bridge
except ImportError as exc:   # needs the `websockets` package, same as running the bridge
    raise unittest.SkipTest(f"bridge not importable: {exc}")

READY = '{"v":1,"ts":1.0,"type":"READY","mode":"audit","protect":["/p/.env"],"allow":["127.0.0.0/8"]}'


def ev(type_, ts=2.0, **kw):
    return json.dumps({"v": 1, "ts": ts, "type": type_, **kw})


class FakeClient:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(message)

    async def close(self, code=1000, reason=""):
        pass


def feed(b, lines):
    async def go():
        for line in lines:
            await b.publish(line)
    asyncio.run(go())


class TestBridge(unittest.TestCase):
    def test_malformed_lines_skipped_and_bridge_survives(self):
        b = Bridge()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            feed(b, ["not json", "[1, 2]", "42"])
        self.assertEqual(err.getvalue().count("Skipping malformed"), 3)
        self.assertEqual(len(b.recent), 0)
        feed(b, [READY])
        self.assertEqual(b.mode, "audit")
        self.assertEqual(len(b.recent), 1)

    def test_snapshot_before_ready_has_null_mode(self):
        snap = Bridge().snapshot()
        self.assertIsNone(snap["mode"])
        self.assertEqual((snap["v"], snap["type"], snap["guard_connected"]), (1, "SNAPSHOT", True))
        self.assertEqual((snap["protect"], snap["allow"], snap["tagged"], snap["recent"]), ([], [], [], []))

    def test_snapshot_after_ready(self):
        b = Bridge()
        feed(b, [READY])
        snap = b.snapshot()
        self.assertEqual((snap["mode"], snap["protect"], snap["allow"]), ("audit", ["/p/.env"], ["127.0.0.0/8"]))

    def test_events_forwarded_unchanged(self):
        b, c = Bridge(), FakeClient()
        b.clients.add(c)
        feed(b, [READY])
        self.assertEqual(c.sent, [READY])

    def test_repeat_tag_keeps_since(self):
        b = Bridge()
        feed(b, [ev("TAG", ts=10.0, tgid=7, comm="cat", file="/p/.env", parent_tgid=None),
                 ev("TAG", ts=20.0, tgid=7, comm="cat", file="/p/.env", parent_tgid=None)])
        self.assertEqual(b.snapshot()["tagged"],
                         [{"tgid": 7, "comm": "cat", "file": "/p/.env", "since": 10.0, "parent_tgid": None}])

    def test_tag_inherit_and_untag(self):
        b = Bridge()
        feed(b, [ev("TAG", ts=1.0, tgid=7, comm="python3", file="/p/.env", parent_tgid=None),
                 ev("TAG_INHERIT", ts=2.0, tgid=8, comm="python3", file="/p/.env", parent_tgid=7)])
        self.assertEqual([(t["tgid"], t["parent_tgid"]) for t in b.snapshot()["tagged"]], [(7, None), (8, 7)])
        feed(b, [ev("UNTAG", tgid=8), ev("UNTAG", tgid=99)])   # unknown tgid: no error
        self.assertEqual([t["tgid"] for t in b.snapshot()["tagged"]], [7])

    def test_recent_capped_at_50(self):
        b = Bridge()
        feed(b, [ev("ALLOW", ts=float(i), tgid=1) for i in range(60)])
        recent = b.snapshot()["recent"]
        self.assertEqual((len(recent), recent[0]["ts"], recent[-1]["ts"]), (50, 10.0, 59.0))

    def test_guard_exit_sends_guard_state_and_not_in_recent(self):
        b, c = Bridge(), FakeClient()
        b.clients.add(c)

        async def go():
            await b.publish(READY)
            await b.publish_guard_exit()
        asyncio.run(go())
        self.assertEqual(c.sent[0], READY)
        self.assertEqual(json.loads(c.sent[1]), {"v": 1, "type": "GUARD_STATE", "connected": False})
        self.assertFalse(b.guard_connected)
        self.assertFalse(b.snapshot()["guard_connected"])
        self.assertEqual([e["type"] for e in b.snapshot()["recent"]], ["READY"])

    def test_fake_story_reports_connected(self):
        b, c = Bridge(), FakeClient()
        b.clients.add(c)
        real_sleep = asyncio.sleep

        async def go():
            bridge.asyncio.sleep = lambda _s: real_sleep(0)   # skip the 1 s pacing
            try:
                task = asyncio.create_task(b.run_fake())
                while len(c.sent) < 7:
                    await real_sleep(0)
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            finally:
                bridge.asyncio.sleep = real_sleep
        asyncio.run(go())
        types = [json.loads(m)["type"] for m in c.sent[:7]]
        self.assertEqual(types, ["READY", "TAG", "ALLOW", "TAG_INHERIT", "BLOCK", "UNTAG", "UNTAG"])
        snap = b.snapshot()
        self.assertTrue(snap["guard_connected"])
        self.assertEqual((snap["mode"], snap["tagged"]), ("enforce", []))
        self.assertNotIn("GUARD_STATE", types)


if __name__ == "__main__":
    unittest.main()
