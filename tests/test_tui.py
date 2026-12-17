"""Headless TUI tests (Textual Pilot) on top of the fake pipe transport."""
import asyncio, os, shutil, sys, tempfile, threading, time, unittest
from pathlib import Path
from unittest import mock

import fakenet
from fakenet import T
import tui
from textual.widgets import RadioSet, RichLog

PNG = b"\x89PNG\r\n\x1a\n" + os.urandom(70_000)


def imgfile(data=PNG, name="pic.png"):
    p = Path(tempfile.mkdtemp()) / name
    p.write_bytes(data)
    return str(p)


def fake_pipe_send(self, host, data):
    target = fakenet.REG.get(host.lower())
    if target is None:
        raise OSError(f"unreachable: {host}")
    threading.Thread(target=target._handle_raw, args=(data,), daemon=True).start()


class Case(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        fakenet.REG.clear()
        mock.patch.object(tui.Net, "_pipe_send", fake_pipe_send).start()
        self.folder = Path(tempfile.mkdtemp())
        self.app = tui.ChatApp("alice", self.folder, host="host-app")
        self.cm = self.app.run_test(size=(120, 40))
        self.pilot = await self.cm.__aenter__()
        fakenet.REG["host-app"] = self.app.net
        self.bells, self.popups, self.notes, self.opened = [], [], [], []
        self.app.bell = lambda: self.bells.append(1)
        self.app.notify = lambda msg, **kw: self.notes.append((str(msg), kw.get("severity", "information")))
        mock.patch.object(tui, "popup", lambda t, b: self.popups.append((t, b))).start()
        mock.patch.object(tui, "open_file", lambda p: self.opened.append(p) or True).start()
        self.bob = T("bob", "host-b.corp.local")

    async def asyncTearDown(self):
        await self.cm.__aexit__(None, None, None)
        mock.patch.stopall()
        self.bob.close()

    async def until(self, cond, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            if cond():
                return True
            await self.pilot.pause(0.05)
        return False

    async def link(self):
        self.app.connect("host-b.corp.local")
        self.assertTrue(await self.until(lambda: self.app.net.peers and self.bob.peers))
        self.bid = next(iter(self.app.net.peers))
        self.aid = self.app.net.me

    async def submit(self, text):
        inp = self.app.query_one("#msg")
        inp.focus(); inp.value = text
        await self.pilot.press("enter")

    def labels(self):
        return [str(i.query_one(tui.Label).render()) for i in self.app.query_one("#chats").children]

    def shown(self):
        return ["".join(seg.text for seg in strip) for strip in self.app.query_one(RichLog).lines]


class Resolve(unittest.TestCase):
    def test_resolve(self):
        self.assertEqual(tui.resolve("  \\\\WAP183445  "), "WAP183445")
        self.assertEqual(tui.resolve("10.0.0.5"), "10.0.0.5")
        self.assertEqual(tui.resolve("host.corp.local"), "host.corp.local")
        for bad in ("", "bad host", "a/b", "x" * 300, "evil\\share"):
            with self.assertRaises(ValueError):
                tui.resolve(bad)
        with mock.patch.object(tui, "mac_to_ip", lambda m: "10.1.2.3"):
            self.assertEqual(tui.resolve("aa:bb:cc:dd:ee:ff"), "10.1.2.3")
            self.assertEqual(tui.resolve("AA-BB-CC-DD-EE-FF"), "10.1.2.3")

    def test_version(self):
        self.assertRegex(tui.version(), r"^\d+\.\d+\.\d+( \([0-9a-f]{4,40}\))?$")
        with mock.patch("subprocess.run", side_effect=OSError("no git")):
            self.assertEqual(tui.version(), __import__("whisper").VERSION)
        with self.assertRaises(SystemExit) as cm, mock.patch("sys.stdout") as out:
            tui.parse_args(["--version"])
        self.assertEqual(cm.exception.code, 0)

    def test_default_name_is_hostname(self):
        import socket
        self.assertEqual(tui.parse_args([]).name, socket.gethostname())
        self.assertEqual(tui.parse_args(["--no-bell"]).name, socket.gethostname())
        a = tui.parse_args(["Bob", "--popups", "off"])
        self.assertEqual((a.name, a.popups), ("Bob", "off"))

    def test_no_udp_left(self):
        src = (Path(tui.__file__).parent / "whisper.py").read_text() + Path(tui.__file__).read_text()
        for word in ("SOCK_DGRAM", "multicast", "MSG_PORT", "IP_ADD_MEMBERSHIP", "sendto"):
            self.assertNotIn(word, src)


class Chat(Case):
    async def test_version_is_shown_in_the_sidebar(self):
        self.assertIn(f"LAN-Whisper v{tui.version()}", str(self.app.query_one("#ver", tui.Label).render()))

    async def test_add_chat_dialog_and_persistence(self):
        await self.pilot.press("ctrl+n"); await self.pilot.pause(0.2)
        self.assertEqual(type(self.app.screen).__name__, "AddChat")
        self.assertFalse(self.app.screen.query(RadioSet))               # no transport choice any more
        self.app.screen.query_one(tui.Input).value = "host-b.corp.local"
        await self.pilot.press("enter")
        self.assertTrue(await self.until(lambda: self.app.net.peers and self.bob.peers))
        self.assertEqual(__import__("json").loads((self.folder / "contacts.json").read_text()),
                         [["pipe", "host-b.corp.local"]])
        self.assertTrue(any("bob" in t for t in self.labels()))
        self.assertFalse(any("waiting" in t for t in self.labels()))        # short name matches the FQDN

    async def test_unreachable_host_reports_error(self):
        self.app.connect("nowhere")
        self.assertTrue(await self.until(lambda: any(s == "error" for _, s in self.notes)))

    async def test_dm_does_not_block_ui(self):
        await self.link()
        self.app.show(self.bid)
        orig = fake_pipe_send
        with mock.patch.object(tui.Net, "_pipe_send", lambda s, h, d: (time.sleep(1.0), orig(s, h, d))):
            t0 = time.time()
            await self.submit("slow one")
            self.assertLess(time.time() - t0, 0.6)
            self.assertEqual(self.app.query_one("#msg").value, "")
            self.assertTrue(await self.until(lambda: ("dm", "alice", "slow one") in self.bob.log, 6))
            self.assertTrue(await self.until(lambda: "me: slow one" in self.app.history[self.bid]))

    async def test_dm_lines_show_time_when_reopened(self):
        await self.link()
        self.app.show(self.bid)
        await self.submit("hi")
        self.assertTrue(await self.until(lambda: "me: hi" in self.app.history[self.bid]))
        self.bob.send(self.aid, "yo")
        self.assertTrue(await self.until(lambda: "bob: yo" in self.app.history[self.bid]))
        want = [r"^\d\d:\d\d me: hi", r"^\d\d:\d\d bob: yo"]
        self.assertEqual(len(self.shown()), 2)
        for line, rx in zip(self.shown(), want):
            self.assertRegex(line, rx)
        self.app.show(self.bid)                                               # reopening redraws with the same times
        for line, rx in zip(self.shown(), want):
            self.assertRegex(line, rx)

    async def test_incoming_dm_badge_bell_popup(self):
        await self.link()
        self.bob.send(self.aid, "psst")
        self.assertTrue(await self.until(lambda: self.app.unread.get(self.bid) == 1))
        self.assertEqual((len(self.bells), self.popups), (1, [("bob", "New message")]))
        self.assertTrue(any("[1]" in t for t in self.labels()))
        self.assertEqual(self.app.title, "LAN-Whisper (1)")
        self.app.show(self.bid)
        self.assertEqual((self.app.unread, self.app.title), ({}, "LAN-Whisper"))

    async def test_popup_text_mode_and_throttle(self):
        self.app.popups = "text"
        await self.link()
        self.bob.send(self.aid, "secret"); self.bob.send(self.aid, "again")
        self.assertTrue(await self.until(lambda: self.app.unread.get(self.bid) == 2))
        self.assertEqual(len(self.popups), 1)                              # throttled: one popup for the burst
        self.assertIn(self.popups[0], [("bob", "secret"), ("bob", "again")])   # packets may overtake each other

    async def test_popups_off(self):
        self.app.popups = "off"
        await self.link()
        self.bob.send(self.aid, "x")
        self.assertTrue(await self.until(lambda: self.app.unread.get(self.bid) == 1))
        self.assertEqual(self.popups, [])


class GroupSync(Case):
    async def group_of_three(self):
        """app, bob and carol in the group 'team'; the group chat is open."""
        await self.link()
        self.carol = T("carol", "host-c")
        self.app.connect("host-c")
        self.assertTrue(await self.until(lambda: len(self.app.net.peers) == 2 and self.carol.peers))
        self.bob.hello("host-c", ask=True)                                    # bob and carol know each other too
        self.assertTrue(await self.until(lambda: self.carol.me in self.bob.peers and self.bob.me in self.carol.peers))
        self.gid = self.app.net.new_group("team", [self.bid, self.carol.me])
        self.app.refresh_list(); self.app.net.invite_group(self.gid)
        self.assertTrue(await self.until(lambda: self.gid in self.bob.groups and self.gid in self.carol.groups))
        self.key = "g:" + self.gid
        self.app.show(self.key)

    async def test_group_message_is_logged_and_shown_once(self):
        await self.group_of_three()
        await self.submit("hello team")
        self.assertTrue(await self.until(lambda: self.app.history[self.key] == ["me: hello team"]))
        self.assertTrue(await self.until(lambda: ("g", "team", "alice", "hello team") in self.bob.log))
        self.app.sync_groups(); await self.pilot.pause(0.5)                 # the periodic sync must not duplicate it
        self.assertEqual(self.app.history[self.key], ["me: hello team"])

    async def test_unreachable_members_are_told_it_will_sync(self):
        await self.group_of_three()
        del fakenet.REG["host-c"]
        await self.submit("anyone?")
        self.assertTrue(await self.until(lambda: any("back online" in m for m, _ in self.notes)))
        self.assertEqual(self.app.history[self.key], ["me: anyone?"])        # shown although carol was unreachable

    async def test_backfill_after_being_away(self):
        await self.group_of_three()
        del fakenet.REG["host-app"]                                           # the app is unreachable
        self.bob.send_group(self.gid, "while you were away")
        self.assertTrue(await self.until(lambda: ("g", "team", "bob", "while you were away") in self.carol.log))
        del fakenet.REG["host-b.corp.local"]                                  # and the sender leaves
        fakenet.REG["host-app"] = self.app.net
        self.app.show(self.bid)                                               # another chat is open
        bells = len(self.bells)
        self.app.net.hello("host-c", ask=True)                                # back online
        self.app.sync_groups()                                                # (the 30 s timer)
        self.assertTrue(await self.until(lambda: "bob: while you were away" in self.app.history[self.key]))
        self.assertTrue(any("synced" in m.lower() and "team" in m for m, _ in self.notes), self.notes)
        self.assertEqual(self.app.unread.get(self.key), 1)
        self.assertEqual(len(self.bells), bells + 1)                          # one bell for the whole batch
        self.assertEqual(self.popups, [])                                     # no popup storm

    async def test_out_of_order_message_rerenders_the_open_chat(self):
        await self.group_of_three()
        now = time.time()
        self.app.group_message(self.gid, self.carol.me, "carol", 2, now, "newer", True)
        self.app.group_message(self.gid, self.carol.me, "carol", 1, now - 100, "older", False)
        self.assertEqual(self.app.history[self.key], ["carol: older", "carol: newer"])
        self.assertEqual(len(self.app.query_one(RichLog).lines), 2)
        self.app.group_message(self.gid, self.carol.me, "carol", 1, now - 100, "older", False)   # duplicate
        self.assertEqual(self.app.history[self.key], ["carol: older", "carol: newer"])
        mine = self.app.net.me
        self.app.group_message(self.gid, mine, "alice", 3, now + 1, "mine", True)
        self.assertEqual(self.app.history[self.key][-1], "me: mine")

    async def test_group_lines_show_time_and_date_for_older_days(self):
        await self.group_of_three()
        now = time.time()
        self.app.group_message(self.gid, self.carol.me, "carol", 2, now, "today [x]", True)
        self.app.group_message(self.gid, self.carol.me, "carol", 1, now - 3 * 86400, "old", False)
        old, new = self.shown()
        self.assertRegex(old, r"^\d\d\.\d\d\. \d\d:\d\d carol: old")      # older day: with date
        self.assertRegex(new, r"^\d\d:\d\d carol: today \[x\]")               # today: time only, brackets stay literal
        self.assertEqual(self.app.history[self.key], ["carol: old", "carol: today [x]"])   # stored text has no time

    async def test_live_group_message_notifies_once(self):
        await self.group_of_three()
        self.app.show(self.bid)
        self.bob.send_group(self.gid, "hey")
        self.assertTrue(await self.until(lambda: self.app.unread.get(self.key) == 1))
        self.assertEqual((len(self.bells), self.popups), (1, [("team", "New message from bob")]))
        self.app.show(self.key)
        self.assertEqual(self.app.unread, {})

    async def test_history_survives_restart(self):
        folder = Path(tempfile.mkdtemp())
        app1 = tui.ChatApp("zed", folder, host="host-z")
        async with app1.run_test(size=(120, 40)) as pilot1:
            gid = app1.net.new_group("solo", [self.bob.me])                   # bob is not reachable: stays queued
            app1.refresh_list(); app1.show("g:" + gid)
            inp = app1.query_one("#msg"); inp.value = "remember me"
            await pilot1.press("enter")
            for _ in range(60):
                if app1.history.get("g:" + gid) == ["me: remember me"]:
                    break
                await pilot1.pause(0.05)
            self.assertEqual(app1.history["g:" + gid], ["me: remember me"])
        app2 = tui.ChatApp("zed", folder, host="host-z")
        async with app2.run_test(size=(120, 40)):
            self.assertEqual(app2.history["g:" + gid], ["me: remember me"])
            self.assertTrue(any("solo" in str(i.query_one(tui.Label).render()) for i in app2.query_one("#chats").children))

    async def test_knock_backs_off_and_includes_known_hosts(self):
        await self.group_of_three()
        await self.pilot.pause(1.0)                                           # let the invite/sync traffic of the setup die down
        calls = []                                                            # only our app: knock loops of earlier tests' apps keep running
        orig = fake_pipe_send
        with mock.patch.object(tui.Net, "_pipe_send", lambda s, h, d: (calls.append(h) if s is self.app.net else None, orig(s, h, d))[1]):
            self.app.pending.clear(); self.app.pending["nowhere"] = "nowhere"
            self.app.knock_once(); await self.pilot.pause(0.4)
            self.assertEqual(calls, ["nowhere"])                              # members we just heard from are not greeted
            for p in self.app.net.peers.values():
                p["ts"] = 0                                                   # ... until they have been quiet for a while
            self.app.knock_once(); await self.pilot.pause(0.4)
            self.assertEqual(calls.count("nowhere"), 1)                       # still backing off
            self.assertIn("host-b.corp.local", calls)                         # group member hosts are greeted
            self.assertIn("host-c", calls)


class Images(Case):
    async def test_send_image_with_command(self):
        await self.link(); self.app.show(self.bid)
        await self.submit(f'/img "{imgfile()}"')
        self.assertTrue(await self.until(lambda: any(e[0] == "img" for e in self.bob.log), 8))
        self.assertEqual(Path(next(e for e in self.bob.log if e[0] == "img")[3]).read_bytes(), PNG)
        self.assertTrue(await self.until(lambda: "me: [photo] pic.png" in self.app.history[self.bid]))

    async def test_bad_image_reports_error(self):
        await self.link(); self.app.show(self.bid)
        await self.submit(f"/img {imgfile(b'not an image', 'x.png')}")
        self.assertTrue(await self.until(lambda: any(s == "error" for _, s in self.notes)))
        await self.submit("/img")
        self.assertTrue(await self.until(lambda: any("/img" in m for m, _ in self.notes)))
        self.assertFalse(any(e[0] == "img" for e in self.bob.log))

    async def test_receive_and_open(self):
        await self.link()
        self.bob.send_image(self.aid, imgfile())
        self.assertTrue(await self.until(lambda: self.app.unread.get(self.bid) == 1))
        line = self.app.history[self.bid][-1]
        self.assertTrue(line.startswith("bob: [photo] pic.png"), line)
        self.assertEqual(self.popups, [("bob", "New message")])            # content stays in the terminal
        self.app.show(self.bid)
        await self.pilot.press("ctrl+o"); await self.pilot.pause(0.1)
        self.assertEqual(len(self.opened), 1)
        self.assertEqual(Path(self.opened[0]).read_bytes(), PNG)

    async def test_open_without_photo(self):
        await self.link(); self.app.show(self.bid)
        await self.pilot.press("ctrl+o"); await self.pilot.pause(0.1)
        self.assertEqual(self.opened, [])
        self.assertTrue(any("photo" in m.lower() for m, _ in self.notes))

    async def test_group_flow_with_image(self):
        await self.link()
        gid = self.app.net.new_group("team", [self.bid]); self.app.refresh_list()
        self.app.net.invite_group(gid)
        self.assertTrue(await self.until(lambda: gid in self.bob.groups))
        key = "g:" + gid
        self.app.show(key)
        await self.submit("hello group")
        self.assertTrue(await self.until(lambda: ("g", "team", "alice", "hello group") in self.bob.log))
        await self.submit(f"/img {imgfile()}")
        self.assertTrue(await self.until(lambda: any(e[0] == "gimg" for e in self.bob.log), 8))
        self.bob.send_group_image(gid, imgfile(PNG, "back.png"))
        self.assertTrue(await self.until(lambda: any("[photo] back.png" in l for l in self.app.history[key])))
        self.assertEqual(len(self.app.images[key]), 1)

    async def test_photos_removed_on_exit(self):
        app2 = tui.ChatApp("zed", Path(tempfile.mkdtemp()), host="host-z")
        async with app2.run_test(size=(120, 40)):
            d = app2.net.imgdir
            self.assertTrue(os.path.isdir(d))
        self.assertFalse(os.path.exists(d))


if __name__ == "__main__":
    unittest.main()
