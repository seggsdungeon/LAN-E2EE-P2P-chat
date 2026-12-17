"""Headless TUI tests (Textual Pilot) on top of the fake pipe transport."""
import asyncio, os, shutil, sys, tempfile, threading, time, unittest
from pathlib import Path
from unittest import mock

import fakenet
from fakenet import T
import tui
from textual.widgets import RadioSet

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
        self.assertEqual(self.popups, [("bob", "secret")])

    async def test_popups_off(self):
        self.app.popups = "off"
        await self.link()
        self.bob.send(self.aid, "x")
        self.assertTrue(await self.until(lambda: self.app.unread.get(self.bid) == 1))
        self.assertEqual(self.popups, [])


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
