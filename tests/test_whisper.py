import json, os, re, tempfile, unittest
from pathlib import Path

import fakenet
from fakenet import T, wait, connect
from whisper import MAX_IMAGE, b64

PNG = b"\x89PNG\r\n\x1a\n" + os.urandom(200_000)            # ~7 chunks
JPG = b"\xff\xd8\xff\xe0" + os.urandom(5000)


def imgfile(data, name="pic.png"):
    p = Path(tempfile.mkdtemp()) / name
    p.write_bytes(data)
    return str(p)


class Base(unittest.TestCase):
    def setUp(self):
        fakenet.REG.clear()
        self.a, self.b, self.c = T("alice", "HOST-A"), T("bob", "host-b.corp.local"), T("carol", "HOST-C")
        self.ws = [self.a, self.b, self.c]
        connect(*self.ws)

    def tearDown(self):
        for w in self.ws:
            w.close()


class Direct(Base):
    def test_peers_know_hosts(self):
        self.assertEqual(self.a.peers[self.b.me]["addr"], "host-b.corp.local")
        self.assertEqual(self.b.peers[self.a.me]["addr"], "HOST-A")

    def test_dm_both_ways(self):
        self.a.send(self.b.me, "hi"); self.b.send(self.a.me, "yo")
        self.assertTrue(wait(lambda: ("dm", "alice", "hi") in self.b.log and ("dm", "bob", "yo") in self.a.log))

    def test_burst_survives_reordering(self):
        for i in range(60):
            self.a.send(self.b.me, f"m{i}")
        self.assertTrue(wait(lambda: len([e for e in self.b.log if e[0] == "dm"]) == 60))
        self.assertEqual(sorted(e[2] for e in self.b.log if e[0] == "dm"), sorted(f"m{i}" for i in range(60)))

    def test_replay_dropped(self):
        self.a.send(self.b.me, "once")
        self.assertTrue(wait(lambda: ("dm", "alice", "once") in self.b.log))
        pkt = self.a.sent[-1]
        self.b._handle_raw(pkt); self.b._handle_raw(pkt)
        self.assertEqual([e for e in self.b.log if e[0] == "dm"], [("dm", "alice", "once")])

    def test_bad_host_in_hello_rejected(self):
        for bad in ("evil\\share", "a/b", "", "x" * 300, "h ost"):
            d = T("mallory", "host-m"); d.host = bad              # lie about our host in the signed hello
            n = len(self.a.peers)
            d.hello("HOST-A")
            fakenet.wait(lambda: False, 0.15)
            self.assertEqual(len(self.a.peers), n, bad)

    def test_unreachable_raises_oserror(self):
        with self.assertRaises(OSError):
            self.a.hello("nowhere")

    def test_garbage_ignored(self):
        for junk in (b"", b"\xff\x00", b"{}", b'{"type":"msg"}', json.dumps({"type": "hello", "id": "zz"}).encode()):
            self.a._handle_raw(junk)


class Groups(Base):
    def setUp(self):
        super().setUp()
        self.gid = self.a.new_group("team", [self.b.me, self.c.me])
        self.a.invite_group(self.gid)
        self.assertTrue(wait(lambda: ("grp", "team") in self.b.log and ("grp", "team") in self.c.log))

    def test_fanout(self):
        self.assertEqual(self.b.send_group(self.gid, "hello"), [])
        self.assertTrue(wait(lambda: ("g", "team", "bob", "hello") in self.a.log and ("g", "team", "bob", "hello") in self.c.log))
        self.assertFalse([e for w in self.ws for e in w.log if e[0] == "dm"])

    def test_missing_member_reported(self):
        d = T("dave", "HOST-D")
        gid = self.a.new_group("x", [self.b.me, d.me])
        self.assertEqual(self.a.send_group(gid, "t"), [d.me])

    def test_lost_invite_recovered(self):
        del self.c.groups[self.gid]
        self.b.send_group(self.gid, "lost")
        self.assertTrue(wait(lambda: self.gid in self.c.groups))
        self.b.send_group(self.gid, "found")
        self.assertTrue(wait(lambda: ("g", "team", "bob", "found") in self.c.log))

    def test_forged_descriptor_rejected(self):
        raw = json.dumps({"id": self.gid, "name": "evil", "owner": self.b.me,
                          "members": sorted([self.a.me, self.b.me, self.c.me]), "v": 9}).encode()
        self.assertIsNone(self.c._accept_group(b64(raw), b64(self.b.identity.sign(raw).signature)))
        self.assertEqual(self.c.groups[self.gid]["name"], "team")


class Offline(Base):
    def test_offline_peer_is_not_retried_until_it_reappears(self):
        gid = self.a.new_group("x", [self.b.me, self.c.me]); self.a.invite_group(gid)
        self.assertTrue(wait(lambda: gid in self.b.groups and gid in self.c.groups))
        del fakenet.REG[self.b.host.lower()]                       # b goes to sleep
        calls = []
        orig = self.a._pipe_send
        self.a._pipe_send = lambda h, d: (calls.append(h), orig(h, d))[1]
        self.assertEqual(self.a.send_group(gid, "1"), [self.b.me])
        self.assertEqual(calls.count(self.b.host), 1)
        self.assertEqual(self.a.send_group(gid, "2"), [self.b.me])
        self.assertEqual(calls.count(self.b.host), 1)              # not tried again
        with self.assertRaises(OSError):
            self.a.send(self.b.me, "dm")                           # DMs fail fast too
        self.assertEqual(calls.count(self.b.host), 1)
        self.assertTrue(wait(lambda: ("g", "x", "alice", "2") in self.c.log))   # c was not held up
        fakenet.REG[self.b.host.lower()] = self.b                  # b wakes up and greets us
        self.b.hello(self.a.host)
        self.assertTrue(wait(lambda: "down" not in self.a.peers[self.b.me]))
        self.assertEqual(self.a.send_group(gid, "3"), [])
        self.assertTrue(wait(lambda: ("g", "x", "alice", "3") in self.b.log))


class Images(Base):
    def test_dm_image_roundtrip(self):
        self.a.send_image(self.b.me, imgfile(PNG))
        self.assertTrue(wait(lambda: any(e[0] == "img" for e in self.b.log)))
        _, sender, name, path = next(e for e in self.b.log if e[0] == "img")
        self.assertEqual((sender, name), ("alice", "pic.png"))
        self.assertEqual(Path(path).read_bytes(), PNG)
        self.assertTrue(Path(path).resolve().is_relative_to(Path(self.b.imgdir).resolve()))

    def test_chunks_are_small(self):
        self.a.send_image(self.b.me, imgfile(PNG))
        self.assertTrue(wait(lambda: any(e[0] == "img" for e in self.b.log)))
        self.assertGreater(len(self.a.sent), 6)
        self.assertLess(max(len(p) for p in self.a.sent), 70_000)

    def test_out_of_order_delivery(self):
        self.a.hold = []
        self.a.send_image(self.b.me, imgfile(JPG, "p.jpg"))
        pkts = list(reversed(self.a.hold)); self.a.hold = None
        for target, data in pkts:
            target._handle_raw(data)
        self.assertTrue(wait(lambda: any(e[0] == "img" for e in self.b.log)))
        self.assertEqual(Path(next(e for e in self.b.log if e[0] == "img")[3]).read_bytes(), JPG)

    def test_duplicate_chunks_ignored(self):
        self.a.hold = []
        self.a.send_image(self.b.me, imgfile(JPG, "p.jpg"))
        pkts = list(self.a.hold); self.a.hold = None
        for target, data in pkts + pkts:
            target._handle_raw(data)
        self.assertEqual(len([e for e in self.b.log if e[0] == "img"]), 1)

    def test_sender_rejects_non_images_and_big_files(self):
        with self.assertRaises(ValueError):
            self.a.send_image(self.b.me, imgfile(b"just text", "x.png"))
        with self.assertRaises(ValueError):
            self.a.send_image(self.b.me, imgfile(b"\x89PNG\r\n\x1a\n" + b"0" * MAX_IMAGE, "big.png"))
        with self.assertRaises(ValueError):
            self.a.send_image(self.b.me, imgfile(b"\xff\xd8\xff" + b"0" * 10, "a.exe"))   # extension must match type

    def test_receiver_validates_independently(self):
        self.a._read_image = lambda p: ("evil.png", "image/png", b"MZ\x90\x00 not an image" * 50)
        self.a.send_image(self.b.me, "ignored")
        self.assertFalse(wait(lambda: any(e[0] == "img" for e in self.b.log), 0.8))
        self.assertEqual(os.listdir(self.b.imgdir), [])

    def test_hostile_filename_sanitised(self):
        self.a._read_image = lambda p: ("..\\..\\Windows\\sys tem32 (x).png", "image/png", PNG[:3000])
        self.a.send_image(self.b.me, "ignored")
        self.assertTrue(wait(lambda: any(e[0] == "img" for e in self.b.log)))
        path = Path(next(e for e in self.b.log if e[0] == "img")[3])
        self.assertEqual(path.parent.resolve(), Path(self.b.imgdir).resolve())
        self.assertRegex(path.name, r"^[A-Za-z0-9._-]+$")
        self.assertTrue(path.name.endswith(".png"))

    def test_group_image(self):
        gid = self.a.new_group("team", [self.b.me, self.c.me]); self.a.invite_group(gid)
        self.assertTrue(wait(lambda: gid in self.b.groups and gid in self.c.groups))
        self.assertEqual(self.a.send_group_image(gid, imgfile(PNG)), [])
        self.assertTrue(wait(lambda: any(e[0] == "gimg" for e in self.b.log) and any(e[0] == "gimg" for e in self.c.log)))
        for w in (self.b, self.c):
            e = next(e for e in w.log if e[0] == "gimg")
            self.assertEqual((e[1], e[2], e[3]), ("team", "alice", "pic.png"))
            self.assertEqual(Path(e[4]).read_bytes(), PNG)

    def test_transfer_limits(self):
        """More than 4 unfinished transfers from one peer: the extra ones are dropped, memory stays bounded."""
        starts = []
        for i in range(8):
            self.a.hold = []
            self.a._read_image = lambda p, i=i: (f"p{i}.png", "image/png", PNG[:100_000])
            self.a.send_image(self.b.me, "x")
            starts.append(self.a.hold[0]); self.a.hold = None          # only the first chunk of each transfer
        for target, data in starts:
            target._handle_raw(data)
        fakenet.wait(lambda: False, 0.3)
        self.assertLessEqual(len(self.b.transfers), 4)

    def test_cleanup_removes_dir(self):
        d = self.b.imgdir
        self.assertTrue(os.path.isdir(d))
        self.b.close()
        self.assertFalse(os.path.exists(d))


if __name__ == "__main__":
    unittest.main()
