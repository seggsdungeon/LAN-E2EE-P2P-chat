import base64, json, os, re, tempfile, time, unittest
from pathlib import Path
from unittest import mock

import fakenet
from fakenet import T, wait, connect, restart
import whisper
from whisper import MAX_IMAGE, MAX_WIRE, b64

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


def gb_with_messages(w, start=0):
    return [b for b in w.bodies[start:] if "gb" in b and b["gb"]["msgs"]]


class Sync(unittest.TestCase):
    """Signed group log + gossip sync: members serve each other what a returning member missed."""

    def setUp(self):
        fakenet.REG.clear()
        self.n = [T(f"n{i}", f"HOST-{i}") for i in range(1, 6)]
        connect(*self.n)
        self.gid = self.n[0].new_group("team", [w.me for w in self.n[1:]])
        self.n[0].invite_group(self.gid)
        self.assertTrue(wait(lambda: all(self.gid in w.groups for w in self.n)))

    def tearDown(self):
        for w in self.n:
            w.close()

    def off(self, *ws):
        for w in ws:
            fakenet.REG.pop(w.host.lower(), None)

    def on(self, *ws):
        for w in ws:
            fakenet.REG[w.host.lower()] = w

    def texts(self, w):
        return [r["text"] for r in w.group_history(self.gid)]

    def test_user_scenario_pull_from_other_members(self):
        n1, n2, n3, n4, n5 = self.n
        self.off(n2)
        self.assertEqual(n1.send_group(self.gid, "m1"), [n2.me])        # n2 unreachable
        self.assertTrue(wait(lambda: all(("g", "team", "n1", "m1") in w.log for w in (n3, n4, n5))))
        self.off(n1)                                                    # the sender leaves
        n2 = restart(n2); self.n[1] = n2                                # n2 comes back later (new process)
        self.assertEqual(self.texts(n2), [])
        n2.hello(n3.host, ask=True)                                     # like the knock after a restart
        self.assertTrue(wait(lambda: ("gs", "team", "n1", "m1") in n2.log))
        rec = n2.group_history(self.gid)[0]
        self.assertEqual((rec["a"], rec["name"], rec["text"]), (n1.me, "n1", "m1"))
        self.assertTrue(wait(lambda: ("synced", "team", 1) in n2.log))

    def test_unreachable_member_that_was_not_restarted_catches_up_too(self):
        n1, n2, n3, *_ = self.n
        self.off(n2)
        n1.send_group(self.gid, "a"); n3.send_group(self.gid, "b"); n1.send_group(self.gid, "c")
        self.assertTrue(wait(lambda: len(n3.group_history(self.gid)) == 3))
        self.on(n2); n2.hello(n3.host, ask=True)                        # same process, just reachable again
        self.assertTrue(wait(lambda: self.texts(n2) == ["a", "b", "c"]))   # ordered by timestamp

    def test_sender_side_queue_when_nobody_is_online(self):
        n1, n2, n3, n4, n5 = self.n
        self.off(n2, n3, n4, n5)
        self.assertEqual(sorted(n1.send_group(self.gid, "alone")), sorted(w.me for w in (n2, n3, n4, n5)))
        self.assertEqual(self.texts(n1), ["alone"])                     # logged although nobody was reachable
        self.on(n3); n3.hello(n1.host, ask=True)
        self.assertTrue(wait(lambda: self.texts(n3) == ["alone"]))

    def test_direct_and_synced_copy_is_stored_and_shown_once(self):
        n1, n2, n3, *_ = self.n
        n1.send_group(self.gid, "once")
        self.assertTrue(wait(lambda: self.texts(n2) == ["once"] and self.texts(n3) == ["once"]))
        n2.sync_all(); n3.sync_all()
        time.sleep(0.5)
        self.assertEqual(self.texts(n2), ["once"])
        self.assertEqual([e for e in n2.log if e[0] in ("g", "gs") and e[3] == "once"], [("g", "team", "n1", "once")])

    def test_forgeries_are_rejected(self):
        n1, n2, n3, *_ = self.n
        n1.send_group(self.gid, "real")
        self.assertTrue(wait(lambda: self.texts(n2) == ["real"] and self.texts(n3) == ["real"]))
        good = list(n3.glog[self.gid].values())[0]
        def deliver(recs, gid=None):
            n2._on_batch(n3.me, {"gid": gid or self.gid, "msgs": [{"d": r["d"], "sig": r["sig"]} for r in recs], "more": False})
        # 1) a relay changes the text but keeps the signature
        body = json.loads(base64.b64decode(good["d"])); body["text"] = "tampered"
        deliver([{"d": b64(json.dumps(body).encode()), "sig": good["sig"]}])
        # 2) a relay invents a message "from n1" and signs it with its own key
        fake = n3._make_msg(self.gid, "invented")
        b = json.loads(base64.b64decode(fake["d"])); b["a"] = n1.me
        raw = json.dumps(b).encode()
        deliver([{"d": b64(raw), "sig": b64(n3.identity.sign(raw).signature)}])
        # 3) a non-member signs a message properly
        eve = T("eve", "HOST-EVE")
        deliver([eve._make_msg(self.gid, "from eve")])
        # 4) a valid message of this group is replayed into another group
        gid2 = n1.new_group("other", [n2.me]); n1.invite_group(gid2)
        self.assertTrue(wait(lambda: gid2 in n2.groups))
        deliver([good], gid=gid2)
        # 5) timestamp far in the future, and far in the past
        deliver([n1._make_msg(self.gid, "future", ts=time.time() + 5 * 86400)])
        deliver([n1._make_msg(self.gid, "ancient", ts=time.time() - 40 * 86400)])
        self.assertEqual(self.texts(n2), ["real"])
        self.assertEqual(n2.group_history(gid2), [])

    def test_non_member_gets_nothing(self):
        n1 = self.n[0]
        eve = T("eve", "HOST-EVE"); connect(n1, eve)
        n1.send_group(self.gid, "secret"); time.sleep(0.2)
        before = len(n1.bodies)
        eve._send(n1.me, {"gs": {"gid": self.gid, "have": {}, "floor": 0}})
        time.sleep(0.5)
        self.assertEqual(len(n1.bodies), before)
        self.assertFalse([e for e in eve.log if e[0] in ("g", "gs")])

    def test_log_is_encrypted_on_disk_and_survives_restart(self):
        n1, n2 = self.n[0], self.n[1]
        n1.send_group(self.gid, "plaintext-marker-xyz")
        self.assertTrue(wait(lambda: self.texts(n2) == ["plaintext-marker-xyz"]))
        n1.flush_log()
        self.assertNotIn(b"plaintext-marker-xyz", (n1.folder / "glog.bin").read_bytes())
        n1 = restart(n1); self.n[0] = n1
        self.assertEqual(self.texts(n1), ["plaintext-marker-xyz"])
        n1.close(); fakenet.REG.pop(n1.host.lower())
        (n1.folder / "glog.bin").write_bytes(b"corrupt")                # unreadable log: start empty, do not crash
        n1 = T(n1.name, n1.host, folder=n1.folder); self.n[0] = n1
        self.assertEqual(self.texts(n1), [])

    def test_restarted_member_serves_its_stored_log(self):
        n1, n2, n3, n4, n5 = self.n
        self.off(n4)
        n1.send_group(self.gid, "kept")
        self.assertTrue(wait(lambda: self.texts(n3) == ["kept"]))
        n3 = restart(n3); self.n[2] = n3                                # log is reloaded from disk
        self.off(n1, n2, n5)
        self.on(n4); n4.hello(n3.host, ask=True)
        self.assertTrue(wait(lambda: self.texts(n4) == ["kept"]))

    def test_seq_is_unique_when_the_clock_goes_backwards(self):
        n1, n2 = self.n[0], self.n[1]
        n1.send_group(self.gid, "one")
        real = time.time
        with mock.patch.object(whisper.time, "time", lambda: real() - 5.0):
            n1.send_group(self.gid, "two")
        n1.send_group(self.gid, "three")
        self.assertTrue(wait(lambda: len(n2.group_history(self.gid)) == 3))
        seqs = [r["s"] for r in n1.group_history(self.gid)]
        self.assertEqual(len(set(seqs)), 3)

    def test_seq_after_losing_the_log(self):
        n1, n2 = self.n[0], self.n[1]
        n1.send_group(self.gid, "one"); n1.send_group(self.gid, "two")
        self.assertTrue(wait(lambda: self.texts(n2) == ["one", "two"]))
        n1.close(); fakenet.REG.pop(n1.host.lower())
        (n1.folder / "glog.bin").unlink()                                # the sender lost its history
        n1 = T(n1.name, n1.host, folder=n1.folder); self.n[0] = n1
        n1.hello(n2.host, ask=True)
        self.assertTrue(wait(lambda: n2.me in n1.peers))
        n1.send_group(self.gid, "three")                                # must not collide with an old (author, seq)
        self.assertTrue(wait(lambda: self.texts(n2) == ["one", "two", "three"]))
        self.assertTrue(wait(lambda: self.texts(n1) == ["one", "two", "three"]))   # and it re-learns its own history

    def test_converges_with_different_caps(self):
        n1, n2 = self.n[0], self.n[1]
        self.off(n2, *self.n[2:])
        for i in range(25):
            n1.send_group(self.gid, f"m{i}")
        n2.log_max = 10                                                  # n2 keeps fewer than n1
        self.on(n2); n2.hello(n1.host, ask=True)
        self.assertTrue(wait(lambda: len(n2.group_history(self.gid)) == 10))
        self.assertEqual(self.texts(n2), [f"m{i}" for i in range(15, 25)])   # the newest 10
        time.sleep(0.5)
        mark1, mark2 = len(n1.bodies), len(n2.bodies)
        for _ in range(3):
            n1.sync_all(); n2.sync_all(); time.sleep(0.3)
        # no endless resending of messages the other side evicted on purpose
        self.assertEqual(gb_with_messages(n1, mark1) + gb_with_messages(n2, mark2), [])
        self.assertEqual(len(n2.group_history(self.gid)), 10)

    def test_many_large_messages_arrive_in_several_rounds(self):
        n1, n2 = self.n[0], self.n[1]
        self.off(n2, *self.n[2:])
        texts = [f"{i:04d}" + "x" * 1996 for i in range(300)]
        for t in texts:
            n1.send_group(self.gid, t)
        self.on(n2); n2.hello(n1.host, ask=True)
        self.assertTrue(wait(lambda: len(n2.group_history(self.gid)) == 300, 30))
        self.assertEqual(self.texts(n2), texts)
        self.assertLess(max(len(p) for p in n1.sent + n2.sent), MAX_WIRE)
        self.assertGreater(len(gb_with_messages(n1)), 5)                 # needed several batches

    def test_background_sync_never_retries_a_down_peer(self):
        n1, n2 = self.n[0], self.n[1]
        self.assertTrue(fakenet.settle(self.n))                           # setup sync traffic must be over, or it races the count
        self.off(n2)
        calls, orig = [], n1._pipe_send
        def slow(host, data):
            if host == n2.host:                                           # a sleeping machine: slow connect, then failure
                calls.append(host); time.sleep(0.2); raise OSError("timeout")
            return orig(host, data)
        n1._pipe_send = slow
        n1.send_group(self.gid, "x")                                      # first failure marks n2 down
        self.assertEqual(calls.count(n2.host), 1)
        with mock.patch.object(whisper, "DOWN_TTL", 0):                   # even after the send block has expired
            for _ in range(3):
                n1.sync_all()
        self.assertEqual(calls.count(n2.host), 1)                         # never retried in the background
        n1._pipe_send = orig
        self.on(n2); n2.hello(n1.host, ask=True)                          # it greets again: back in business
        self.assertTrue(wait(lambda: self.texts(n2) == ["x"]))

    def test_known_hosts_only_for_peers_sharing_a_group(self):
        n1 = self.n[0]
        eve = T("eve", "HOST-EVE"); connect(n1, eve)
        self.assertEqual(n1.known_hosts(), {w.host for w in self.n[1:]})
        n1.close(); fakenet.REG.pop(n1.host.lower())
        (n1.folder / "known.json").write_text(json.dumps({"ab" * 32: {"name": "x", "host": "bad\\host"},
                                                          "cd" * 32: {"name": "y", "host": "good.host"}}))
        n1 = T(n1.name, n1.host, folder=n1.folder); self.n[0] = n1
        self.assertEqual(n1.known_hosts(), {"good.host"})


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
