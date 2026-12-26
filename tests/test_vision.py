"""Vision Pro self-pairing, with a local stand-in for Settings and RemotePairing."""

import os
import socket
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401
from mock_other_device import WIFI, Device  # noqa: E402

from baristore import app, ashell, main, state  # noqa: E402
from baristore.device import session  # noqa: E402
from baristore.pairing import flow, identity, mdns, netinfo, vision  # noqa: E402

INFO = {"wifi": WIFI, "v6": None}


class Vision(unittest.TestCase):
    def setUp(self):
        # Do not use the host's own mDNSResponder on macOS.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((WIFI["addr"], 0))
            self.enterContext(patch.object(mdns, "PORT", sock.getsockname()[1]))
        self.device = Device(WIFI["addr"], "Headset", "test-id", "RealityDevice14,1", "27.3.1").start()
        self.addCleanup(self.device.stop)
        self.enterContext(patch.object(netinfo, "discover", return_value=INFO))
        self.enterContext(patch.object(ashell, "on_vision", return_value=True))

    def store(self):
        self.enterContext(patch.object(session, "route", return_value=None))
        self.enterContext(patch.object(session, "endpoint", return_value=(self.device.ip, self.device.port)))
        self.enterContext(patch.object(netinfo, "wifi_joined", return_value=True))
        self.enterContext(patch.object(flow, "record_path", return_value=os.path.join(state.home(), self.id())))
        store = app.App()
        self.addCleanup(store._drop_session)
        self.device.code = "012345"
        return store

    def test_pair_and_reconnect(self):
        from test_devices import Fakes
        from test_pairing import wait
        store = self.store()
        Fakes(self, self.device)
        self.assertTrue(store.spawn("Pairing", {"action": "pair"}, lambda a: a.pair()))
        wait(lambda: store.snapshot()["question"], "PIN prompt")
        snap = store.snapshot()
        self.assertTrue(snap["vision"])
        self.assertEqual(snap["question"]["kind"], "pin")
        self.assertEqual(snap["pairing_code"], "")
        self.assertIsNone(flow.load_record())
        store.answer(snap["question"]["id"], "012 345")
        wait(lambda: store.snapshot()["task"]["done"], "pairing")
        self.assertEqual(store.snapshot()["task"]["error"], "")
        self.assertTrue(store.snapshot()["setup"]["paired"])
        saved = flow.load_record()
        self.assertEqual(saved and saved.peer.udid, self.device.udid)
        store._drop_session()
        self.assertEqual(store.device().udid, self.device.udid)
        self.assertEqual(self.device.shown, 1)

    def test_old_record_and_session_survive_failure(self):
        store = self.store()
        old = identity.PairingRecord(identity.HostIdentity.generate(), identity.Peer(name="Previous"))
        state.write_private(flow.record_path(), old.to_xml())
        cached = store.session = Mock()
        for answer in (None, "000000", self.device.code):
            with patch.object(store, "ask", side_effect=[answer, "Cancel"]), \
                    patch.object(store, "_open_session", side_effect=session.OpenError("offline")) as verify:
                with self.assertRaises(app.TaskError):
                    store.pair()
                self.assertEqual(verify.call_count, int(answer == self.device.code))
                saved = flow.load_record()
                self.assertEqual(saved and saved.to_xml(), old.to_xml())
                self.assertIs(store.session, cached)
                cached.close.assert_not_called()

    def test_wrong_device_not_saved(self):
        store = self.store()
        candidate = Mock(udid="different-id")
        with patch.object(store, "ask", return_value=self.device.code), \
                patch.object(store, "_open_session", return_value=candidate), self.assertRaises(app.TaskError):
            store.pair()
        candidate.close.assert_called_once()
        self.assertIsNone(flow.load_record())
        self.assertFalse(store.snapshot()["setup"]["paired"])

    def test_platform(self):
        rt = Mock()
        rt.send.side_effect = [42, True]
        self.assertTrue(ashell._vision_compatibility(rt))
        rt.responds.assert_called_once_with(42, "isiOSAppOnVision")
        self.assertEqual(list(vision.addresses(dict(INFO, v6="fe80::1"))), [WIFI["addr"], "fe80::1%1"])

    def test_closed_then_open(self):
        with patch.object(session, "looped", return_value=True), patch.object(main, "say") as say:
            for shown in (0, 1):
                self.device.code = "012345" if shown else ""
                self.assertEqual(main.main(["vision-check"]), 0)
                say.assert_any_call(f"IPv4 {vision.MANUAL}: {shown}")
                say.assert_any_call(f"IPv4 {session.SERVICE}: 1")
                self.assertNotIn(self.device.name, str(say.mock_calls))
                self.assertNotIn(WIFI["addr"], str(say.mock_calls))
                say.reset_mock()
        self.assertEqual(self.device.asked, 0)

    def test_split_answers_ignore_goodbyes_and_unrelated_services(self):
        ann = mdns.Announcement(vision.MANUAL, "one", "host.local", [], 12345, [])
        foreign = mdns.Announcement(session.SERVICE, "two", "host.local", [], 11111, [])
        sock = Mock()
        sock.recv.side_effect = [b"bad", foreign.packet(60), ann.packet(0), mdns.header(1) + mdns.record(
            ann.service, mdns.PTR, mdns.name(ann.full), 60), ann.packet(60)]
        self.assertEqual(vision._answer(sock, vision.MANUAL, float("inf")), 12345)
        sock.send.assert_called_once_with(mdns.question(ann.full, mdns.SRV))


if __name__ == "__main__":
    unittest.main()
