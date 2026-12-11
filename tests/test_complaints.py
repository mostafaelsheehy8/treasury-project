import logging
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from treasury import server as server_module
from treasury.config import GROUP
from treasury.keys import generate_private_key, public_key_pem
from treasury.requests import sign_request
from treasury.server import Session, TreasuryServer

REASON = {"reason": "share of M4 does not match commitments"}


class SignedComplaintTests(unittest.TestCase):
    """Complaints go through the real server dispatch, with its files in a temp folder."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / "server").mkdir()
        for patch in (mock.patch.object(server_module, "DATA_DIR", tmp.name),
                      mock.patch.object(server_module, "load_identity", return_value=(None, {}, None))):
            patch.start()
            self.addCleanup(patch.stop)
        self.log = logging.getLogger("test.complaints")
        self.log.propagate = False
        self.server = self.new_server()
        self.key = generate_private_key()
        self.session = Session("M4", {"public_key": public_key_pem(self.key)}, logged_in=True)
        self.complaint = sign_request(self.key, GROUP, "M4", 1, "complaint", REASON)

    def new_server(self):
        return TreasuryServer("server", set(), self.log)

    def send(self, message, server=None):
        """Return (reply, server log text)."""
        with self.assertLogs(self.log, "INFO") as logs:
            reply = (server or self.server).dispatch(self.session, message)
        return reply, "\n".join(logs.output)

    def assert_rejected(self, message, text):
        reply, log = self.send(message)
        self.assertFalse(reply["ok"])
        self.assertIn(text, log)
        self.assertIn("rejected", log)
        self.assertEqual(self.server.complaints, [])

    def test_valid_complaint_accepted_and_not_in_ledger(self):
        reply, log = self.send(self.complaint)
        self.assertTrue(reply["ok"])
        self.assertIn("signature OK", log)
        self.assertEqual(len(self.server.complaints), 1)
        self.assertEqual(self.server.ledger, [])
        self.assertFalse(self.server.ledger_file.exists())

    def test_tampered_complaint_rejected(self):
        self.assert_rejected({**self.complaint, "body": {"reason": "share of M4 is fine"}},
                             "signature INVALID, rejected")

    def test_unsigned_complaint_rejected(self):
        self.assert_rejected({"op": "complaint", "seq": 1, "body": REASON}, "signature MISSING, rejected")

    def test_other_name_or_group_rejected(self):
        for group, name in ((GROUP, "M3"), ("other-group", "M4")):
            with self.subTest(group=group, name=name):
                self.assert_rejected(sign_request(self.key, group, name, 1, "complaint", REASON),
                                     "signature INVALID, rejected")

    def test_replayed_complaint_rejected(self):
        self.assertTrue(self.send(self.complaint)[0]["ok"])
        # the same server, and one restarted from the same files
        for server in (self.server, self.new_server()):
            reply, log = self.send(self.complaint, server)
            self.assertFalse(reply["ok"])
            self.assertIn("replay", log)
            self.assertEqual(len(server.complaints), 1)

    def test_complaint_cannot_be_turned_into_a_ledger_request(self):
        reply, log = self.send({**self.complaint, "op": "spend"})
        self.assertFalse(reply["ok"])
        self.assertIn("signature INVALID, rejected", log)
        self.assertEqual(self.server.ledger, [])


if __name__ == "__main__":
    unittest.main()
