import socket
import threading
import unittest
import logging

from treasury.certificates import create_certificate
from treasury.config import CERT_EXPIRES
from treasury.channel import (ChannelError, HandshakeError, SecureChannel, derive_directional_keys,
                              member_handshake, server_handshake)
from treasury.keys import generate_private_key, public_key_pem

LOG = logging.getLogger("test-channel")
LOG.addHandler(logging.NullHandler())
LOG.propagate = False


class FrameTests(unittest.TestCase):
    def setUp(self):
        k1, k2 = derive_directional_keys(b"s" * 32, "M1", "04aa", "04bb")
        self.member = SecureChannel(k1, k2)
        self.server = SecureChannel(k2, k1)

    def test_keys_differ_per_direction(self):
        k1, k2 = derive_directional_keys(b"s" * 32, "M1", "04aa", "04bb")
        self.assertNotEqual(k1, k2)
        self.assertEqual(len(k1), 32)

    def test_round_trip_and_counter_in_nonce(self):
        for i in range(3):
            frame = self.member.encrypt(b"msg%d" % i)
            self.assertEqual(int.from_bytes(frame[:12], "big"), i)
            self.assertEqual(self.server.decrypt(frame), b"msg%d" % i)

    def test_changed_frame_rejected(self):
        frame = bytearray(self.member.encrypt(b"spend 50"))
        frame[-1] ^= 1
        with self.assertRaises(ChannelError):
            self.server.decrypt(bytes(frame))

    def test_replayed_frame_rejected(self):
        frame = self.member.encrypt(b"spend 50")
        self.server.decrypt(frame)
        with self.assertRaises(ChannelError):
            self.server.decrypt(frame)

    def test_skipped_frame_rejected(self):
        self.member.encrypt(b"first")
        with self.assertRaises(ChannelError):
            self.server.decrypt(self.member.encrypt(b"second"))


class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.founder = generate_private_key()
        self.server_key = generate_private_key()
        self.m1_key = generate_private_key()
        self.server_cert = create_certificate(self.founder, "server", public_key_pem(self.server_key),
                                              CERT_EXPIRES).to_dict()
        self.m1_cert = create_certificate(self.founder, "M1", public_key_pem(self.m1_key),
                                          CERT_EXPIRES).to_dict()

    def run_pair(self, member_kwargs=None, server_kwargs=None):
        a, b = socket.socketpair()
        result = {}

        def server_side():
            try:
                kw = dict(private_key=self.server_key, certificate=self.server_cert,
                          founder_pub=self.founder.public_key(), weak=set(), log=LOG)
                kw.update(server_kwargs or {})
                result["server"] = server_handshake(b, **kw)
            except Exception as exc:
                result["server_error"] = exc
                b.close()

        t = threading.Thread(target=server_side)
        t.start()
        kw = dict(name="M1", private_key=self.m1_key, certificate=self.m1_cert,
                  founder_pub=self.founder.public_key(), weak=set(), log=LOG)
        kw.update(member_kwargs or {})
        try:
            result["member"] = member_handshake(a, **kw)
        except Exception as exc:
            result["member_error"] = exc
            a.close()                       # like the real member: close on failure
        t.join(5)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        return result

    def test_secure_handshake_gives_working_channel(self):
        r = self.run_pair()
        member_conn = r["member"]
        server_conn, name, _ = r["server"]
        self.assertEqual(name, "M1")
        member_conn.send({"op": "hello"})
        self.assertEqual(server_conn.recv(), {"op": "hello"})

    def test_server_signed_with_wrong_key_rejected_by_member(self):
        r = self.run_pair(server_kwargs={"private_key": generate_private_key()})
        self.assertIsInstance(r["member_error"], HandshakeError)
        self.assertIn("signature INVALID", str(r["member_error"]))

    def test_unsigned_server_rejected_by_secure_member(self):
        r = self.run_pair(server_kwargs={"weak": {"unsigned-handshake"}})
        self.assertIn("signature MISSING", str(r["member_error"]))

    def test_member_cert_other_group_rejected(self):
        bad = create_certificate(self.founder, "M1", public_key_pem(self.m1_key), CERT_EXPIRES,
                                 group="10000000-20000000-30000000").to_dict()
        r = self.run_pair(member_kwargs={"certificate": bad})
        self.assertIn("wrong group", str(r["server_error"]))


if __name__ == "__main__":
    unittest.main()
