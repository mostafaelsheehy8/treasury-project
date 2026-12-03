import unittest

from treasury.config import GROUP
from treasury.keys import generate_private_key
from treasury.requests import check_request, sign_request


class SignedRequestTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_private_key()
        self.pub = self.key.public_key()
        self.req = sign_request(self.key, GROUP, "M2", 5, "spend", {"amount": 50, "reason": "pizza"})

    def check(self, req, last=0, name="M2"):
        return check_request(self.pub, name, req, last)

    def test_valid_request_accepted(self):
        self.assertEqual(self.check(self.req), (True, "signature OK"))

    def test_changed_amount_rejected(self):
        self.req["body"]["amount"] = 59
        self.assertEqual(self.check(self.req)[1], "signature INVALID")

    def test_changed_op_or_seq_rejected(self):
        self.assertFalse(self.check({**self.req, "op": "withdraw"})[0])
        self.assertFalse(self.check({**self.req, "seq": 6})[0])

    def test_other_member_name_rejected(self):
        self.assertFalse(self.check(self.req, name="M3")[0])

    def test_replay_rejected(self):
        ok, reason = self.check(self.req, last=5)
        self.assertFalse(ok)
        self.assertIn("replay", reason)

    def test_signed_by_other_key_rejected(self):
        other = sign_request(generate_private_key(), GROUP, "M2", 5, "spend", {"amount": 50})
        self.assertFalse(self.check(other)[0])

    def test_reserved_op_and_malformed_rejected(self):
        self.assertFalse(self.check({**self.req, "op": "register"})[0])
        self.assertFalse(self.check({**self.req, "seq": "5"})[0])
        self.assertFalse(self.check({k: v for k, v in self.req.items() if k != "sig"})[0])


if __name__ == "__main__":
    unittest.main()
