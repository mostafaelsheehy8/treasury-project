import unittest
from datetime import date, timedelta

from treasury.certificates import check_certificate, create_certificate, verify_certificate
from treasury.config import CERT_EXPIRES, GROUP
from treasury.keys import generate_private_key, public_key_pem


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.founder = generate_private_key()
        self.founder_pub = self.founder.public_key()
        self.member_pem = public_key_pem(generate_private_key())

    def cert(self, **kw):
        args = dict(founder_private_key=self.founder, name="M1",
                    public_key_pem=self.member_pem, expires=CERT_EXPIRES)
        args.update(kw)
        return create_certificate(**args).to_dict()

    def test_valid_certificate_accepted(self):
        cert = self.cert()
        self.assertEqual(cert["group"], GROUP)
        self.assertTrue(verify_certificate(cert, self.founder_pub, "M1"))

    def test_signed_by_someone_else_refused(self):
        cert = self.cert(founder_private_key=generate_private_key())
        ok, reason = check_certificate(cert, self.founder_pub, "M1")
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_other_group_refused(self):
        cert = self.cert(group="10000000-20000000-30000000")
        ok, reason = check_certificate(cert, self.founder_pub, "M1")
        self.assertFalse(ok)
        self.assertIn("group", reason)

    def test_wrong_name_refused(self):
        ok, reason = check_certificate(self.cert(), self.founder_pub, "M2")
        self.assertFalse(ok)
        self.assertIn("name", reason)

    def test_expired_refused(self):
        day_after = date.fromisoformat(CERT_EXPIRES) + timedelta(days=1)
        ok, reason = check_certificate(self.cert(), self.founder_pub, "M1", today=day_after)
        self.assertFalse(ok)
        self.assertIn("expired", reason)

    def test_changed_field_breaks_signature(self):
        cert = self.cert()
        cert["expires"] = "2099-12-31"
        self.assertFalse(verify_certificate(cert, self.founder_pub, "M1"))

    def test_malformed_refused(self):
        self.assertFalse(verify_certificate({"name": "M1"}, self.founder_pub, "M1"))


if __name__ == "__main__":
    unittest.main()
