import unittest

from treasury import login
from treasury.group import G, P, Q, is_group_element


class GroupTests(unittest.TestCase):
    def test_parameters(self):
        self.assertEqual(P.bit_length(), 2048)
        self.assertEqual(Q, (P - 1) // 2)
        self.assertEqual(pow(G, Q, P), 1)

    def test_group_element_check(self):
        self.assertTrue(is_group_element(G))
        for bad in (0, 1, P - 1, P, P + 4, -4):
            self.assertFalse(is_group_element(bad), bad)
        # -4 = p-4 lies in range but is not a square mod p, so not in the order-q subgroup
        self.assertFalse(is_group_element(P - 4))


class InteractiveLoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = login.register_login_secret()

    def test_honest_login_accepted(self):
        k, R = login.login_commit()
        e = login.new_challenge()
        z = login.login_response(k, e, self.x_M)
        self.assertTrue(login.verify_login(R, e, z, self.X_M))

    def test_wrong_secret_rejected(self):
        k, R = login.login_commit()
        e = login.new_challenge()
        z = login.login_response(k, e, self.x_M + 1)
        self.assertFalse(login.verify_login(R, e, z, self.X_M))

    def test_transcript_can_be_simulated_without_secret(self):
        """Pick z and e first, set R = g^z * X_M^-e: it verifies. This is why (R, e, z)
        tells the server nothing about x_M, and why a guessable e is dangerous (A3)."""
        e = login.new_challenge()
        z = 123456789
        R = pow(G, z, P) * pow(self.X_M, -e, P) % P
        self.assertTrue(login.verify_login(R, e, z, self.X_M))

    def test_challenge_sizes(self):
        self.assertLess(login.new_challenge(weak_short=True), 16)
        self.assertLessEqual(login.new_challenge().bit_length(), 128)


class NonInteractiveLoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = login.register_login_secret()

    def test_honest_login_accepted(self):
        N = login.new_login_nonce()
        R, z, e = login.make_noninteractive_response("M1", self.x_M, self.X_M, N)
        self.assertEqual(e, login.ni_challenge("M1", self.X_M, R, N))
        self.assertTrue(login.verify_login(R, e, z, self.X_M))

    def test_replay_with_new_nonce_fails(self):
        R, z, _ = login.make_noninteractive_response("M1", self.x_M, self.X_M, login.new_login_nonce())
        e2 = login.ni_challenge("M1", self.X_M, R, login.new_login_nonce())
        self.assertFalse(login.verify_login(R, e2, z, self.X_M))

    def test_replay_works_without_nonce_weakness(self):
        R, z, _ = login.make_noninteractive_response("M1", self.x_M, self.X_M, None)
        self.assertTrue(login.verify_login(R, login.ni_challenge("M1", self.X_M, R, None), z, self.X_M))

    def test_name_is_bound(self):
        N = login.new_login_nonce()
        R, z, _ = login.make_noninteractive_response("M1", self.x_M, self.X_M, N)
        self.assertFalse(login.verify_login(R, login.ni_challenge("M2", self.X_M, R, N), z, self.X_M))


if __name__ == "__main__":
    unittest.main()
