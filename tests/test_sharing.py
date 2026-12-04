import secrets
import unittest

from treasury.group import G, P, Q
from treasury.opening import (combine_decryption_shares, make_decryption_share,
                             verify_decryption_share)
from treasury.sharing import (commitments_for, lagrange_coefficient, make_shares,
                             verification_key, verify_share)


class ShamirTests(unittest.TestCase):
    def setUp(self):
        self.t, self.n = 3, 5
        self.s = secrets.randbelow(Q - 1) + 1
        self.coeffs, self.shares = make_shares(self.s, self.t, self.n)
        self.commit = commitments_for(self.coeffs)

    def test_degree_and_count(self):
        self.assertEqual(len(self.coeffs), self.t)      # degree t-1
        self.assertEqual(len(self.shares), self.n)

    def test_every_share_verifies(self):
        for i in range(1, self.n + 1):
            self.assertTrue(verify_share(self.shares[i - 1], i, self.commit))

    def test_bad_share_rejected(self):
        self.assertFalse(verify_share((self.shares[0] + 1) % Q, 1, self.commit))

    def test_any_t_shares_recover_secret(self):
        # reconstruct s = sum lambda_i * s_i for a few subsets
        for S in ([1, 3, 5], [2, 4, 5], [1, 2, 3]):
            acc = sum(lagrange_coefficient(i, S) * self.shares[i - 1] for i in S) % Q
            self.assertEqual(acc, self.s)

    def test_commitment_zero_is_public_key(self):
        self.assertEqual(self.commit[0], pow(G, self.s, P))


class DecryptionTests(unittest.TestCase):
    def setUp(self):
        self.t, self.n = 3, 5
        self.s = secrets.randbelow(Q - 1) + 1
        self.coeffs, self.shares = make_shares(self.s, self.t, self.n)
        self.commit = commitments_for(self.coeffs)
        self.h = self.commit[0]                           # vault public key
        # vault: m = g^u, c1 = g^r, c2 = m * h^r
        self.u = secrets.randbelow(Q - 1) + 1
        self.m = pow(G, self.u, P)
        r = secrets.randbelow(Q - 1) + 1
        self.c1 = pow(G, r, P)
        self.c2 = (self.m * pow(self.h, r, P)) % P

    def h_i(self, i):
        return verification_key(i, self.commit)

    def test_open_with_three_members(self):
        for S in ([1, 3, 5], [2, 4, 5]):
            dshares = {}
            for i in S:
                d_i, proof = make_decryption_share(self.shares[i - 1], i, self.c1, self.h_i(i))
                ok, _ = verify_decryption_share(d_i, proof, i, self.c1, self.h_i(i))
                self.assertTrue(ok)
                dshares[i] = d_i
            m = combine_decryption_shares(dshares, self.c2)
            self.assertEqual(m, self.m)                   # same m from either subset

    def test_cheating_share_proof_fails(self):
        # A5: M3 sends d_3 * g; the honest proof no longer verifies
        d3, proof = make_decryption_share(self.shares[2], 3, self.c1, self.h_i(3), cheat=True)
        ok, reason = verify_decryption_share(d3, proof, 3, self.c1, self.h_i(3))
        self.assertFalse(ok)
        self.assertIn("FAILED", reason)

    def test_cheating_breaks_result_without_proof(self):
        # weak no-proof: cheating d_3 is combined and m comes out wrong
        S = [1, 3, 5]
        dshares = {}
        for i in S:
            d_i, _ = make_decryption_share(self.shares[i - 1], i, self.c1, self.h_i(i),
                                           weak_no_proof=True, cheat=(i == 3))
            dshares[i] = d_i
        self.assertNotEqual(combine_decryption_shares(dshares, self.c2), self.m)

    def test_no_proof_rejected_in_secure_mode(self):
        d_i, _ = make_decryption_share(self.shares[0], 1, self.c1, self.h_i(1), weak_no_proof=True)
        ok, reason = verify_decryption_share(d_i, None, 1, self.c1, self.h_i(1))
        self.assertFalse(ok)
        self.assertEqual(reason, "no proof")


if __name__ == "__main__":
    unittest.main()
