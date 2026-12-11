import secrets
import unittest

from treasury import keys
from treasury.config import GROUP
from treasury.group import G, P, Q
from treasury.opening import (combine_decryption_shares, make_decryption_share,
                             verify_decryption_share)
from treasury.sharing import commitments_for, make_shares, verification_key
from treasury.voting import (aggregate_ballots, ballot_transcript, encrypt_vote,
                            encrypt_vote_with_proof, tally_from_value, verify_ballot,
                            verify_vote_proof)


class EncryptVoteTests(unittest.TestCase):
    def setUp(self):
        self.s = secrets.randbelow(Q - 1) + 1
        self.h = pow(G, self.s, P)                        # treasury public key

    def test_only_zero_or_one(self):
        with self.assertRaises(ValueError):
            encrypt_vote(2, self.h)

    def test_ballot_decrypts_to_g_v(self):
        # a single ballot (c1,c2) decrypts (with the secret) to g^v
        for v in (0, 1):
            c1, c2 = encrypt_vote(v, self.h)
            m = (c2 * pow(pow(c1, self.s, P), -1, P)) % P  # c2 / c1^s = g^v
            self.assertEqual(m, pow(G, v, P))

    def test_tally_from_value(self):
        self.assertEqual(tally_from_value(pow(G, 3, P), 5), 3)
        self.assertEqual(tally_from_value(1, 5), 0)
        with self.assertRaises(ValueError):
            tally_from_value(pow(G, 9, P), 5)


class BallotSignatureTests(unittest.TestCase):
    def setUp(self):
        self.priv = keys.generate_private_key()
        self.pub = keys.load_public_key_pem(keys.public_key_pem(self.priv))
        self.h = pow(G, secrets.randbelow(Q - 1) + 1, P)
        self.c1, self.c2 = encrypt_vote(1, self.h)
        self.sig = keys.sign(self.priv, ballot_transcript(GROUP, "M1", 1, self.c1, self.c2))

    def test_good_ballot_accepted(self):
        ok, _ = verify_ballot(keys.verify, self.pub, GROUP, "M1", 1, self.c1, self.c2, self.sig)
        self.assertTrue(ok)

    def test_a7_c2_times_g_adds_a_yes(self):
        # A7 damage: Mallory multiplies c2 of a "no" ballot by g -> it decrypts as a "yes"
        s = secrets.randbelow(Q - 1) + 1
        h = pow(G, s, P)
        c1, c2 = encrypt_vote(0, h)
        tampered = (c2 * G) % P
        self.assertEqual((tampered * pow(pow(c1, s, P), -1, P)) % P, G)   # g^1

    def test_a7_changed_c2_rejected(self):
        # A7 fix: the signature covers c2, so c2*g no longer verifies
        tampered = (self.c2 * G) % P
        ok, reason = verify_ballot(keys.verify, self.pub, GROUP, "M1", 1, self.c1, tampered, self.sig)
        self.assertFalse(ok)
        self.assertIn("INVALID", reason)

    def test_other_vote_number_rejected(self):
        # a ballot signed for vote #1 cannot be reused in vote #2
        ok, _ = verify_ballot(keys.verify, self.pub, GROUP, "M1", 2, self.c1, self.c2, self.sig)
        self.assertFalse(ok)

    def test_forged_name_rejected(self):
        # the same ballot replayed under another name fails the signature
        ok, reason = verify_ballot(keys.verify, self.pub, GROUP, "M2", 1, self.c1, self.c2, self.sig)
        self.assertFalse(ok)
        self.assertIn("INVALID", reason)

    def test_missing_signature_rejected(self):
        ok, reason = verify_ballot(keys.verify, self.pub, GROUP, "M1", 1, self.c1, self.c2, None)
        self.assertFalse(ok)


class RangeProofTests(unittest.TestCase):
    """Bonus: the OR proof shows v is 0 or 1 without showing which."""
    def setUp(self):
        self.h = pow(G, secrets.randbelow(Q - 1) + 1, P)

    def test_yes_and_no_both_verify(self):
        for v in (0, 1):
            c1, c2, proof = encrypt_vote_with_proof(v, self.h, "M1", 1)
            ok, reason = verify_vote_proof(self.h, c1, c2, "M1", 1, proof)
            self.assertTrue(ok, reason)

    def test_vote_outside_0_1_rejected(self):
        # a dishonest member encrypting g^3 cannot make the proof hold
        for v in (2, 3, -1):
            c1, c2, proof = encrypt_vote_with_proof(v, self.h, "M1", 1)
            ok, _ = verify_vote_proof(self.h, c1, c2, "M1", 1, proof)
            self.assertFalse(ok)

    def test_proof_bound_to_name_and_number(self):
        c1, c2, proof = encrypt_vote_with_proof(1, self.h, "M1", 1)
        self.assertFalse(verify_vote_proof(self.h, c1, c2, "M2", 1, proof)[0])
        self.assertFalse(verify_vote_proof(self.h, c1, c2, "M1", 2, proof)[0])

    def test_proof_bound_to_ballot(self):
        # the proof of one ballot does not fit another ballot
        c1, c2, proof = encrypt_vote_with_proof(1, self.h, "M1", 1)
        d1, d2 = encrypt_vote(1, self.h)
        self.assertFalse(verify_vote_proof(self.h, d1, d2, "M1", 1, proof)[0])

    def test_tampered_proof_rejected(self):
        c1, c2, proof = encrypt_vote_with_proof(0, self.h, "M1", 1)
        bad = dict(proof, z0=(proof["z0"] + 1) % Q)
        self.assertFalse(verify_vote_proof(self.h, c1, c2, "M1", 1, bad)[0])
        self.assertFalse(verify_vote_proof(self.h, c1, c2, "M1", 1, None)[0])

    def test_both_branches_look_alike(self):
        # same fields, all in range, for yes and no: the shape reveals nothing
        for v in (0, 1):
            _, _, proof = encrypt_vote_with_proof(v, self.h, "M1", 1)
            self.assertEqual(sorted(proof), ["A0", "A1", "B0", "B1", "e0", "e1", "z0", "z1"])


class TallyEndToEndTests(unittest.TestCase):
    """Aggregate secret ballots and threshold-decrypt only the total."""
    def setUp(self):
        self.t, self.n = 3, 5
        self.s = secrets.randbelow(Q - 1) + 1
        self.coeffs, self.shares = make_shares(self.s, self.t, self.n)
        self.commit = commitments_for(self.coeffs)
        self.h = self.commit[0]

    def tally(self, votes, subset):
        ballots = [encrypt_vote(v, self.h) for v in votes]
        C1, C2 = aggregate_ballots(ballots)
        dshares = {}
        for i in subset:
            h_i = verification_key(i, self.commit)
            d_i, proof = make_decryption_share(self.shares[i - 1], i, C1, h_i)
            ok, _ = verify_decryption_share(d_i, proof, i, C1, h_i)
            self.assertTrue(ok)
            dshares[i] = d_i
        M = combine_decryption_shares(dshares, C2)
        return tally_from_value(M, len(votes))

    def test_counts_yes_votes(self):
        self.assertEqual(self.tally([1, 0, 1, 1, 0], [1, 3, 5]), 3)

    def test_same_total_any_subset(self):
        votes = [1, 1, 0, 1, 0]
        self.assertEqual(self.tally(votes, [1, 3, 5]), 3)
        self.assertEqual(self.tally(votes, [2, 4, 5]), 3)

    def test_all_no_votes(self):
        self.assertEqual(self.tally([0, 0, 0], [1, 2, 3]), 0)


if __name__ == "__main__":
    unittest.main()
