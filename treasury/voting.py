"""Milestone 3 private spending vote.

Each member casts a secret yes/no ballot, encrypted with exponential ElGamal
under the treasury public key h = g^s (= C_0, the same key that locks the vault):
    r random, c1 = g^r, c2 = g^v * h^r,   v in {0,1}.
The ballot is signed, so only the member can cast their own vote, and only once.

The ballots aggregate WITHOUT opening any single one. Multiplying componentwise,
    C1 = prod_k c1_k = g^{sum r},   C2 = prod_k c2_k = g^{sum v} * h^{sum r},
so (C1, C2) is one ElGamal ciphertext of g^{sum v}. The members then
threshold-decrypt it with the SAME verifiable decryption shares as the vault
(see opening.py): D_i = C1^{s_i} with a proof, combine any t of them to get
g^{sum v}, and read the tally sum v (0..#ballots) with a tiny discrete-log
search. No individual vote is ever revealed, and no one rebuilds the secret s.

Range proof (bonus): every ballot carries a disjunctive (OR) Chaum-Pedersen
proof that (c1, c2) encrypts g^0 OR g^1, without showing which. The voter runs
the real branch honestly and simulates the other one; the hash e fixes
e_0 + e_1, so at most one branch can be simulated:
    real v:     w random, A_v = g^w, B_v = h^w
    fake j=1-v: e_j, z_j random, A_j = g^{z_j} c1^{-e_j}, B_j = h^{z_j} (c2/g^j)^{-e_j}
    e = H("ballot-or", name, number, h, c1, c2, A_0, B_0, A_1, B_1)
    e_v = e - e_j,  z_v = w + e_v * r   (mod q)
Check: e_0 + e_1 = e and, for j = 0,1, g^{z_j} = A_j c1^{e_j}, h^{z_j} = B_j (c2/g^j)^{e_j}.

A7 (--weak unsigned-ballots): ballots carry no signature. Mallory's proxy from
Milestone 1 multiplies c2 of a "no" ballot by g, so it becomes g^1 * h^r: the total
gains a yes vote and nobody decrypted anything. A signed ballot stops her: the
signature covers c2, so the changed ballot fails the check.
--weak no-range-proof: the server skips the OR proof, so a member can encrypt
g^v with v > 1 (e.g. --bad-vote 3) and count as several yes votes.
"""
import secrets

from .group import G, P, Q, H, is_group_element

PROOF_FIELDS = ("A0", "B0", "A1", "B1", "e0", "e1", "z0", "z1")


def _encrypt(vote: int, public_key: int, p: int = P, q: int = Q, g: int = G):
    """(c1, c2, r) for g^vote under h = public_key. Any vote value (for the bad-vote demo)."""
    r = secrets.randbelow(q - 1) + 1
    c1 = pow(g, r, p)
    c2 = (pow(g, vote, p) * pow(public_key, r, p)) % p
    return c1, c2, r


def encrypt_vote(vote: int, public_key: int, p: int = P, q: int = Q, g: int = G):
    """Exponential ElGamal of v in {0,1} under h = public_key: (g^r, g^v * h^r)."""
    if vote not in (0, 1):
        raise ValueError("vote must be 0 (no) or 1 (yes)")
    c1, c2, _ = _encrypt(vote, public_key, p, q, g)
    return c1, c2


def _or_challenge(member_name: str, vote_number: int, h: int, c1: int, c2: int,
                  A0: int, B0: int, A1: int, B1: int) -> int:
    return H("ballot-or", member_name, vote_number, h, c1, c2, A0, B0, A1, B1)


def prove_vote(vote: int, r: int, public_key: int, c1: int, c2: int,
               member_name: str, vote_number: int) -> dict:
    """OR proof that (c1, c2) encrypts g^0 or g^1 (we know r and the real vote).

    For a vote outside {0,1} there is no real branch; we still build a proof the
    same way (as a cheater would try), and it will NOT verify."""
    h = public_key
    real = vote if vote in (0, 1) else 0
    fake = 1 - real
    # fake branch: pick the answer first, then solve for the commitment
    e_f = secrets.randbelow(Q)
    z_f = secrets.randbelow(Q)
    c2_f = (c2 * pow(G, -fake, P)) % P
    A_f = (pow(G, z_f, P) * pow(c1, -e_f, P)) % P
    B_f = (pow(h, z_f, P) * pow(c2_f, -e_f, P)) % P
    # real branch: honest Chaum-Pedersen commitment
    w = secrets.randbelow(Q - 1) + 1
    A_r, B_r = pow(G, w, P), pow(h, w, P)
    A = {real: A_r, fake: A_f}
    B = {real: B_r, fake: B_f}
    e = _or_challenge(member_name, vote_number, h, c1, c2, A[0], B[0], A[1], B[1])
    e_r = (e - e_f) % Q
    z_r = (w + e_r * r) % Q
    e_by = {real: e_r, fake: e_f}
    z_by = {real: z_r, fake: z_f}
    return {"A0": A[0], "B0": B[0], "A1": A[1], "B1": B[1],
            "e0": e_by[0], "e1": e_by[1], "z0": z_by[0], "z1": z_by[1]}


def encrypt_vote_with_proof(vote: int, public_key: int, member_name: str,
                            vote_number: int):
    """(c1, c2, proof). vote is normally 0/1; another value is only for the
    --bad-vote demo, and its proof will fail."""
    c1, c2, r = _encrypt(vote, public_key)
    proof = prove_vote(vote, r, public_key, c1, c2, member_name, vote_number)
    return c1, c2, proof


def verify_vote_proof(public_key: int, c1: int, c2: int, member_name: str,
                      vote_number: int, proof) -> tuple[bool, str]:
    """(ok, reason): the OR proof shows (c1, c2) encrypts g^0 or g^1."""
    if not isinstance(proof, dict) or any(k not in proof for k in PROOF_FIELDS):
        return False, "no range proof"
    A0, B0, A1, B1 = (proof[k] for k in ("A0", "B0", "A1", "B1"))
    e0, e1, z0, z1 = (proof[k] for k in ("e0", "e1", "z0", "z1"))
    if not all(is_group_element(x) for x in (public_key, c1, c2, A0, B0, A1, B1)):
        return False, "range proof value not in the group"
    if not all(isinstance(x, int) and 0 <= x < Q for x in (e0, e1, z0, z1)):
        return False, "range proof exponent out of range"
    h = public_key
    e = _or_challenge(member_name, vote_number, h, c1, c2, A0, B0, A1, B1)
    if (e0 + e1) % Q != e:
        return False, "range proof FAILED (e0 + e1 != e)"
    for j, (A, B, ej, zj) in enumerate(((A0, B0, e0, z0), (A1, B1, e1, z1))):
        c2_j = (c2 * pow(G, -j, P)) % P
        if pow(G, zj, P) != (A * pow(c1, ej, P)) % P or \
           pow(h, zj, P) != (B * pow(c2_j, ej, P)) % P:
            return False, f"range proof FAILED (branch v={j} does not check)"
    return True, "range proof OK (v is 0 or 1)"


def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: int, c2: int) -> list:
    return ["ballot", group, member_name, vote_number, c1, c2]


def verify_ballot(verify, member_public_key, group: str, member_name: str,
                  vote_number: int, c1: int, c2: int, sig) -> tuple[bool, str]:
    """(ok, reason): c1/c2 are group elements and the member's signature over the
    ballot transcript verifies. `verify` is keys.verify, passed in to avoid an
    import cycle."""
    if not (is_group_element(c1) and is_group_element(c2)):
        return False, "ballot value not in the group"
    transcript = ballot_transcript(group, member_name, vote_number, c1, c2)
    if not (isinstance(sig, str) and verify(member_public_key, transcript, sig)):
        return False, "ballot signature INVALID"
    return True, "ballot signature OK"


def aggregate_ballots(ballots, p: int = P):
    """Componentwise product of (c1, c2) pairs -> (C1, C2), encrypting g^{sum v}."""
    C1 = C2 = 1
    for c1, c2 in ballots:
        C1 = (C1 * c1) % p
        C2 = (C2 * c2) % p
    return C1, C2


def tally_from_value(M: int, max_votes: int, p: int = P, g: int = G) -> int:
    """Read sum v from M = g^{sum v} by trying v = 0, 1, ..., max_votes."""
    value = 1                                   # g^0
    for v in range(max_votes + 1):
        if value == M:
            return v
        value = (value * g) % p
    raise ValueError("tally not in range: a ballot was not 0/1")
