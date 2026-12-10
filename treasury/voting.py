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

A7 (--weak unsigned-ballots): ballots carry no signature and the server does not
check who sent them, so anyone can stuff a ballot in another member's name.
"""
import secrets

from .group import G, P, Q, is_group_element


def encrypt_vote(vote: int, public_key: int, p: int = P, q: int = Q, g: int = G):
    """Exponential ElGamal of v in {0,1} under h = public_key: (g^r, g^v * h^r)."""
    if vote not in (0, 1):
        raise ValueError("vote must be 0 (no) or 1 (yes)")
    r = secrets.randbelow(q - 1) + 1
    c1 = pow(g, r, p)
    c2 = (pow(g, vote, p) * pow(public_key, r, p)) % p
    return c1, c2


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
    return True, "ballot OK"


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
