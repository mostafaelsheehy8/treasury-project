"""Milestone 1 zero-knowledge login (Schnorr proof of knowledge of x_M).

Registration : member picks x_M in Z_q, sends X_M = g^x_M mod p once.
Interactive  : member R = g^k  ->  server e (random 128 bits)  ->  member z = k + e*x_M mod q
               server accepts if g^z == R * X_M^e mod p.
Non-interact.: server sends fresh N (128 bits); member picks k, R = g^k,
               e = H("login", name, X_M, R, N), z = k + e*x_M mod q, sends (R, z).
               Server recomputes e, checks the same equation, accepts each N only once.

Why the server learns nothing about x_M: for any e, the pair (R, z) is just a
random z and R = g^z * X_M^(-e); anyone can produce such transcripts without
x_M, so seeing them cannot teach the server x_M. k is fresh and secret, so z
looks uniformly random.
"""
import secrets

from .group import G, P, Q, H, is_group_element

CHALLENGE_BITS = 128
WEAK_CHALLENGE_BITS = 4          # --weak short-challenge (attack A3)


# ---------- registration ----------

def register_login_secret() -> tuple[int, int]:
    """Fresh login secret x_M in Z_q (from secrets) and public X_M = g^x_M mod p."""
    x_M = secrets.randbelow(Q - 1) + 1
    return x_M, pow(G, x_M, P)


# ---------- interactive login ----------

def login_commit() -> tuple[int, int]:
    """Member step 1: fresh k and R = g^k mod p. k must never be reused or revealed."""
    k = secrets.randbelow(Q - 1) + 1
    return k, pow(G, k, P)


def new_challenge(weak_short: bool = False) -> int:
    """Server step 2: random challenge e (128 bits, or 4 bits in the weak version)."""
    return secrets.randbits(WEAK_CHALLENGE_BITS if weak_short else CHALLENGE_BITS)


def login_response(k: int, e: int, x_M: int) -> int:
    """Member step 3: z = k + e*x_M mod q."""
    return (k + e * x_M) % Q


def verify_login(R: int, e: int, z: int, X_M: int) -> bool:
    """Server check: R and X_M are group elements and g^z == R * X_M^e mod p."""
    if not (is_group_element(R) and is_group_element(X_M)):
        return False
    if not (isinstance(z, int) and 0 <= z < Q):
        return False
    return pow(G, z, P) == (R * pow(X_M, e, P)) % P


# ---------- non-interactive login ----------

def new_login_nonce() -> int:
    """Server: fresh random 128-bit N."""
    return secrets.randbits(128)


def ni_challenge(name: str, X_M: int, R: int, N: int | None) -> int:
    """e = H("login", name, X_M, R, N). N is None only in --weak no-nonce (attack A4)."""
    if N is None:
        return H("login", name, X_M, R)
    return H("login", name, X_M, R, N)


def make_noninteractive_response(name: str, x_M: int, X_M: int, N: int | None) -> tuple[int, int, int]:
    """Member: returns (R, z, e) for the non-interactive login."""
    k, R = login_commit()
    e = ni_challenge(name, X_M, R, N)
    z = login_response(k, e, x_M)
    del k                                         # never keep k
    return R, z, e
