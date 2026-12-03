"""The group used for the login (and later the treasury key).

p = 2048-bit MODP prime of RFC 3526, group 14.
q = (p - 1) / 2 is also prime; g = 4 generates the subgroup of order q.
Exponents live mod q, group elements mod p.
"""
from . import encoding

P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
Q = (P - 1) // 2
G = 4


def is_group_element(u) -> bool:
    """Accept a received element u only if 1 < u < p and u^q mod p = 1."""
    return isinstance(u, int) and 1 < u < P and pow(u, Q, P) == 1


def H(label: str, *values) -> int:
    """Project challenge hash H(label, values...) mod q (GROUP is inside, see encoding.H)."""
    return encoding.H(label, *values, q=Q)


def to_hex(n: int) -> str:
    """Large numbers are sent as lowercase hex strings."""
    return format(n, "x")


def from_hex(s) -> int:
    if not isinstance(s, str) or not s or len(s) > 1024:
        raise ValueError("expected a hex string")
    return int(s, 16)


def short(n: int) -> str:
    """First 8 hex digits, for logs."""
    return to_hex(n)[:8]
