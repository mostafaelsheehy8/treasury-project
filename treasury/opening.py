"""Milestone 2 verifiable decryption shares (Chaum-Pedersen equality of dlogs).

To open the vault, member i sends d_i = c_1^{s_i} mod p with a proof that the
SAME s_i is the discrete log of both h_i (base g) and d_i (base c_1):
    w random, T_1 = g^w, T_2 = c_1^w,
    e = H("dec", i, c_1, h_i, d_i, T_1, T_2),
    z = w + e*s_i mod q.
Server accepts d_i only if  g^z = T_1 * h_i^e  and  c_1^z = T_2 * d_i^e  (mod p).

Combine any t accepted shares S:  D = prod d_i^{lambda_i},  m = c_2 * D^{-1}.
Because sum lambda_i*s_i = f(0) = s, D = c_1^s = h^r and m is recovered, without
anyone ever reconstructing s.

A5 (--weak no-proof): the share is sent with no proof and the server skips the
check, so a cheating d_i (e.g. d_3 * g) is combined and the vault silently fails.
"""
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import GROUP
from .group import G, P, Q, H, is_group_element
from .sharing import lagrange_coefficient

VAULT_NONCE_BYTES = 12


def vault_key(m: int) -> bytes:
    """32-byte AES key derived from the vault value m (= g^u) via HKDF-SHA256."""
    m_bytes = m.to_bytes((P.bit_length() + 7) // 8, "big")
    info = (f"ICS505|{GROUP}|vault|").encode()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(m_bytes)


def encrypt_vault(m: int, plaintext: bytes) -> bytes:
    """nonce || AES-256-GCM(plaintext) under the key derived from m."""
    nonce = secrets.token_bytes(VAULT_NONCE_BYTES)
    return nonce + AESGCM(vault_key(m)).encrypt(nonce, plaintext, None)


def decrypt_vault(m: int, blob: bytes) -> bytes:
    """Recover the vault file; raises InvalidTag if m (hence the key) is wrong."""
    return AESGCM(vault_key(m)).decrypt(blob[:VAULT_NONCE_BYTES], blob[VAULT_NONCE_BYTES:], None)


def make_decryption_share(share: int, member_index: int, c1: int, h_i: int,
                          weak_no_proof: bool = False, cheat: bool = False):
    """Return (d_i, proof). proof is None in the weak no-proof mode.

    cheat: send d_i * g instead of d_i (attack A5). The honest proof will then
    not verify, so only the weak server (no check) is fooled.
    """
    d_i = pow(c1, share, P)
    if cheat:
        d_i = (d_i * G) % P
    if weak_no_proof:
        return d_i, None
    w = secrets.randbelow(Q - 1) + 1
    T1 = pow(G, w, P)
    T2 = pow(c1, w, P)
    e = H("dec", member_index, c1, h_i, d_i, T1, T2)
    z = (w + e * share) % Q
    return d_i, {"T1": T1, "T2": T2, "z": z}


def verify_decryption_share(d_i: int, proof: dict | None, member_index: int,
                            c1: int, h_i: int) -> tuple[bool, str]:
    """Check both proof equations. Returns (ok, reason)."""
    if proof is None:
        return False, "no proof"
    T1, T2, z = proof.get("T1"), proof.get("T2"), proof.get("z")
    if not all(is_group_element(v) for v in (d_i, c1, h_i, T1, T2)):
        return False, "value not in the group"
    if not (isinstance(z, int) and 0 <= z < Q):
        return False, "bad z"
    e = H("dec", member_index, c1, h_i, d_i, T1, T2)
    eq1 = pow(G, z, P) == (T1 * pow(h_i, e, P)) % P
    eq2 = pow(c1, z, P) == (T2 * pow(d_i, e, P)) % P
    if eq1 and eq2:
        return True, "proof OK"
    return False, f"proof FAILED (g^z=R*h^e:{eq1}, c1^z=T2*d^e:{eq2})"


def combine_decryption_shares(shares_by_index: dict[int, int], c2: int,
                              q: int = Q, p: int = P) -> int:
    """m = c_2 * (prod d_i^{lambda_i})^{-1} mod p, over the chosen subset S."""
    S = list(shares_by_index)
    D = 1
    for i in S:
        lam = lagrange_coefficient(i, S, q)
        D = (D * pow(shares_by_index[i], lam, p)) % p
    return (c2 * pow(D, -1, p)) % p
