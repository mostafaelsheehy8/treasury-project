"""Milestone 2 Shamir sharing and Feldman public commitments.

Founder picks secret s and random a_1..a_{t-1} in Z_q, so
    f(x) = s + a_1 x + ... + a_{t-1} x^{t-1}  (mod q),  degree t-1.
Member Mi gets share s_i = f(i).

Commitments: C_j = g^{a_j} mod p (with a_0 = s). Then C_0 = g^s is the vault's
public key h, and member i's verification key is
    h_i = prod_j C_j^{i^j} mod p = g^{f(i)}.
So each member can check g^{s_i} = h_i without learning anyone else's share.
"""
import secrets

from .group import G, P, Q


def evaluate_polynomial(coefficients: list[int], x: int, q: int = Q) -> int:
    """f(x) mod q by Horner's method. coefficients = [a_0, a_1, ..., a_{t-1}]."""
    result = 0
    for coef in reversed(coefficients):
        result = (result * x + coef) % q
    return result


def make_shares(secret: int, t: int, n: int, q: int = Q) -> tuple[list[int], list[int]]:
    """Degree-(t-1) polynomial with a_0 = secret; return (coefficients, shares s_1..s_n)."""
    if not (1 <= t <= n):
        raise ValueError("require 1 <= t <= n")
    coefficients = [secret % q] + [secrets.randbelow(q - 1) + 1 for _ in range(t - 1)]
    shares = [evaluate_polynomial(coefficients, i, q) for i in range(1, n + 1)]
    return coefficients, shares


def commitments_for(coefficients: list[int], p: int = P, g: int = G) -> list[int]:
    """C_j = g^{a_j} mod p for every coefficient."""
    return [pow(g, a, p) for a in coefficients]


def verification_key(member_index: int, commitments: list[int], p: int = P) -> int:
    """h_i = prod_j C_j^{i^j} mod p (= g^{f(i)})."""
    h = 1
    for j, C in enumerate(commitments):
        h = (h * pow(C, member_index ** j, p)) % p
    return h


def verify_share(share: int, member_index: int, commitments: list[int],
                 p: int = P, q: int = Q, g: int = G) -> bool:
    """Member check: g^{s_i} == h_i. Fails if the founder handed a bad share."""
    return pow(g, share % q, p) == verification_key(member_index, commitments, p)


def lagrange_coefficient(i: int, selected_indices: list[int], q: int = Q) -> int:
    """lambda_i at x=0: product over j in S, j != i, of j * (j - i)^{-1} mod q."""
    num, den = 1, 1
    for j in selected_indices:
        if j == i:
            continue
        num = (num * j) % q
        den = (den * (j - i)) % q
    return (num * pow(den, -1, q)) % q
