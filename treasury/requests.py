"""Milestone 1 signed requests with sequence-number replay protection.

Request on the wire: {"op": ..., "seq": ..., "body": {...}, "sig": ...}
sig = member's ECDSA signature on canonical(["request", GROUP, name, seq, op, body]).
The server accepts only if the signature verifies AND seq > the member's last seq.
"""
from .config import GROUP
from .keys import sign, verify

# ops used by the login protocol; a signed request may not use these names
RESERVED_OPS = {"register", "login-start", "login-finish", "login-nonce", "login-ni"}


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """Build the request message and ECDSA-sign canonical_json(request_transcript(...))."""
    sig = sign(private_key, request_transcript(group, name, seq, op, body))
    return {"op": op, "seq": seq, "body": body, "sig": sig}


def check_request(public_key, name: str, request: dict, last_sequence: int) -> tuple[bool, str]:
    """Return (accepted, reason). Signature is checked first, then the sequence number."""
    if not isinstance(request, dict):
        return False, "malformed request"
    op, seq, body, sig = (request.get(k) for k in ("op", "seq", "body", "sig"))
    if not isinstance(op, str) or op in RESERVED_OPS:
        return False, f"bad op {op!r}"
    if not isinstance(seq, int) or isinstance(seq, bool) or not isinstance(body, dict):
        return False, "malformed request (seq must be an integer, body an object)"
    if not isinstance(sig, str):
        return False, "signature MISSING"
    if not verify(public_key, request_transcript(GROUP, name, seq, op, body), sig):
        return False, "signature INVALID"
    if seq <= last_sequence:
        return False, f"seq {seq} not larger than last seq {last_sequence} (replay)"
    return True, "signature OK"


def verify_request(public_key, request: dict, last_sequence: int, name: str) -> bool:
    return check_request(public_key, name, request, last_sequence)[0]
