"""Milestone 1 certificates: the founder signs (group, name, public_key, expires)."""
from dataclasses import dataclass, asdict
from datetime import date

from .config import GROUP
from .keys import load_public_key_pem, sig_short, sign, verify

CERT_FIELDS = ("group", "name", "public_key", "expires")


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


def create_certificate(founder_private_key, name: str, public_key_pem: str,
                       expires: str, group: str = GROUP) -> Certificate:
    """Founder signs canonical_json of the four unsigned fields with ECDSA."""
    cert = Certificate(group=group, name=name, public_key=public_key_pem, expires=expires)
    cert.sig = sign(founder_private_key, cert.unsigned_fields())
    return cert


def check_certificate(certificate: dict, founder_public_key, expected_name: str,
                      today: date | None = None) -> tuple[bool, str]:
    """Run the four checks from the Overview and say which one failed.

    Accept only if: founder signature verifies, group == our GROUP,
    name == the name we expect, and the certificate has not expired.
    """
    if not isinstance(certificate, dict) or any(
            not isinstance(certificate.get(f), str) for f in (*CERT_FIELDS, "sig")):
        return False, "malformed certificate"
    unsigned = {f: certificate[f] for f in CERT_FIELDS}
    if not verify(founder_public_key, unsigned, certificate["sig"]):
        return False, f"founder signature INVALID ({sig_short(certificate['sig'])})"
    if certificate["group"] != GROUP:
        return False, f"wrong group {certificate['group']} (expected {GROUP})"
    if certificate["name"] != expected_name:
        return False, f"wrong name {certificate['name']} (expected {expected_name})"
    try:
        expires = date.fromisoformat(certificate["expires"])
    except ValueError:
        return False, f"bad expiry date {certificate['expires']}"
    today = today or date.today()
    if today > expires:
        return False, f"expired on {expires} (today {today})"
    try:
        load_public_key_pem(certificate["public_key"])
    except ValueError:
        return False, "public key is not a P-256 key"
    return True, (f"certificate OK (group {certificate['group']}, name {certificate['name']}, "
                  f"expires {certificate['expires']}), founder signature OK")


def verify_certificate(certificate: dict, founder_public_key, expected_name: str) -> bool:
    return check_certificate(certificate, founder_public_key, expected_name)[0]
