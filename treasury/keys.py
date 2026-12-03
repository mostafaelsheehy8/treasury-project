"""P-256 key files and ECDSA signing on canonical JSON.

Every program keeps its own private key in its own folder:
    runtime/data/<name>/private_key.pem   (secret, only this program reads it)
    runtime/data/<name>/public_key.pem    (public, the founder reads it to certify)
"""
import argparse
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .config import DATA_DIR, validate_group
from .encoding import canonical_json, sha256
from .logging_utils import get_logger

PRIVATE_KEY_FILE = "private_key.pem"
PUBLIC_KEY_FILE = "public_key.pem"
CERT_FILE = "certificate.json"
FOUNDER_PUB_FILE = "founder.pub"


def program_dir(name: str) -> Path:
    path = Path(DATA_DIR) / name
    path.mkdir(parents=True, exist_ok=True)
    return path


# ---------- key generation and PEM files ----------

def generate_private_key() -> ec.EllipticCurvePrivateKey:
    """New P-256 key. The cryptography package draws it from the OS CSPRNG."""
    return ec.generate_private_key(ec.SECP256R1())


def public_key_pem(key) -> str:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def load_public_key_pem(pem: str) -> ec.EllipticCurvePublicKey:
    key = serialization.load_pem_public_key(pem.encode())
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("not a P-256 public key")
    return key


def save_private_key(key, path: Path) -> None:
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def fingerprint(public_pem: str) -> str:
    """First 8 hex digits of SHA-256(PEM): enough to follow a key in the logs."""
    return sha256(public_pem.encode()).hex()[:8]


# ---------- ECDSA on canonical JSON ----------

def sign(private_key, value) -> str:
    """ECDSA-SHA256 signature on canonical_json(value), as hex of the DER encoding."""
    return private_key.sign(canonical_json(value), ec.ECDSA(hashes.SHA256())).hex()


def sig_short(sig_hex: str) -> str:
    """'r=xxxxxxxx' for logs (the DER header is the same in every signature)."""
    try:
        r, _ = decode_dss_signature(bytes.fromhex(sig_hex))
        return "r=" + format(r, "064x")[:8]
    except ValueError:
        return "r=?"


def verify(public_key, value, sig_hex: str) -> bool:
    try:
        public_key.verify(bytes.fromhex(sig_hex), canonical_json(value),
                          ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def load_identity(name: str):
    """This program's own files: (private key, certificate dict, founder public key)."""
    import json
    folder = Path(DATA_DIR) / name
    missing = [f for f in (PRIVATE_KEY_FILE, CERT_FILE, FOUNDER_PUB_FILE) if not (folder / f).exists()]
    if missing:
        raise SystemExit(f"{name}: missing {', '.join(missing)} in {folder}; run keys + founder setup first")
    private_key = load_private_key(folder / PRIVATE_KEY_FILE)
    certificate = json.loads((folder / CERT_FILE).read_text())
    founder_pub = load_public_key_pem((folder / FOUNDER_PUB_FILE).read_text())
    return private_key, certificate, founder_pub


# ---------- keygen command: each program creates its own key ----------

def main() -> None:
    parser = argparse.ArgumentParser(description="Create this program's own P-256 key pair")
    parser.add_argument("--name", required=True, help="server, M1, M2, ...")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    folder = program_dir(args.name)
    key = generate_private_key()
    save_private_key(key, folder / PRIVATE_KEY_FILE)
    pem = public_key_pem(key)
    (folder / PUBLIC_KEY_FILE).write_text(pem)
    log.info("created own P-256 key pair: public key %s written, private key kept in %s",
             fingerprint(pem), folder / PRIVATE_KEY_FILE)


if __name__ == "__main__":
    main()
