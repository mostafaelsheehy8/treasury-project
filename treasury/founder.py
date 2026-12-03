"""Founder setup: founder key pair and founder-signed certificates (Milestone 1).

Milestone 2 (shares, commitments, vault) is added here later.

The founder never touches another program's private key. Each program first
runs `python -m treasury.keys --name <name>`; the founder then reads only the
public key, signs a certificate and hands back certificate.json + founder.pub.
"""
import argparse
import json
import shutil
from pathlib import Path

from .certificates import create_certificate
from .config import CERT_EXPIRES, DATA_DIR, validate_group
from .keys import (CERT_FILE, FOUNDER_PUB_FILE, PRIVATE_KEY_FILE, PUBLIC_KEY_FILE,
                   fingerprint, generate_private_key, load_private_key, program_dir,
                   public_key_pem, save_private_key, sig_short)
from .logging_utils import get_logger

FOUNDER_NAME = "founder"
OTHER_GROUP = "10000000-20000000-30000000"


def member_names(n: int) -> list[str]:
    return [f"M{i}" for i in range(1, n + 1)]


def founder_key(log):
    folder = program_dir(FOUNDER_NAME)
    key_path = folder / PRIVATE_KEY_FILE
    if key_path.exists():
        key = load_private_key(key_path)
        log.info("loaded existing founder key %s", fingerprint(public_key_pem(key)))
    else:
        key = generate_private_key()
        save_private_key(key, key_path)
        log.info("created founder P-256 key pair %s", fingerprint(public_key_pem(key)))
    pub_path = folder / FOUNDER_PUB_FILE
    pub_path.write_text(public_key_pem(key))
    return key, pub_path


def write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True))


def issue_certificates(key, pub_path: Path, names: list[str], expires: str, log) -> None:
    missing = [n for n in names if not (Path(DATA_DIR) / n / PUBLIC_KEY_FILE).exists()]
    if missing:
        raise SystemExit("no public key yet for: " + ", ".join(missing) +
                         "\nrun first, once per program:  python -m treasury.keys --name <name>")
    for name in names:
        folder = program_dir(name)
        pem = (folder / PUBLIC_KEY_FILE).read_text()
        cert = create_certificate(key, name, pem, expires)
        write_json(folder / CERT_FILE, cert.to_dict())
        shutil.copyfile(pub_path, folder / FOUNDER_PUB_FILE)
        log.info("certificate for %-6s key %s expires %s: signed (%s); handed over with founder.pub",
                 name, fingerprint(pem), expires, sig_short(cert.sig))


def issue_bad_certificates(key, expires: str, log, holder: str = "M1") -> None:
    """Three certificates that must be refused, for the 'Show live' list.

    All carry the holder's real public key, so the holder can present them.
    """
    folder = program_dir(holder)
    pem = (folder / PUBLIC_KEY_FILE).read_text()
    fake_founder = generate_private_key()          # not the real founder
    bad = {
        "bad_cert_wrong_signer.json": create_certificate(fake_founder, holder, pem, expires),
        "bad_cert_other_group.json": create_certificate(key, holder, pem, expires, group=OTHER_GROUP),
        "bad_cert_wrong_name.json": create_certificate(key, "M9", pem, expires),
    }
    for filename, cert in bad.items():
        write_json(folder / filename, cert.to_dict())
        log.info("test certificate %s for %s written (must be refused)", filename, holder)


def main():
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=3)
    parser.add_argument("--n", type=int, default=5)
    parser.add_argument("--expires", default=CERT_EXPIRES, help="certificate expiry, YYYY-MM-DD")
    parser.add_argument("--bad-certs", action="store_true",
                        help="also write three certificates that must be refused (for the demo)")
    args = parser.parse_args()
    validate_group()
    log = get_logger(FOUNDER_NAME)
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)

    key, pub_path = founder_key(log)
    issue_certificates(key, pub_path, ["server", *member_names(args.n)], args.expires, log)
    if args.bad_certs:
        issue_bad_certificates(key, args.expires, log)
    log.info("TODO (Milestone 2): member shares, commitments and encrypted vault")


if __name__ == "__main__":
    main()
