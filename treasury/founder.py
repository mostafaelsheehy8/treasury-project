"""Founder setup: certificates (M1) and the treasury key + vault (M2).

The founder runs once. It signs certificates, then splits a random vault key
3-of-5 (Shamir), writes each member's share into that member's own folder,
uploads signed commitments and the encrypted vault to the server, and erases
s, the polynomial, u and r. After this the secret s exists nowhere.
"""
import argparse
import json
import shutil
from pathlib import Path

from . import opening, sharing
from .certificates import create_certificate
from .config import (CERT_EXPIRES, COMMITMENTS_FILE, DATA_DIR, GROUP, SHARE_FILE,
                     VAULT_ENC_FILE, VAULT_META_FILE, validate_group)
from .encoding import canonical_json
from .group import G, P, Q, short, to_hex
from .keys import (CERT_FILE, FOUNDER_PUB_FILE, PRIVATE_KEY_FILE, PUBLIC_KEY_FILE,
                   fingerprint, generate_private_key, load_private_key, program_dir,
                   public_key_pem, save_private_key, sig_short, sign)
from .logging_utils import get_logger
import secrets

FOUNDER_NAME = "founder"
SERVER_NAME = "server"
OTHER_GROUP = "10000000-20000000-30000000"
DEFAULT_VAULT_TEXT = f"TREASURY of club {GROUP}\nBalance: 1000 gold coins\nSecret note: any 3 members opened this vault together."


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


# ---------- Milestone 1: certificates ----------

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
    folder = program_dir(holder)
    pem = (folder / PUBLIC_KEY_FILE).read_text()
    fake_founder = generate_private_key()
    bad = {
        "bad_cert_wrong_signer.json": create_certificate(fake_founder, holder, pem, expires),
        "bad_cert_other_group.json": create_certificate(key, holder, pem, expires, group=OTHER_GROUP),
        "bad_cert_wrong_name.json": create_certificate(key, "M9", pem, expires),
    }
    for filename, cert in bad.items():
        write_json(folder / filename, cert.to_dict())
        log.info("test certificate %s for %s written (must be refused)", filename, holder)


# ---------- Milestone 2: shares, commitments, vault ----------

def setup_treasury(key, t: int, n: int, log, weak_no_share_check: bool = False,
                   vault_text: str | None = None) -> None:
    s = secrets.randbelow(Q - 1) + 1                          # the vault secret
    coefficients, shares = sharing.make_shares(s, t, n)
    commitments = sharing.commitments_for(coefficients)
    h = commitments[0]                                        # vault public key g^s
    log.info("treasury: secret s chosen, f(x) degree %d; commitments C0=%s C1=%s ...",
             t - 1, short(commitments[0]), short(commitments[1]) if t > 1 else "-")

    # hand each member its own share (a file only for that member)
    for i in range(1, n + 1):
        value = shares[i - 1]
        if weak_no_share_check and i == 4:
            value = (value + 1) % Q                           # A6: wrong share for M4
            log.warning("WEAK no-share-check: giving M4 a WRONG share (A6)")
        (program_dir(f"M{i}") / SHARE_FILE).write_text(to_hex(value))
        log.info("share s_%d handed to M%d (g^s_i check value %s)", i, i,
                 short(sharing.verification_key(i, commitments)))

    # upload signed commitments to the server (it gives them to every member)
    commit_hex = [to_hex(c) for c in commitments]
    body = {"commitments": commit_hex, "t": t, "n": n}
    signed = {**body, "sig": sign(key, body)}
    write_json(program_dir(SERVER_NAME) / COMMITMENTS_FILE, signed)
    log.info("commitments uploaded to server: signed (%s), t=%d n=%d", sig_short(signed["sig"]), t, n)

    # the vault: m = g^u, c1 = g^r, c2 = m * h^r; encrypt the file under a key from m
    u = secrets.randbelow(Q - 1) + 1
    m = pow(G, u, P)
    r = secrets.randbelow(Q - 1) + 1
    c1 = pow(G, r, P)
    c2 = (m * pow(h, r, P)) % P
    plaintext = (vault_text if vault_text is not None else DEFAULT_VAULT_TEXT).encode()
    (program_dir(SERVER_NAME) / VAULT_ENC_FILE).write_bytes(opening.encrypt_vault(m, plaintext))
    write_json(program_dir(SERVER_NAME) / VAULT_META_FILE, {"c1": to_hex(c1), "c2": to_hex(c2)})
    log.info("vault uploaded to server: c1=%s c2=%s, file encrypted under key from m=%s",
             short(c1), short(c2), short(m))

    del s, coefficients, u, r, m                              # erase the founder's secrets
    log.info("erased s, polynomial, u, r: the secret now exists nowhere")


def main():
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=3)
    parser.add_argument("--n", type=int, default=5)
    parser.add_argument("--expires", default=CERT_EXPIRES, help="certificate expiry, YYYY-MM-DD")
    parser.add_argument("--bad-certs", action="store_true",
                        help="also write three certificates that must be refused (demo)")
    parser.add_argument("--weak", action="append", default=[],
                        help="no-share-check: give M4 a wrong share (attack A6)")
    parser.add_argument("--vault-file", help="encrypt this file as the vault (default: a sample note)")
    args = parser.parse_args()
    validate_group()
    log = get_logger(FOUNDER_NAME)
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for threshold t=%d, n=%d", args.t, args.n)

    key, pub_path = founder_key(log)
    issue_certificates(key, pub_path, [SERVER_NAME, *member_names(args.n)], args.expires, log)
    if args.bad_certs:
        issue_bad_certificates(key, args.expires, log)

    vault_text = Path(args.vault_file).read_text() if args.vault_file else None
    setup_treasury(key, args.t, args.n, log,
                   weak_no_share_check=("no-share-check" in args.weak), vault_text=vault_text)
    log.info("setup complete: certificates, shares, commitments and encrypted vault are ready")


if __name__ == "__main__":
    main()
