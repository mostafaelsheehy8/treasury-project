"""Treasury member: secure channel, registration and login (Milestone 1)."""
import argparse
import json
import socket
from pathlib import Path

from . import login, opening, sharing, voting
from .channel import ChannelError, HandshakeError, member_handshake
from .config import (GROUP, DATA_DIR, HOST, SERVER_PORT, SHARE_FILE, SOCKET_TIMEOUT_SECONDS,
                     WEAKNESS_NAMES, validate_group)
from .framing import ProtocolError
from .group import G, P, from_hex, short, to_hex
from .keys import load_identity, sig_short, sign, verify
from .logging_utils import get_logger
from .requests import sign_request

LOGIN_SECRET_FILE = "login_secret.secret"


class Member:
    def __init__(self, name: str, weak: set, log):
        self.name = name
        self.weak = weak
        self.log = log
        self.folder = Path(DATA_DIR) / name
        self.private_key, self.certificate, self.founder_pub = load_identity(name)
        self.conn = None
        self.last_request = None         # last signed request as signed (for the replay demo)

    # ---------- connection ----------
    def connect(self, host: str, port: int, cert_file: str | None = None) -> None:
        certificate = self.certificate
        if cert_file:                                   # e.g. a bad certificate for the demo
            path = Path(cert_file) if Path(cert_file).exists() else self.folder / cert_file
            certificate = json.loads(path.read_text())
            self.log.info("presenting certificate from %s", cert_file)
        sock = socket.create_connection((host, port), timeout=SOCKET_TIMEOUT_SECONDS)
        self.log.info("connected to %s:%d%s", host, port,
                      f" with WEAK {sorted(self.weak)}" if self.weak else " (secure)")
        self.conn = member_handshake(sock, self.name, self.private_key, certificate,
                                     self.founder_pub, self.weak, self.log)

    def call(self, message: dict) -> dict:
        self.conn.send(message)
        reply = self.conn.recv()
        if reply is None:
            raise ConnectionError("server closed the connection")
        return reply

    # ---------- registration: x_M stays in this member's own file ----------
    def login_secret(self) -> tuple[int, int]:
        path = self.folder / LOGIN_SECRET_FILE
        if path.exists():
            x_M = from_hex(path.read_text().strip())
        else:
            x_M, _ = login.register_login_secret()
            path.write_text(to_hex(x_M))
            self.log.info("created new login secret x_M (kept in %s, never sent)", path)
        return x_M, pow(G, x_M, P)

    def register(self) -> bool:
        _x_M, X_M = self.login_secret()
        reply = self.call({"op": "register", "X_M": to_hex(X_M)})
        self.log.info("register X_M=%s: %s", short(X_M), reply.get("status") or reply.get("error"))
        return reply.get("ok", False)

    # ---------- interactive login ----------
    def login_interactive(self) -> bool:
        x_M, _X_M = self.login_secret()
        k, R = login.login_commit()                     # fresh k for this login
        reply = self.call({"op": "login-start", "R": to_hex(R)})
        if not reply.get("ok"):
            self.log.warning("interactive login refused: %s", reply.get("error"))
            return False
        e = from_hex(reply["e"])
        z = login.login_response(k, e, x_M)
        del k
        reply = self.call({"op": "login-finish", "z": to_hex(z)})
        self.log.info("interactive login: R=%s e=%s z=%s -> %s", short(R), short(e), short(z),
                      reply.get("status") or reply.get("error"))
        return reply.get("ok", False)

    # ---------- non-interactive login ----------
    def login_noninteractive(self) -> bool:
        x_M, X_M = self.login_secret()
        reply = self.call({"op": "login-nonce"})
        if not reply.get("ok"):
            self.log.warning("non-interactive login refused: %s", reply.get("error"))
            return False
        N = from_hex(reply["N"])
        R, z, e = login.make_noninteractive_response(
            self.name, x_M, X_M, None if "no-nonce" in self.weak else N)
        reply = self.call({"op": "login-ni", "R": to_hex(R), "z": to_hex(z)})
        self.log.info("non-interactive login: N=%s R=%s e=H(login,%s,X_M,R%s)=%s z=%s -> %s",
                      short(N), short(R), self.name, "" if "no-nonce" in self.weak else ",N",
                      short(e), short(z), reply.get("status") or reply.get("error"))
        return reply.get("ok", False)

    # ---------- signed requests ----------
    def next_seq(self) -> int:
        """Strictly increasing seq, remembered in this member's own folder."""
        path = self.folder / "request_seq.txt"
        seq = int(path.read_text()) + 1 if path.exists() else 1
        path.write_text(str(seq))
        return seq

    def send_request(self, op: str, body: dict, tamper: bool = False) -> bool:
        request = sign_request(self.private_key, GROUP, self.name, self.next_seq(), op, body)
        self.last_request = dict(request)
        if tamper:                       # demo: change ONE character after signing
            amount = str(request["body"].get("amount", "0"))
            changed = amount[:-1] + ("9" if amount[-1] != "9" else "8")
            request["body"] = {**request["body"], "amount": int(changed)}
            self.log.warning("TAMPER demo: signed amount %s, sending amount %s with the same signature",
                             amount, changed)
        reply = self.call(request)
        self.log.info("request seq %d %s %s (%s): %s", request["seq"], op,
                      json.dumps(request["body"], sort_keys=True), sig_short(request["sig"]),
                      reply.get("status") or "REJECTED: " + str(reply.get("error")))
        return reply.get("ok", False)

    def replay_last(self) -> bool:
        if self.last_request is None:
            self.log.warning("nothing to replay yet")
            return False
        request = self.last_request
        self.log.warning("REPLAY demo: resending seq %d unchanged", request["seq"])
        reply = self.call(request)
        self.log.info("replayed request seq %d: %s", request["seq"],
                      reply.get("status") or "REJECTED: " + str(reply.get("error")))
        return reply.get("ok", False)

    # ---------- Milestone 2: share check and vault opening ----------
    def index(self) -> int:
        return int(self.name[1:])

    def load_share(self) -> int:
        path = self.folder / SHARE_FILE
        if not path.exists():
            raise SystemExit(f"{self.name}: no share file; run the founder setup first")
        return from_hex(path.read_text().strip())

    def get_vault_info(self):
        """Fetch the signed commitments + c1, c2 from the server; verify founder's signature."""
        reply = self.call({"op": "vault-info"})
        if not reply.get("ok"):
            raise SystemExit(f"vault-info refused: {reply.get('error')}")
        cs = reply["commitments"]
        body = {"commitments": cs["commitments"], "t": cs["t"], "n": cs["n"]}
        if not verify(self.founder_pub, body, cs["sig"]):
            raise SystemExit("founder signature on commitments INVALID")
        commitments = [from_hex(c) for c in cs["commitments"]]
        return commitments, cs["t"], from_hex(reply["c1"]), from_hex(reply["c2"])

    def check_share(self, commitments) -> bool:
        """Verify g^{s_i} = h_i; send a signed complaint and refuse if it fails (unless skipping)."""
        i, s_i = self.index(), self.load_share()
        ok = sharing.verify_share(s_i, i, commitments)
        h_i = sharing.verification_key(i, commitments)
        self.log.info("share check: g^s_%d vs h_%d=%s -> %s", i, i, short(h_i),
                      "OK" if ok else "FAILED")
        if not ok and "no-share-check" not in self.weak:
            accepted = self.send_request(
                "complaint", {"reason": f"share of {self.name} does not match commitments"})
            self.log.warning("share does not match commitments: signed complaint %s, refusing to take part",
                             "accepted by server" if accepted else "NOT accepted by server")
        return ok

    def open_vault(self) -> bool:
        """Signed request to open the vault."""
        return self.send_request("open", {"vault": "treasury"})

    def send_dec_share(self, cheat: bool = False) -> bool:
        commitments, t, c1, c2 = self.get_vault_info()
        if not self.check_share(commitments) and "no-share-check" not in self.weak:
            return False
        i, s_i = self.index(), self.load_share()
        h_i = sharing.verification_key(i, commitments)
        d_i, proof = opening.make_decryption_share(
            s_i, i, c1, h_i, weak_no_proof=("no-proof" in self.weak), cheat=cheat)
        msg = {"op": "dec-share", "d": to_hex(d_i)}
        if proof is not None:
            msg["proof"] = {k: to_hex(v) for k, v in proof.items()}
        if cheat:
            self.log.warning("CHEAT: sending d_%d * g instead of d_%d (attack A5)", i, i)
        reply = self.call(msg)
        self.log.info("dec share d=%s%s -> %s", short(d_i),
                      " (no proof, WEAK)" if proof is None else "",
                      reply.get("status") or "REJECTED: " + str(reply.get("error")))
        return reply.get("ok", False)

    # ---------- Milestone 3: private vote ----------
    def next_ballot_seq(self) -> int:
        path = self.folder / "ballot_seq.txt"
        seq = int(path.read_text()) + 1 if path.exists() else 1
        path.write_text(str(seq))
        return seq

    def treasury_public_key(self) -> int:
        """h = C_0, the treasury key the vote is encrypted under."""
        commitments, *_ = self.get_vault_info()
        return commitments[0]

    def cast_vote(self, vote_str: str, bad_value: int | None = None) -> bool:
        """Encrypt a yes/no ballot under h, prove v is 0 or 1 (OR proof), sign it, send it.

        bad_value: dishonest demo, encrypt g^bad_value (e.g. 3) instead of 0/1.
        Its range proof cannot verify, so only a --weak no-range-proof server takes it."""
        h = self.treasury_public_key()
        v = (1 if vote_str == "yes" else 0) if bad_value is None else bad_value
        number = self.next_ballot_seq()
        c1, c2, proof = voting.encrypt_vote_with_proof(v, h, self.name, number)
        if bad_value is not None:
            self.log.warning("DISHONEST: encrypting v=%d (not 0/1); the range proof will not hold", v)
        transcript = voting.ballot_transcript(GROUP, self.name, number, c1, c2)
        msg = {"op": "ballot", "name": self.name, "vote_number": number,
               "c1": to_hex(c1), "c2": to_hex(c2),
               "proof": {k: to_hex(x) for k, x in proof.items()}}
        if "unsigned-ballots" not in self.weak:
            msg["sig"] = sign(self.private_key, transcript)
        reply = self.call(msg)
        label = vote_str if bad_value is None else f"v={bad_value}"
        self.log.info("ballot %s (c1=%s c2=%s, OR proof)%s -> %s", label, short(c1), short(c2),
                      "" if "sig" in msg else " (UNSIGNED, weak)",
                      reply.get("status") or "REJECTED: " + str(reply.get("error")))
        return reply.get("ok", False)

    def stuff_vote(self, vote_str: str, as_name: str) -> bool:
        """A7 attack: cast a ballot in another member's name, with no valid signature."""
        h = self.treasury_public_key()
        v = 1 if vote_str == "yes" else 0
        # the attacker knows r, so it can make a valid range proof for any name;
        # only the member's signature stops this
        c1, c2, proof = voting.encrypt_vote_with_proof(v, h, as_name, 1)
        self.log.warning("A7: stuffing a %s ballot labelled as %s (no valid signature)",
                         vote_str, as_name)
        reply = self.call({"op": "ballot", "name": as_name, "vote_number": 1,
                           "c1": to_hex(c1), "c2": to_hex(c2),
                           "proof": {k: to_hex(x) for k, x in proof.items()}})
        self.log.info("stuffed ballot as %s -> %s", as_name,
                      reply.get("status") or "REJECTED: " + str(reply.get("error")))
        return reply.get("ok", False)

    def start_tally(self) -> bool:
        """Signed request that tells the server to aggregate the ballots."""
        return self.send_request("tally", {"vote": "spending"})

    def send_tally_share(self) -> bool:
        """Verifiable decryption share of the aggregated ballot (same proof as the vault)."""
        reply = self.call({"op": "tally-info"})
        if not reply.get("ok"):
            self.log.warning("tally-info refused: %s", reply.get("error"))
            return False
        C1 = from_hex(reply["C1"])
        # Only ever decrypt the PRODUCT of all ballots: recompute it ourselves, so a
        # dishonest server cannot pass off one member's c1 as "the aggregate".
        ballots = [(from_hex(a), from_hex(b)) for a, b in reply.get("ballots", [])]
        if len(ballots) < 2 or voting.aggregate_ballots(ballots)[0] != C1:
            self.log.warning("tally-info: C1 is not the product of >= 2 ballots; "
                             "refusing to decrypt (could expose a single vote)")
            return False
        commitments, *_ = self.get_vault_info()
        i, s_i = self.index(), self.load_share()
        h_i = sharing.verification_key(i, commitments)
        d_i, proof = opening.make_decryption_share(
            s_i, i, C1, h_i, weak_no_proof=("no-proof" in self.weak))
        msg = {"op": "tally-share", "d": to_hex(d_i)}
        if proof is not None:
            msg["proof"] = {k: to_hex(v) for k, v in proof.items()}
        reply = self.call(msg)
        if reply.get("yes") is not None:
            self.log.info("tally share d=%s -> RESULT: %d ballot(s), YES=%d NO=%d",
                          short(d_i), reply["ballots"], reply["yes"], reply["no"])
        else:
            self.log.info("tally share d=%s -> %s", short(d_i),
                          reply.get("status") or "REJECTED: " + str(reply.get("error")))
        return reply.get("ok", False)

    def shell(self) -> None:
        """Type commands live (useful for new inputs from the examiner)."""
        print("commands: spend <amount> <reason>   tamper <amount> <reason>   "
              "request <op> <json body>   replay   login   login-ni\n"
              "          open   share   cheat-share   vote <yes|no>   tally   tally-share   quit")
        while True:
            try:
                line = input(f"{self.name}> ").strip().lstrip("﻿")   # PowerShell pipes add a BOM
            except EOFError:
                return
            cmd, _, rest = line.partition(" ")
            try:
                if cmd in ("spend", "tamper"):
                    amount, _, reason = rest.partition(" ")
                    self.send_request("spend", {"amount": int(amount), "reason": reason or "-"},
                                      tamper=(cmd == "tamper"))
                elif cmd == "request":
                    op, _, body = rest.partition(" ")
                    self.send_request(op, json.loads(body or "{}"))
                elif cmd == "replay":
                    self.replay_last()
                elif cmd == "login":
                    self.login_interactive()
                elif cmd == "login-ni":
                    self.login_noninteractive()
                elif cmd == "open":
                    self.open_vault()
                elif cmd == "share":
                    self.send_dec_share(cheat=False)
                elif cmd == "cheat-share":
                    self.send_dec_share(cheat=True)
                elif cmd == "vote":
                    self.cast_vote("yes" if rest.strip().lower() in ("yes", "y", "1") else "no")
                elif cmd == "stuff":
                    v, _, who = rest.partition(" ")
                    self.stuff_vote("yes" if v.strip().lower() in ("yes", "y", "1") else "no",
                                    who.strip() or "M1")
                elif cmd == "tally":
                    self.start_tally()
                elif cmd == "tally-share":
                    self.send_tally_share()
                elif cmd in ("quit", "exit"):
                    return
                elif cmd:
                    print("unknown command")
            except (ValueError, json.JSONDecodeError) as exc:
                print(f"bad input: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury member")
    parser.add_argument("--name", default="M1")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT,
                        help="5050 = server, 6000 = through Mallory's proxy")
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES),
                        help="switch on a deliberate weakness (repeatable)")
    parser.add_argument("--cert", help="present another certificate file (bad-certificate demo)")
    parser.add_argument("--login", choices=["interactive", "noninteractive", "both"], default="both")
    parser.add_argument("--spend", nargs=2, action="append", default=[], metavar=("AMOUNT", "REASON"),
                        help="send a signed spend request after login (repeatable)")
    parser.add_argument("--tamper", action="store_true",
                        help="demo: change one character of each spend request after signing")
    parser.add_argument("--replay", action="store_true", help="demo: resend the last signed request")
    parser.add_argument("--open", action="store_true", help="M2: send a signed request to open the vault")
    parser.add_argument("--share", action="store_true", help="M2: send this member's decryption share")
    parser.add_argument("--cheat", action="store_true", help="M2/A5: send d_i * g instead of d_i")
    parser.add_argument("--check-share", action="store_true", help="M2: only verify the share, no opening")
    parser.add_argument("--vote", choices=["yes", "no"], help="M3: cast a signed yes/no ballot")
    parser.add_argument("--bad-vote", type=int, metavar="V",
                        help="M3 bonus demo: dishonestly encrypt v=V (e.g. 3); rejected by the range proof")
    parser.add_argument("--stuff-vote", choices=["yes", "no"],
                        help="M3/A7: cast a ballot in another member's name (use with --stuff-as)")
    parser.add_argument("--stuff-as", help="M3/A7: the member name to stuff the ballot as")
    parser.add_argument("--tally", action="store_true", help="M3: signed request to aggregate the ballots")
    parser.add_argument("--tally-share", action="store_true", help="M3: send this member's tally decryption share")
    parser.add_argument("--shell", action="store_true", help="stay connected and type commands")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    member = Member(args.name, set(args.weak), log)
    try:
        member.connect(args.host, args.port, args.cert)
        with member.conn.sock:
            if not member.register():
                return
            if args.login in ("interactive", "both") and not member.login_interactive():
                return
            if args.login in ("noninteractive", "both") and not member.login_noninteractive():
                return
            for amount, reason in args.spend:
                member.send_request("spend", {"amount": int(amount), "reason": reason},
                                    tamper=args.tamper)
            if args.replay:
                member.replay_last()
            if args.check_share:
                commitments, *_ = member.get_vault_info()
                member.check_share(commitments)
            if args.open:
                member.open_vault()
            if args.share:
                member.send_dec_share(cheat=args.cheat)
            if args.vote:
                member.cast_vote(args.vote)
            if args.bad_vote is not None:
                member.cast_vote("yes", bad_value=args.bad_vote)
            if args.stuff_vote:
                member.stuff_vote(args.stuff_vote, args.stuff_as or "M1")
            if args.tally:
                member.start_tally()
            if args.tally_share:
                member.send_tally_share()
            if args.shell:
                member.shell()
    except HandshakeError as exc:
        log.warning("handshake REJECTED: %s; connection closed", exc)
    except (ChannelError, ProtocolError, OSError) as exc:
        log.warning("connection failed: %s", exc)


if __name__ == "__main__":
    main()
