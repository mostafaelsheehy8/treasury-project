"""Treasury member: secure channel, registration and login (Milestone 1)."""
import argparse
import json
import socket
from pathlib import Path

from . import login
from .channel import ChannelError, HandshakeError, member_handshake
from .config import GROUP, DATA_DIR, HOST, SERVER_PORT, SOCKET_TIMEOUT_SECONDS, WEAKNESS_NAMES, validate_group
from .framing import ProtocolError
from .group import G, P, from_hex, short, to_hex
from .keys import load_identity, sig_short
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

    def shell(self) -> None:
        """Type commands live (useful for new inputs from the examiner)."""
        print("commands: spend <amount> <reason>   tamper <amount> <reason>   "
              "request <op> <json body>   replay   login   login-ni   quit")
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
            if args.shell:
                member.shell()
    except HandshakeError as exc:
        log.warning("handshake REJECTED: %s; connection closed", exc)
    except (ChannelError, ProtocolError, OSError) as exc:
        log.warning("connection failed: %s", exc)


if __name__ == "__main__":
    main()
