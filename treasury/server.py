"""Treasury server: secure channel, registration and login (Milestone 1)."""
import argparse
import json
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import login
from .requests import check_request
from .channel import ChannelError, HandshakeError, server_handshake
from .config import DATA_DIR, HOST, SERVER_PORT, SOCKET_TIMEOUT_SECONDS, WEAKNESS_NAMES, validate_group
from .framing import ProtocolError
from .group import G, P, from_hex, is_group_element, short, to_hex
from .keys import load_identity, load_public_key_pem, sig_short
from .logging_utils import get_logger


@dataclass
class Session:
    """State of one member connection."""
    member: str
    cert: dict
    logged_in: bool = False
    pending_R: int | None = None        # interactive login: R received, waiting for z
    pending_e: int | None = None
    pending_N: int | None = None        # non-interactive login: N sent, waiting for (R, z)
    close: bool = False                 # set to close the connection after the reply


@dataclass
class TreasuryServer:
    name: str
    weak: set
    log: object
    lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self):
        self.private_key, self.certificate, self.founder_pub = load_identity(self.name)
        self.folder = Path(DATA_DIR) / self.name
        self.registrations_file = self.folder / "registrations.json"
        self.registrations = {}          # name -> X_M (public values)
        if self.registrations_file.exists():
            self.registrations = {k: from_hex(v) for k, v in
                                  json.loads(self.registrations_file.read_text()).items()}
        self.used_nonces = set()         # every N is accepted only once
        self.ledger_file = self.folder / "ledger.json"
        self.ledger = json.loads(self.ledger_file.read_text()) if self.ledger_file.exists() else []

    # ---------- one member connection ----------
    def handle_connection(self, sock: socket.socket, address) -> None:
        peer = f"{address[0]}:{address[1]}"
        with sock:
            try:
                conn, member, cert = server_handshake(sock, self.private_key, self.certificate,
                                                      self.founder_pub, self.weak, self.log)
            except (HandshakeError, ProtocolError, OSError, ValueError) as exc:
                self.log.warning("handshake from %s REJECTED: %s; connection closed", peer, exc)
                return
            sock.settimeout(None)            # members may stay connected and idle
            session = Session(member, cert)
            try:
                while not session.close:
                    message = conn.recv()
                    if message is None:
                        self.log.info("%s disconnected", member)
                        return
                    conn.send(self.dispatch(session, message))
                self.log.info("closing connection with %s", member)
            except ChannelError as exc:
                self.log.warning("frame from %s REJECTED: %s; connection closed", member, exc)
            except (ProtocolError, OSError, ValueError) as exc:
                self.log.warning("connection with %s failed: %s; connection closed", member, exc)

    def dispatch(self, s: Session, message: dict) -> dict:
        op = message.get("op") if isinstance(message, dict) else None
        handler = {
            "register": self.op_register,
            "login-start": self.op_login_start,
            "login-finish": self.op_login_finish,
            "login-nonce": self.op_login_nonce,
            "login-ni": self.op_login_ni,
        }.get(op)
        if handler is None:                  # everything else is a signed request
            handler = self.op_request
        try:
            return handler(s, message)
        except (ValueError, TypeError, KeyError) as exc:
            self.log.warning("%s from %s: malformed message (%s), rejected", op, s.member, exc)
            return {"ok": False, "error": "malformed message"}

    # ---------- registration ----------
    def op_register(self, s: Session, msg: dict) -> dict:
        X_M = from_hex(msg["X_M"])
        if not is_group_element(X_M):
            self.log.warning("register %s: X_M=%s is not in the group, rejected", s.member, short(X_M))
            return {"ok": False, "error": "X_M not in the group"}
        with self.lock:
            first = self.registrations.get(s.member)
            if first is None:
                self.registrations[s.member] = X_M
                self.registrations_file.write_text(json.dumps(
                    {k: to_hex(v) for k, v in self.registrations.items()}, indent=2))
                self.log.info("register %s: X_M=%s stored (first registration)", s.member, short(X_M))
                return {"ok": True, "status": "registered"}
        if first == X_M:
            self.log.info("register %s: X_M=%s already registered", s.member, short(X_M))
            return {"ok": True, "status": "already registered"}
        self.log.warning("register %s: X_M=%s differs from first X_M=%s, rejected (keep the first)",
                         s.member, short(X_M), short(first))
        return {"ok": False, "error": "a different X_M is already registered for this name"}

    def registered(self, s: Session):
        X_M = self.registrations.get(s.member)
        if X_M is None:
            self.log.warning("login %s: no X_M registered, rejected", s.member)
        return X_M

    def login_failed(self, s: Session, what: str) -> dict:
        s.close = True
        return {"ok": False, "error": f"login failed: {what}"}

    # ---------- interactive login ----------
    def op_login_start(self, s: Session, msg: dict) -> dict:
        if self.registered(s) is None:
            return self.login_failed(s, "not registered")
        R = from_hex(msg["R"])
        if not is_group_element(R):
            self.log.warning("login %s: R=%s not in the group, rejected", s.member, short(R))
            return self.login_failed(s, "R not in the group")
        weak = "short-challenge" in self.weak
        e = login.new_challenge(weak_short=weak)
        s.pending_R, s.pending_e = R, e
        self.log.info("login %s (interactive): R=%s, challenge e=%s (%d bits%s)", s.member, short(R),
                      short(e), login.WEAK_CHALLENGE_BITS if weak else login.CHALLENGE_BITS,
                      ", WEAK short-challenge" if weak else "")
        return {"ok": True, "e": to_hex(e)}

    def op_login_finish(self, s: Session, msg: dict) -> dict:
        if s.pending_R is None:
            return self.login_failed(s, "no login-start before login-finish")
        X_M, R, e = self.registrations[s.member], s.pending_R, s.pending_e
        s.pending_R = s.pending_e = None                     # one z per challenge
        z = from_hex(msg["z"])
        return self.check_login(s, "interactive", R, e, z, X_M)

    # ---------- non-interactive login ----------
    def op_login_nonce(self, s: Session, msg: dict) -> dict:
        if self.registered(s) is None:
            return self.login_failed(s, "not registered")
        s.pending_N = login.new_login_nonce()
        self.log.info("login %s (non-interactive): sent fresh N=%s", s.member, short(s.pending_N))
        return {"ok": True, "N": to_hex(s.pending_N)}

    def op_login_ni(self, s: Session, msg: dict) -> dict:
        X_M = self.registered(s)
        if X_M is None:
            return self.login_failed(s, "not registered")
        N, s.pending_N = s.pending_N, None
        if N is None:
            return self.login_failed(s, "no N was sent on this connection")
        with self.lock:
            if N in self.used_nonces:
                self.log.warning("login %s: N=%s already used, rejected", s.member, short(N))
                return self.login_failed(s, "N already used")
            self.used_nonces.add(N)
        R, z = from_hex(msg["R"]), from_hex(msg["z"])
        if "no-nonce" in self.weak:
            e = login.ni_challenge(s.member, X_M, R, None)
            self.log.warning("login %s: WEAK no-nonce: e = H(login, name, X_M, R) WITHOUT N", s.member)
        else:
            e = login.ni_challenge(s.member, X_M, R, N)
        return self.check_login(s, "non-interactive", R, e, z, X_M)

    def check_login(self, s: Session, kind: str, R: int, e: int, z: int, X_M: int) -> dict:
        ok = login.verify_login(R, e, z, X_M)
        self.log.info("login %s (%s): R=%s e=%s z=%s  g^z=%s  R*X^e=%s  g^z = R*X^e: %s",
                      s.member, kind, short(R), short(e), short(z), short(pow(G, z, P)),
                      short(R * pow(X_M, e, P) % P), "OK" if ok else "FAILED, rejected")
        if not ok:
            return self.login_failed(s, "proof does not verify")
        s.logged_in = True
        self.log.info("login %s OK", s.member)
        return {"ok": True, "status": f"logged in ({kind})"}

    # ---------- signed requests and the ledger ----------
    def last_seq(self, member: str) -> int:
        return max((e["seq"] for e in self.ledger if e["member"] == member), default=0)

    def op_request(self, s: Session, msg: dict) -> dict:
        op, seq, body = msg.get("op"), msg.get("seq"), msg.get("body")
        what = f"request {s.member} seq {seq} {op} {json.dumps(body, sort_keys=True)}"
        if not s.logged_in:
            self.log.warning("%s: not logged in, rejected", what)
            return {"ok": False, "error": "log in first"}
        member_pub = load_public_key_pem(s.cert["public_key"])
        with self.lock:
            last = self.last_seq(s.member)
            ok, reason = check_request(member_pub, s.member, msg, last)
            sig = msg.get("sig") if isinstance(msg.get("sig"), str) else ""
            if not ok:
                self.log.warning("%s (%s, last seq %d): %s, rejected", what, sig_short(sig), last, reason)
                return {"ok": False, "error": reason}
            entry = {"member": s.member, "seq": seq, "op": op, "body": body, "sig": sig,
                     "time": time.strftime("%Y-%m-%d %H:%M:%S")}
            self.ledger.append(entry)
            self.ledger_file.write_text(json.dumps(self.ledger, indent=2))
        self.log.info("%s (%s): %s, added to ledger (entry %d)", what, sig_short(sig), reason,
                      len(self.ledger))
        return {"ok": True, "status": f"added to ledger as entry {len(self.ledger)}"}

    # ---------- accept loop ----------
    def serve(self, host: str, port: int) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((host, port))
            listener.listen()
            listener.settimeout(1.0)          # so Ctrl+C works on Windows
            self.log.info("listening on %s:%d%s", host, port,
                          f" with WEAK {sorted(self.weak)}" if self.weak else " (secure)")
            while True:
                try:
                    sock, address = listener.accept()
                except socket.timeout:
                    continue
                sock.settimeout(SOCKET_TIMEOUT_SECONDS)
                threading.Thread(target=self.handle_connection, args=(sock, address),
                                 daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury server")
    parser.add_argument("--name", default="server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES),
                        help="switch on a deliberate weakness (repeatable)")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    try:
        TreasuryServer(args.name, set(args.weak), log).serve(args.host, args.port)
    except KeyboardInterrupt:
        log.info("server stopped")


if __name__ == "__main__":
    main()
