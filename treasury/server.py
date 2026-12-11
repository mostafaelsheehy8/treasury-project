"""Treasury server: secure channel, registration and login (Milestone 1)."""
import argparse
import json
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import login, opening, sharing, voting
from .requests import check_request
from .channel import ChannelError, HandshakeError, server_handshake
from .config import (COMMITMENTS_FILE, DATA_DIR, GROUP, HOST, MEMBER_NAMES, SERVER_PORT,
                     SOCKET_TIMEOUT_SECONDS, VAULT_ENC_FILE, VAULT_META_FILE, WEAKNESS_NAMES,
                     validate_group)
from .framing import ProtocolError
from .group import G, P, from_hex, is_group_element, short, to_hex
from .keys import load_identity, load_public_key_pem, sig_short, verify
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
        self.complaints_file = self.folder / "complaints.json"    # kept apart from the ledger
        self.complaints = (json.loads(self.complaints_file.read_text())
                           if self.complaints_file.exists() else [])
        self.load_treasury()

    # ---------- Milestone 2: treasury key ----------
    def load_treasury(self) -> None:
        """Load the founder's uploaded commitments + encrypted vault, if present."""
        self.commit_signed = self.commitments = self.vault_c1 = self.vault_c2 = None
        self.vault_enc = self.vault_t = self.vault_n = None
        cp = self.folder / COMMITMENTS_FILE
        if cp.exists():
            self.commit_signed = json.loads(cp.read_text())
            self.commitments = [from_hex(c) for c in self.commit_signed["commitments"]]
            self.vault_t, self.vault_n = self.commit_signed["t"], self.commit_signed["n"]
        vp = self.folder / VAULT_META_FILE
        if vp.exists():
            v = json.loads(vp.read_text())
            self.vault_c1, self.vault_c2 = from_hex(v["c1"]), from_hex(v["c2"])
        ep = self.folder / VAULT_ENC_FILE
        if ep.exists():
            self.vault_enc = ep.read_bytes()
        self.opening_shares: dict[int, int] = {}   # accepted d_i, by member index
        self.opening_log: list[str] = []
        # Milestone 3: private vote
        # a signed "spend" request opens a vote with a fresh vote number (kept on disk,
        # so a number is never reused, even after a restart)
        self.vote_counter_file = self.folder / "vote_number.txt"
        self.vote_number = 0                            # the vote that is open now (0 = none)
        self.vote_request: dict | None = None           # the spending request being voted on
        self.ballots: dict[str, tuple[int, int]] = {}   # member name -> (c1, c2)
        self.tally_c1 = self.tally_c2 = None            # the aggregated ciphertext
        self.tally_count = 0                            # how many ballots were aggregated
        self.tally_ballots: list[tuple[int, int]] = []  # the ballots that went into (C1, C2)
        self.tally_shares: dict[int, int] = {}          # accepted D_i, by member index

    def member_names(self) -> tuple[str, ...]:
        """M1..Mn, with n from the founder's signed setup (the default names before any setup)."""
        if self.vault_n is None:
            return MEMBER_NAMES
        return tuple(f"M{i}" for i in range(1, self.vault_n + 1))

    # ---------- one member connection ----------
    def handle_connection(self, sock: socket.socket, address) -> None:
        peer = f"{address[0]}:{address[1]}"
        with sock:
            try:
                conn, member, cert = server_handshake(sock, self.private_key, self.certificate,
                                                      self.founder_pub, self.weak, self.log,
                                                      members=self.member_names())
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
            "vault-info": self.op_vault_info,
            "complaint": self.op_complaint,
            "dec-share": self.op_dec_share,
            "vote-info": self.op_vote_info,
            "ballot": self.op_ballot,
            "tally-info": self.op_tally_info,
            "tally-share": self.op_tally_share,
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
        """Last accepted seq; requests and complaints share one counter per member."""
        return max((e["seq"] for e in self.ledger + self.complaints if e["member"] == member), default=0)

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
        if op == "spend":                                # a signed spending request opens a vote
            with self.lock:
                last_number = int(self.vote_counter_file.read_text()) \
                    if self.vote_counter_file.exists() else 0
                self.vote_number = last_number + 1
                self.vote_counter_file.write_text(str(self.vote_number))
                self.vote_request = {"member": s.member, "body": body}
                self.ballots = {}
                self.tally_c1 = self.tally_c2 = None
                self.tally_count, self.tally_ballots, self.tally_shares = 0, [], {}
            self.log.info("vote #%d opened on %s's request %s", self.vote_number, s.member,
                          json.dumps(body, sort_keys=True))
        if op == "open":                                 # a signed request to open the vault
            with self.lock:
                self.opening_shares = {}
            self.log.info("vault opening started by %s (need %s shares)", s.member, self.vault_t)
        if op == "tally":                                # a signed request to count the vote
            with self.lock:
                items = sorted(self.ballots.items())
                self.tally_c1, self.tally_c2 = voting.aggregate_ballots([v for _, v in items])
                self.tally_count = len(items)
                self.tally_ballots = [v for _, v in items]       # the exact ballots in (C1, C2)
                self.tally_shares = {}
            self.log.info("tally started by %s: aggregated %d ballot(s) from %s -> C1=%s C2=%s "
                          "(need %s shares)", s.member, self.tally_count,
                          [n for n, _ in items], short(self.tally_c1), short(self.tally_c2),
                          self.vault_t)
        return {"ok": True, "status": f"added to ledger as entry {len(self.ledger)}"}

    # ---------- Milestone 2: share check and vault opening ----------
    def op_vault_info(self, s: Session, msg: dict) -> dict:
        """Give the member the signed commitments and the vault's c1, c2."""
        if not s.logged_in:
            return {"ok": False, "error": "log in first"}
        if self.commit_signed is None or self.vault_c1 is None:
            return {"ok": False, "error": "no vault set up yet (run the founder)"}
        return {"ok": True, "commitments": self.commit_signed, "c1": to_hex(self.vault_c1),
                "c2": to_hex(self.vault_c2)}

    def op_complaint(self, s: Session, msg: dict) -> dict:
        """Signed complaint from a member whose share check failed (A6); never enters the ledger."""
        seq, body = msg.get("seq"), msg.get("body")
        what = f"complaint from {s.member} seq {seq} {json.dumps(body, sort_keys=True)}"
        if not s.logged_in:
            self.log.warning("%s: not logged in, rejected", what)
            return {"ok": False, "error": "log in first"}
        member_pub = load_public_key_pem(s.cert["public_key"])
        sig = msg.get("sig") if isinstance(msg.get("sig"), str) else ""
        with self.lock:
            last = self.last_seq(s.member)
            ok, reason = check_request(member_pub, s.member, msg, last)
            if not ok:
                self.log.warning("%s (%s, last seq %d): %s, rejected", what, sig_short(sig), last, reason)
                return {"ok": False, "error": reason}
            self.complaints.append({"member": s.member, "seq": seq, "op": "complaint", "body": body,
                                    "sig": sig, "time": time.strftime("%Y-%m-%d %H:%M:%S")})
            self.complaints_file.write_text(json.dumps(self.complaints, indent=2))
        self.log.warning("%s (%s): %s, complaint recorded (not in ledger)", what, sig_short(sig), reason)
        return {"ok": True, "status": "complaint recorded"}

    def member_index(self, name: str) -> int:
        return int(name[1:])

    def op_dec_share(self, s: Session, msg: dict) -> dict:
        if not s.logged_in:
            return {"ok": False, "error": "log in first"}
        if self.commitments is None or self.vault_c1 is None:
            return {"ok": False, "error": "no vault set up yet"}
        i = self.member_index(s.member)
        d_i = from_hex(msg["d"])
        h_i = sharing.verification_key(i, self.commitments)
        proof = None
        if msg.get("proof") is not None:
            pr = msg["proof"]
            proof = {"T1": from_hex(pr["T1"]), "T2": from_hex(pr["T2"]), "z": from_hex(pr["z"])}

        if "no-proof" in self.weak:
            self.log.warning("dec share from %s: d=%s WEAK no-proof: NOT verifying the proof",
                             s.member, short(d_i))
            accepted, reason = True, "no proof checked (weak)"
        else:
            accepted, reason = opening.verify_decryption_share(d_i, proof, i, self.vault_c1, h_i)
            self.log.info("dec share from %s: d=%s %s", s.member, short(d_i), reason)
        if not accepted:
            return {"ok": False, "error": f"decryption share rejected: {reason}"}

        with self.lock:
            self.opening_shares[i] = d_i
            have, need = len(self.opening_shares), self.vault_t
            ready = have >= need and self.vault_enc is not None
            subset = dict(list(self.opening_shares.items())[:need]) if ready else None
        self.log.info("dec share from %s accepted (%d/%d)", s.member, have, need)
        if not ready:
            return {"ok": True, "status": f"share accepted ({have}/{need})"}
        return self.finish_opening(subset)

    def finish_opening(self, subset: dict[int, int]) -> dict:
        m = opening.combine_decryption_shares(subset, self.vault_c2)
        self.log.info("combining shares from members %s: recovered m=%s", sorted(subset), short(m))
        try:
            plaintext = opening.decrypt_vault(m, self.vault_enc)
        except InvalidTag:
            self.log.warning("vault did NOT open: AES-GCM failed (a share was wrong; "
                             "cannot tell which member cheated)")
            return {"ok": False, "error": "vault did not open (wrong combined key)"}
        out = self.folder / "vault_opened.txt"
        out.write_bytes(plaintext)
        preview = plaintext.decode(errors="replace").splitlines()[0] if plaintext else ""
        self.log.info("vault OPENED with members %s -> %s (\"%s...\")", sorted(subset), out, preview[:40])
        return {"ok": True, "status": "vault opened", "members": sorted(subset),
                "preview": preview[:80]}

    # ---------- Milestone 3: private vote ----------
    def op_vote_info(self, s: Session, msg: dict) -> dict:
        """The vote that is open now: its number and the spending request."""
        if not s.logged_in:
            return {"ok": False, "error": "log in first"}
        if not self.vote_number:
            return {"ok": False, "error": "no vote open (send a signed spend request first)"}
        return {"ok": True, "vote_number": self.vote_number, "request": self.vote_request}

    def op_ballot(self, s: Session, msg: dict) -> dict:
        """Store one encrypted, signed ballot per member (A7: skip the signature check)."""
        if not s.logged_in:
            return {"ok": False, "error": "log in first"}
        if self.commitments is None:
            return {"ok": False, "error": "no treasury key set up yet (run the founder)"}
        name = msg.get("name")
        vote_number = msg.get("vote_number")
        c1, c2 = from_hex(msg["c1"]), from_hex(msg["c2"])
        sig = msg.get("sig")
        if not self.vote_number or vote_number != self.vote_number:
            self.log.warning("ballot from %s for vote #%s, but the open vote is #%s, rejected",
                             name, vote_number, self.vote_number or "none")
            return {"ok": False, "error": "not the open vote"}
        if name != s.member:
            self.log.warning("ballot names %s but the session is %s, rejected", name, s.member)
            return {"ok": False, "error": "a member may only cast their own ballot"}
        if "unsigned-ballots" in self.weak:
            self.log.warning("ballot from %s vote #%s (c1=%s c2=%s): WEAK unsigned-ballots: "
                             "NOT checking a signature", name, vote_number, short(c1), short(c2))
        else:
            member_pub = load_public_key_pem(s.cert["public_key"])
            ok, reason = voting.verify_ballot(verify, member_pub, GROUP,
                                              name, vote_number, c1, c2, sig)
            self.log.info("ballot from %s vote #%s (c1=%s c2=%s, %s): %s", name, vote_number,
                          short(c1), short(c2), sig_short(sig or ""), reason)
            if not ok:
                self.log.warning("ballot from %s rejected: %s", name, reason)
                return {"ok": False, "error": reason}
        if "no-range-proof" in self.weak or "unsigned-ballots" in self.weak:
            # the OR proof hashes c2 too, so it would also catch A7; the unsigned-ballots
            # run turns it off so the plain protocol of the milestone is what gets attacked
            self.log.warning("ballot from %s: WEAK %s: NOT checking that v is 0 or 1", name,
                             "no-range-proof" if "no-range-proof" in self.weak else
                             "unsigned-ballots (no range proof either)")
        else:
            try:
                proof = {k: from_hex(v) for k, v in (msg.get("proof") or {}).items()}
            except ValueError:
                proof = None
            ok, reason = voting.verify_vote_proof(self.commitments[0], c1, c2, name,
                                                  vote_number, proof)
            self.log.info("ballot from %s: %s", name, reason)
            if not ok:
                self.log.warning("ballot from %s rejected: %s", name, reason)
                return {"ok": False, "error": reason}
        with self.lock:
            if name in self.ballots:
                self.log.warning("ballot from %s: a ballot is already recorded, rejected (one per member)",
                                 name)
                return {"ok": False, "error": "one ballot per member"}
            self.ballots[name] = (c1, c2)
            count = len(self.ballots)
        self.log.info("ballot from %s recorded (c1=%s c2=%s); %d ballot(s) so far",
                      name, short(c1), short(c2), count)
        return {"ok": True, "status": f"ballot recorded ({count} so far)"}

    def op_tally_info(self, s: Session, msg: dict) -> dict:
        """Give the aggregated ciphertext (C1, C2) so members can decrypt the total."""
        if not s.logged_in:
            return {"ok": False, "error": "log in first"}
        if self.tally_c1 is None:
            return {"ok": False, "error": "no tally started yet (send a signed 'tally' request)"}
        return {"ok": True, "C1": to_hex(self.tally_c1), "C2": to_hex(self.tally_c2),
                "count": self.tally_count,
                # the ballots themselves, so each member can recompute the product and
                # make sure it only ever decrypts the aggregate, never a single ballot
                "ballots": [[to_hex(c1), to_hex(c2)] for c1, c2 in self.tally_ballots]}

    def op_tally_share(self, s: Session, msg: dict) -> dict:
        """A verifiable decryption share of the aggregate C1 (same proof as the vault)."""
        if not s.logged_in:
            return {"ok": False, "error": "log in first"}
        if self.tally_c1 is None:
            return {"ok": False, "error": "no tally started yet"}
        i = self.member_index(s.member)
        d_i = from_hex(msg["d"])
        h_i = sharing.verification_key(i, self.commitments)
        proof = None
        if msg.get("proof") is not None:
            pr = msg["proof"]
            proof = {"T1": from_hex(pr["T1"]), "T2": from_hex(pr["T2"]), "z": from_hex(pr["z"])}
        if "no-proof" in self.weak:
            self.log.warning("tally share from %s: d=%s WEAK no-proof: NOT verifying", s.member, short(d_i))
            accepted, reason = True, "no proof checked (weak)"
        else:
            accepted, reason = opening.verify_decryption_share(d_i, proof, i, self.tally_c1, h_i)
            self.log.info("tally share from %s: d=%s %s", s.member, short(d_i), reason)
        if not accepted:
            return {"ok": False, "error": f"tally share rejected: {reason}"}
        with self.lock:
            self.tally_shares[i] = d_i
            have, need = len(self.tally_shares), self.vault_t
            ready = have >= need
            subset = dict(list(self.tally_shares.items())[:need]) if ready else None
        self.log.info("tally share from %s accepted (%d/%d)", s.member, have, need)
        if not ready:
            return {"ok": True, "status": f"tally share accepted ({have}/{need})"}
        return self.finish_tally(subset)

    def finish_tally(self, subset: dict[int, int]) -> dict:
        M = opening.combine_decryption_shares(subset, self.tally_c2)
        try:
            total = voting.tally_from_value(M, self.tally_count)
        except ValueError:
            self.log.warning("tally FAILED: g^{sum v} not in range (a ballot was not 0/1 or a share wrong)")
            return {"ok": False, "error": "tally did not decrypt"}
        no_votes = self.tally_count - total
        passed = total >= self.vault_t                   # passes with at least t YES votes
        out = self.folder / "tally_result.txt"
        out.write_text(f"ballots={self.tally_count} yes={total} no={no_votes}\n")
        self.log.info("tally DECRYPTED with members %s: %d ballot(s), YES=%d NO=%d -> %s (YES %s t=%d)",
                      sorted(subset), self.tally_count, total, no_votes,
                      "PASSED" if passed else "did not pass", ">=" if passed else "<", self.vault_t)
        return {"ok": True, "status": "tally decrypted", "members": sorted(subset),
                "ballots": self.tally_count, "yes": total, "no": no_votes}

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
