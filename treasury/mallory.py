"""Attack harness.

A1 (mandatory): unsigned-handshake man-in-the-middle.
Mallory sits between a member and the server. She listens on MALLORY_PORT (6000);
the member connects to her instead of the server, and she connects to the real
server on SERVER_PORT (5050). She runs her OWN handshake with each side.

- With --weak unsigned-handshake on every program, nobody signs the handshake, so
  both sides accept Mallory's ephemeral key. She then holds two separate encrypted
  channels and can read everything in clear, including the member's login.
- She still cannot CHANGE a signed request: it is signed with the member's ECDSA
  key (which she does not have), so --tamper makes the server reject it.
- A7 (--attack A7, with --weak unsigned-ballots): she multiplies c2 of each ballot
  by g, so a "no" (g^0 h^r) becomes a "yes" (g^1 h^r) without decrypting anything.
  With signed ballots the server's signature check on (c1, c2) catches it.
- In the secure version the server signs ["hs-server", GROUP, name, X, Y]. Mallory
  cannot produce that signature, so the member rejects her handshake and the proxy
  never opens: the attack is stopped.

Mallory reads only PUBLIC files (certificates and founder.pub); never a private key.
"""
import argparse
import json
import socket
import threading

from .channel import (Connection, SecureChannel, derive_directional_keys, generate_p256_keypair,
                      parse_point, short_point)
from .config import (DATA_DIR, HOST, MALLORY_PORT, SERVER_PORT, SOCKET_TIMEOUT_SECONDS,
                     WEAKNESS_NAMES, validate_group)
from cryptography.hazmat.primitives.asymmetric import ec
from .framing import recv_frame, recv_json, send_frame, send_json
from .group import G, P, from_hex, short, to_hex
from .keys import CERT_FILE
from .logging_utils import get_logger


def public_cert(name: str) -> dict:
    """A certificate is public: Mallory may read it to impersonate a party."""
    return json.loads((DATA_DIR / name / CERT_FILE).read_text())


class Mallory:
    def __init__(self, weak: set, member_name: str, tamper: bool, log, replay_frame: bool = False,
                 a7: bool = False):
        self.weak = weak
        self.a7 = a7                     # A7: multiply c2 of every ballot by g
        self.member_name = member_name
        self.tamper = tamper
        self.replay_frame = replay_frame
        self.replayed_once = False
        self.log = log
        self.server_cert = public_cert("server")     # shown to the member (as "server")
        self.member_cert = public_cert(member_name)   # shown to the server (as the member)

    # ---------- the two half-handshakes Mallory runs ----------
    def handshake_with_member(self, sock) -> tuple[SecureChannel | None, str, str]:
        """Mallory pretends to be the server toward the connecting member."""
        msg = recv_json(sock)
        X = msg["X"]
        name = msg.get("cert", {}).get("name", self.member_name)
        self.log.info("member %s connected: X=%s, cert %s", name, short_point(X),
                      msg.get("cert", {}).get("name"))
        y, Y = generate_p256_keypair()
        reply = {"cert": self.server_cert, "Y": Y}
        if "unsigned-handshake" not in self.weak:
            reply["sig"] = "00"           # Mallory cannot sign as the server: bogus signature
            self.log.warning("secure mode: Mallory has no server key; sending a bogus signature")
        send_json(sock, reply)
        follow = recv_json(sock)          # member's 3rd message, or a closed socket on rejection
        if follow is None:
            self.log.warning("member %s rejected Mallory's handshake (secure version stops A1)", name)
            return None, name, X
        shared = y.exchange(ec.ECDH(), parse_point(X))
        k_ms, k_sm = derive_directional_keys(shared, name, X, Y)
        return SecureChannel(k_sm, k_ms), name, X     # Mallory decrypts member->server with k_ms

    def handshake_with_server(self, sock, name: str) -> SecureChannel | None:
        """Mallory pretends to be the member toward the real server."""
        x, X = generate_p256_keypair()
        send_json(sock, {"cert": self.member_cert, "X": X})
        msg = recv_json(sock)
        if not isinstance(msg, dict) or "Y" not in msg:
            self.log.warning("server rejected Mallory's handshake")
            return None
        Y = msg["Y"]
        reply = {} if "unsigned-handshake" in self.weak else {"sig": "00"}
        send_json(sock, reply)
        shared = x.exchange(ec.ECDH(), parse_point(Y))
        k_ms, k_sm = derive_directional_keys(shared, name, X, Y)
        self.log.info("Mallory<->server channel up: X=%s Y=%s", short_point(X), short_point(Y))
        return SecureChannel(k_ms, k_sm)              # Mallory sends member->server with k_ms

    # ---------- relay with full visibility ----------
    def relay(self, src_sock, src_chan, dst_sock, dst_chan, direction: str):
        try:
            while True:
                frame = recv_frame(src_sock)
                if frame is None:
                    break
                plaintext = src_chan.decrypt(frame)
                message = json.loads(plaintext)
                self.log.info("SAW %s: %s", direction, _clip(message))
                if direction == "member->server" and message.get("op") == "login-ni":
                    self.record_login(message)
                if self.a7 and direction == "member->server" and message.get("op") == "ballot":
                    old_c2 = from_hex(message["c2"])
                    new_c2 = (old_c2 * G) % P            # g^v h^r  ->  g^(v+1) h^r : "no" becomes "yes"
                    message["c2"] = to_hex(new_c2)
                    self.log.warning("A7 TAMPER: ballot from %s vote #%s: c2=%s -> c2*g=%s "
                                     "(a 'no' becomes 'yes'; signature left unchanged)",
                                     message.get("name"), message.get("vote_number"),
                                     short(old_c2), short(new_c2))
                    plaintext = json.dumps(message, separators=(",", ":")).encode()
                if self.tamper and direction == "member->server" and message.get("op") == "spend":
                    old = message["body"].get("amount")
                    message["body"] = {**message["body"], "amount": 999999}
                    self.log.warning("TAMPER: changing spend amount %s -> 999999 (signature unchanged)", old)
                    plaintext = json.dumps(message, separators=(",", ":")).encode()
                outgoing = dst_chan.encrypt(plaintext)
                send_frame(dst_sock, outgoing)
                if (self.replay_frame and direction == "member->server"
                        and not self.replayed_once):
                    self.replayed_once = True
                    self.log.warning("REPLAY-FRAME: resending the same encrypted frame (counter %d) "
                                     "to the server", int.from_bytes(outgoing[:12], "big"))
                    send_frame(dst_sock, outgoing)   # exact same bytes -> repeated nonce counter
        except Exception as exc:
            self.log.info("%s relay ended: %s", direction, exc)
        finally:
            try:
                dst_sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def handle(self, member_sock):
        with member_sock:
            member_chan, name, _X = self.handshake_with_member(member_sock)
            if member_chan is None:
                return
            server_sock = socket.create_connection((HOST, SERVER_PORT), timeout=SOCKET_TIMEOUT_SECONDS)
            with server_sock:
                server_chan = self.handshake_with_server(server_sock, name)
                if server_chan is None:
                    return
                self.log.info("MITM established: Mallory reads everything between %s and the server", name)
                t = threading.Thread(target=self.relay, args=(
                    server_sock, server_chan, member_sock, member_chan, "server->member"), daemon=True)
                t.start()
                self.relay(member_sock, member_chan, server_sock, server_chan, "member->server")
                t.join(2)

    # ---------- A4: record a non-interactive login and replay it later ----------
    def recorded_path(self):
        return DATA_DIR / "mallory" / f"recorded_login_{self.member_name}.json"

    def record_login(self, message: dict):
        path = self.recorded_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"R": message["R"], "z": message["z"]}))
        self.log.warning("RECORDED %s's non-interactive login (R=%s): saved for an A4 replay",
                         self.member_name, str(message["R"])[:8])

    def replay_login_a4(self):
        """A4: open a fresh connection as the member and replay the old (R, z).

        Needs --weak unsigned-handshake so Mallory can pass the handshake without the
        member's key. With --weak no-nonce on the server the old (R, z) still verifies
        (N is not in the hash); in the secure version it fails, and N is used only once.
        """
        path = self.recorded_path()
        if not path.exists():
            self.log.warning("no recorded login; first run A1 with the member logging in "
                             "non-interactively, to record (R, z)")
            return
        rec = json.loads(path.read_text())
        self.log.info("A4 replay as %s while %s is NOT running; using recorded R=%s",
                      self.member_name, self.member_name, str(rec["R"])[:8])
        try:
            sock = socket.create_connection((HOST, SERVER_PORT), timeout=SOCKET_TIMEOUT_SECONDS)
        except OSError as exc:
            self.log.warning("cannot reach the server: %s", exc)
            return
        with sock:
            chan = self.handshake_with_server(sock, self.member_name)
            if chan is None:
                self.log.warning("A4 stopped: the server rejected Mallory's handshake "
                                 "(needs --weak unsigned-handshake)")
                return
            conn = Connection(sock, chan, "server", self.log)
            conn.send({"op": "login-nonce"})
            reply = conn.recv()
            if not reply.get("ok"):
                self.log.info("A4 stopped at nonce step: %s", reply.get("error"))
                return
            self.log.warning("server sent a fresh N=%s; replaying the OLD (R, z) regardless",
                             str(reply.get("N"))[:8])
            conn.send({"op": "login-ni", "R": rec["R"], "z": rec["z"]})
            reply = conn.recv()
            if reply and reply.get("ok"):
                self.log.warning("A4 SUCCESS: logged in as %s with a REPLAYED login (%s)",
                                 self.member_name, reply.get("status"))
            else:
                self.log.info("A4 stopped: %s", (reply or {}).get("error"))

    def serve(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((HOST, MALLORY_PORT))
            listener.listen()
            listener.settimeout(1.0)
            self.log.info("A1 proxy listening on %s:%d -> server %s:%d%s", HOST, MALLORY_PORT,
                          HOST, SERVER_PORT, " (weak)" if self.weak else " (secure: should be stopped)")
            while True:
                try:
                    sock, addr = listener.accept()
                except socket.timeout:
                    continue
                sock.settimeout(SOCKET_TIMEOUT_SECONDS)
                self.handle(sock)


def _clip(message):
    def cut(v):
        if isinstance(v, str) and len(v) > 16:
            return v[:8] + "..."
        if isinstance(v, dict):
            return {k: cut(x) for k, x in v.items()}
        return v
    return json.dumps(cut(message), sort_keys=True)


def main():
    parser = argparse.ArgumentParser(description="Treasury attack harness")
    parser.add_argument("--attack", default="A1", choices=["A1", "A4", "A7"],
                        help="A1 = MITM proxy (also records logins); A4 = replay a recorded login; "
                             "A7 = MITM proxy that multiplies c2 of each ballot by g")
    parser.add_argument("--member", default="M1", help="the member Mallory sits in front of")
    parser.add_argument("--weak", action="append", default=[], choices=sorted(WEAKNESS_NAMES))
    parser.add_argument("--tamper", action="store_true",
                        help="try to change a spend amount (shows the signed request is rejected)")
    parser.add_argument("--replay-frame", action="store_true",
                        help="resend one captured encrypted frame (capture 6: server closes on repeated counter)")
    args = parser.parse_args()
    validate_group()
    log = get_logger("mallory")
    log.info("attack %s, member %s, weaknesses %s", args.attack, args.member, sorted(args.weak) or "none")
    mallory = Mallory(set(args.weak), args.member, args.tamper, log, args.replay_frame,
                      a7=(args.attack == "A7"))
    try:
        if args.attack == "A4":
            mallory.replay_login_a4()
        else:
            mallory.serve()
    except KeyboardInterrupt:
        log.info("mallory stopped")


if __name__ == "__main__":
    main()
