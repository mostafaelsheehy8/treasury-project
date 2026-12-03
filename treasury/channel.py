"""Milestone 1 secure channel: signed ephemeral ECDH handshake + AES-256-GCM frames.

Handshake (plaintext JSON frames, visible in Wireshark):
  1. member -> server : {"cert": member cert, "X": X}
  2. server -> member : {"cert": server cert, "Y": Y, "sig": sig_server(["hs-server", GROUP, name, X, Y])}
  3. member -> server : {"sig": sig_member(["hs-member", GROUP, name, X, Y])}
X = xP, Y = yP are hex of the uncompressed P-256 point (04 || x || y).

Session keys: HKDF-SHA256(ECDH(x, Y)), no salt,
  info = "ICS505|" + GROUP + "|channel|" + SHA-256(canonical(["hs", GROUP, name, X, Y]))
  64 bytes -> first 32 = member->server key, last 32 = server->member key.

Encrypted frame (raw bytes inside the 4-byte length frame):
  12-byte big-endian counter nonce || AES-256-GCM ciphertext+tag
"""
import json

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .certificates import check_certificate
from .config import GROUP, MEMBER_NAMES
from .encoding import canonical_json, sha256
from .framing import ProtocolError, recv_frame, recv_json, send_frame, send_json
from .keys import load_public_key_pem, sig_short, sign, verify

NONCE_BYTES = 12


class HandshakeError(Exception):
    pass


class ChannelError(Exception):
    pass


# ---------- ephemeral keys and points ----------

def generate_p256_keypair():
    """Fresh ephemeral P-256 key pair for ONE connection: (secret, public point hex)."""
    secret = ec.generate_private_key(ec.SECP256R1())
    return secret, point_hex(secret.public_key())


def point_hex(public_key) -> str:
    """Hex of the uncompressed point 04 || x || y (65 bytes)."""
    from cryptography.hazmat.primitives import serialization
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint).hex()


def parse_point(hex_str) -> ec.EllipticCurvePublicKey:
    """Accept only a valid uncompressed point that lies on P-256."""
    try:
        data = bytes.fromhex(hex_str)
        if len(data) != 65 or data[0] != 4:
            raise ValueError
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    except (ValueError, TypeError):
        raise HandshakeError(f"invalid P-256 point {str(hex_str)[:10]}")


def short_point(hex_str: str) -> str:
    """First 8 hex digits of the x coordinate (skip the 04 prefix) for logs."""
    return hex_str[2:10]


# ---------- transcripts and key derivation ----------

def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def signed_transcript(role: str, member_name: str, X_hex: str, Y_hex: str) -> list:
    """role is "hs-server" or "hs-member"."""
    return [role, GROUP, member_name, X_hex, Y_hex]


def derive_directional_keys(shared_secret: bytes, member_name: str,
                            X_hex: str, Y_hex: str) -> tuple[bytes, bytes]:
    """HKDF-SHA256 -> (member->server key, server->member key), 32 bytes each."""
    info = (f"ICS505|{GROUP}|channel|".encode()
            + sha256(canonical_json(build_handshake_transcript(member_name, X_hex, Y_hex))))
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=info).derive(shared_secret)
    return okm[:32], okm[32:]


# ---------- encrypted frames ----------

class SecureChannel:
    """AES-256-GCM frames with a strict counter per direction.

    Frame = 12-byte big-endian counter nonce || ciphertext+tag. The counter
    starts at 0 in each direction; the receiver closes the connection if the
    counter is not exactly the next expected value or decryption fails.
    """
    encrypted = True

    def __init__(self, send_key: bytes, receive_key: bytes):
        self.send_aead = AESGCM(send_key)
        self.receive_aead = AESGCM(receive_key)
        self.send_counter = 0
        self.receive_counter = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = self.send_counter.to_bytes(NONCE_BYTES, "big")
        self.send_counter += 1
        return nonce + self.send_aead.encrypt(nonce, plaintext, None)

    def decrypt(self, frame: bytes) -> bytes:
        if len(frame) < NONCE_BYTES + 16:
            raise ChannelError("frame too short")
        counter = int.from_bytes(frame[:NONCE_BYTES], "big")
        if counter != self.receive_counter:
            raise ChannelError(f"nonce counter {counter}, expected {self.receive_counter} "
                               "(replayed or skipped frame)")
        try:
            plaintext = self.receive_aead.decrypt(frame[:NONCE_BYTES], frame[NONCE_BYTES:], None)
        except InvalidTag:
            raise ChannelError(f"frame {counter}: AES-GCM tag INVALID (frame was changed)")
        self.receive_counter += 1
        return plaintext


class PlainChannel:
    """--weak no-encryption: same framing, payload in clear (capture 1_plain only)."""
    encrypted = False

    def __init__(self):
        self.send_counter = 0
        self.receive_counter = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        self.send_counter += 1
        return plaintext

    def decrypt(self, frame: bytes) -> bytes:
        self.receive_counter += 1
        return frame


class Connection:
    """A socket plus its channel: send/receive JSON objects after the handshake."""

    def __init__(self, sock, channel, peer: str, log):
        self.sock = sock
        self.channel = channel
        self.peer = peer
        self.log = log

    def send(self, message: dict) -> None:
        counter = self.channel.send_counter
        send_frame(self.sock, self.channel.encrypt(canonical_json(message)))
        self.log.info("sent frame %d to %s: %s%s", counter, self.peer, describe(message),
                      "" if self.channel.encrypted else " (NOT encrypted)")

    def recv(self) -> dict | None:
        frame = recv_frame(self.sock)
        if frame is None:
            return None
        counter = self.channel.receive_counter
        message = json.loads(self.channel.decrypt(frame))
        self.log.info("received frame %d from %s: %s", counter, self.peer, describe(message))
        return message


def describe(message: dict) -> str:
    """Short one-line view of a message for logs (long hex values cut to 8 digits)."""
    def cut(v):
        if isinstance(v, str) and len(v) > 16:
            return v[:8] + "..."
        if isinstance(v, dict):
            return {k: cut(x) for k, x in v.items()}
        return v
    return json.dumps(cut(message), sort_keys=True)


def make_channel(shared: bytes, member_name: str, X: str, Y: str, is_member: bool, weak: set):
    if "no-encryption" in weak:
        return PlainChannel()
    k_ms, k_sm = derive_directional_keys(shared, member_name, X, Y)
    return SecureChannel(k_ms, k_sm) if is_member else SecureChannel(k_sm, k_ms)


# ---------- the two sides of the handshake ----------

def member_handshake(sock, name: str, private_key, certificate: dict, founder_pub,
                     weak: set, log, peer: str = "server") -> Connection:
    unsigned = "unsigned-handshake" in weak
    x, X = generate_p256_keypair()                          # fresh for this connection
    send_json(sock, {"cert": certificate, "X": X})
    log.info("handshake 1/3 sent: cert %s, X=%s", certificate.get("name"), short_point(X))

    msg = recv_json(sock)
    if not isinstance(msg, dict):
        raise HandshakeError("server closed the connection during the handshake")
    ok, reason = check_certificate(msg.get("cert"), founder_pub, "server")
    if not ok:
        raise HandshakeError(f"server {reason}")
    Y = msg.get("Y")
    Y_key = parse_point(Y)
    if unsigned:
        log.warning("handshake 2/3 from server: %s, Y=%s; WEAK unsigned-handshake: "
                    "server signature NOT checked", reason, short_point(Y))
    else:
        server_pub = load_public_key_pem(msg["cert"]["public_key"])
        sig = msg.get("sig")
        if not isinstance(sig, str):
            raise HandshakeError("server signature MISSING")
        if not verify(server_pub, signed_transcript("hs-server", name, X, Y), sig):
            raise HandshakeError(f"server signature INVALID ({sig_short(sig)}) on "
                                 f"X={short_point(X)} Y={short_point(Y)}")
        log.info("handshake 2/3 from server: %s, Y=%s, signature OK (%s)",
                 reason, short_point(Y), sig_short(sig))

    reply = {} if unsigned else {"sig": sign(private_key, signed_transcript("hs-member", name, X, Y))}
    send_json(sock, reply)
    log.info("handshake 3/3 sent: %s", "no signature (WEAK)" if unsigned else
             f"member signature {sig_short(reply['sig'])}")

    shared = x.exchange(ec.ECDH(), Y_key)
    del x                                                   # erase the ephemeral secret
    channel = make_channel(shared, name, X, Y, is_member=True, weak=weak)
    log.info("session keys derived (HKDF, X=%s Y=%s); channel %s", short_point(X), short_point(Y),
             "AES-256-GCM" if channel.encrypted else "NOT ENCRYPTED (weak no-encryption)")
    return Connection(sock, channel, peer, log)


def server_handshake(sock, private_key, certificate: dict, founder_pub, weak: set, log,
                     members=MEMBER_NAMES) -> tuple[Connection, str, dict]:
    unsigned = "unsigned-handshake" in weak
    msg = recv_json(sock)
    if not isinstance(msg, dict):
        raise HandshakeError("member closed the connection during the handshake")
    cert = msg.get("cert")
    name = cert.get("name") if isinstance(cert, dict) else None
    expected = name if name in members else "one of " + ",".join(members)
    ok, reason = check_certificate(cert, founder_pub, expected)
    if not ok:
        raise HandshakeError(f"member {reason}")
    X = msg.get("X")
    X_key = parse_point(X)
    log.info("handshake 1/3 from %s: %s, X=%s", name, reason, short_point(X))

    y, Y = generate_p256_keypair()                          # fresh for this connection
    reply = {"cert": certificate, "Y": Y}
    if not unsigned:
        reply["sig"] = sign(private_key, signed_transcript("hs-server", name, X, Y))
    send_json(sock, reply)
    log.info("handshake 2/3 sent to %s: Y=%s, %s", name, short_point(Y),
             "no signature (WEAK unsigned-handshake)" if unsigned else
             f"server signature {sig_short(reply['sig'])}")

    msg = recv_json(sock)
    if not isinstance(msg, dict):
        raise HandshakeError(f"{name} closed the connection during the handshake")
    if unsigned:
        log.warning("handshake 3/3 from %s: WEAK unsigned-handshake: member signature NOT checked", name)
    else:
        member_pub = load_public_key_pem(cert["public_key"])
        sig = msg.get("sig")
        if not isinstance(sig, str):
            raise HandshakeError(f"{name} signature MISSING")
        if not verify(member_pub, signed_transcript("hs-member", name, X, Y), sig):
            raise HandshakeError(f"{name} signature INVALID ({sig_short(sig)}) on "
                                 f"X={short_point(X)} Y={short_point(Y)}")
        log.info("handshake 3/3 from %s: signature OK (%s)", name, sig_short(sig))

    shared = y.exchange(ec.ECDH(), X_key)
    del y                                                   # erase the ephemeral secret
    channel = make_channel(shared, name, X, Y, is_member=False, weak=weak)
    log.info("session keys derived for %s (X=%s Y=%s); channel %s", name, short_point(X),
             short_point(Y), "AES-256-GCM" if channel.encrypted else "NOT ENCRYPTED (weak no-encryption)")
    return Connection(sock, channel, name, log), name, cert


__all__ = ["HandshakeError", "ChannelError", "ProtocolError", "SecureChannel", "PlainChannel",
           "Connection", "member_handshake", "server_handshake", "derive_directional_keys",
           "generate_p256_keypair", "parse_point", "point_hex"]
