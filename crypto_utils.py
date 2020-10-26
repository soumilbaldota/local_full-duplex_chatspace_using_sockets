"""End-to-end encryption helpers using X25519 + HKDF-SHA256 + AES-256-GCM."""

import hashlib
import os
import struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_SIZE = 12


def send_frame(sock, payload: bytes) -> None:
    """Send a length-prefixed binary frame."""
    header = struct.pack("!I", len(payload))
    sock.sendall(header + payload)


def recv_exact(sock, n: int) -> bytes:
    """Receive exactly n bytes or raise ConnectionError."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed by peer.")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock) -> bytes:
    """Receive a length-prefixed binary frame."""
    header = recv_exact(sock, 4)
    (length,) = struct.unpack("!I", header)
    if length > 10 * 1024 * 1024:
        raise ValueError(f"Frame too large: {length} bytes")
    return recv_exact(sock, length)


def perform_handshake(sock):
    """
    Perform an ephemeral X25519 Diffie-Hellman key exchange.

    Returns:
        (aesgcm, fingerprint_str)
    """
    priv = X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    send_frame(sock, pub_bytes)
    peer_bytes = recv_frame(sock)
    if len(peer_bytes) != 32:
        raise ValueError("Invalid peer public key length.")

    peer_pub = X25519PublicKey.from_public_bytes(peer_bytes)
    shared_secret = priv.exchange(peer_pub)

    # Derive a 256-bit session key bound to both public keys
    ordered = sorted([pub_bytes, peer_bytes])
    salt = hashlib.sha256(b"".join(ordered)).digest()
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"full-duplex-e2ee-chat-v1",
    ).derive(shared_secret)

    # Short human-readable fingerprint (compare out-of-band to detect MITM)
    digest = hashlib.sha256(b"fp:" + b"".join(ordered)).hexdigest().upper()
    fingerprint = " ".join(digest[i : i + 4] for i in range(0, 16, 4))

    return AESGCM(session_key), fingerprint


def send_encrypted(sock, aesgcm: AESGCM, text: str) -> None:
    """Encrypt UTF-8 text with AES-256-GCM and send as a framed packet."""
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = aesgcm.encrypt(nonce, text.encode("utf-8"), None)
    send_frame(sock, nonce + ciphertext)


def recv_encrypted(sock, aesgcm: AESGCM) -> str:
    """Receive a framed AES-256-GCM packet and decrypt to UTF-8 text."""
    packet = recv_frame(sock)
    if len(packet) <= NONCE_SIZE:
        raise ValueError("Encrypted packet too short.")
    nonce, ciphertext = packet[:NONCE_SIZE], packet[NONCE_SIZE:]
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")
