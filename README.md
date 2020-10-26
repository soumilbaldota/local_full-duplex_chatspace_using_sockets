# local_full-duplex_chatspace_using_sockets

A full-duplex terminal chat built with Python sockets. Now supports **IPv6 and IPv4** (dual-stack) so you can connect directly to anyone with a public IPv6 address, plus **end-to-end encryption (E2EE)**.

## Install

```bash
pip install -r requirements.txt
```

## Usage

Start the server (listens on `::` dual-stack for both IPv6 and IPv4):

```bash
python3 SERVER.py
```

Connect from the client using an IPv6 address (local or public) or an IPv4 address:

```bash
# IPv6 loopback test
python3 CLIENT.py ::1

# Public IPv6 peer
python3 CLIENT.py 2001:db8::42

# IPv4 peer
python3 CLIENT.py 192.168.0.109
```

Type `/quit` or `/exit` to close the chat.

## How E2EE Works

- Both peers generate a fresh **X25519** keypair on connect (ephemeral Diffie-Hellman).
- They exchange public keys, derive a 256-bit session key with **HKDF-SHA256**, and print a short **safety fingerprint**.
- Compare the fingerprint out-of-band (phone call, etc.) to verify there is no man-in-the-middle.
- Every message is encrypted with **AES-256-GCM** using a fresh random 12-byte nonce and framed with a 4-byte length header.
