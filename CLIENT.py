import argparse
import socket
import threading
from crypto_utils import perform_handshake, recv_encrypted, send_encrypted


def connect_peer(host: str, port: int) -> socket.socket:
    """Resolve and connect using IPv6 or IPv4 automatically."""
    last_err = None
    for family, socktype, proto, _, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        try:
            s = socket.socket(family, socktype, proto)
            s.connect(sockaddr)
            return s
        except OSError as exc:
            last_err = exc
    raise last_err or OSError(f"Could not connect to {host}:{port}")


def recv_loop(conn: socket.socket, aesgcm, stop_event: threading.Event) -> None:
    try:
        while not stop_event.is_set():
            msg = recv_encrypted(conn, aesgcm)
            print(f"\n[peer] {msg}\n>>> ", end="", flush=True)
    except (ConnectionError, OSError, ValueError):
        print("\n[system] Peer disconnected.")
        stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(description="Full-duplex IPv6/IPv4 E2EE chat client")
    parser.add_argument("host", help="Server IPv6 or IPv4 address (e.g. ::1, 2001:db8::1, or 192.168.0.109)")
    parser.add_argument("--port", type=int, default=5747, help="Server port (default: 5747)")
    args = parser.parse_args()

    conn = connect_peer(args.host, args.port)
    peer = conn.getpeername()
    print(f"[system] Connected to {peer[0]}:{peer[1]}")

    aesgcm, fingerprint = perform_handshake(conn)
    print(f"[e2ee] Session encrypted (X25519 + AES-256-GCM)")
    print(f"[e2ee] Verify fingerprint with peer: {fingerprint}")

    stop_event = threading.Event()
    t = threading.Thread(target=recv_loop, args=(conn, aesgcm, stop_event), daemon=True)
    t.start()

    try:
        while not stop_event.is_set():
            msg = input(">>> ")
            if msg.lower() in {"/quit", "/exit"}:
                break
            send_encrypted(conn, aesgcm, msg)
    except (EOFError, KeyboardInterrupt, BrokenPipeError, OSError):
        pass
    finally:
        stop_event.set()
        conn.close()
        print("[system] Closed.")


if __name__ == "__main__":
    main()
