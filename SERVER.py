import argparse
import socket
import threading
from crypto_utils import perform_handshake, recv_encrypted, send_encrypted


def create_server_socket(host: str | None, port: int) -> socket.socket:
    """Create a dual-stack IPv6/IPv4 listener when possible."""
    if host:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)
        family, socktype, proto, _, sockaddr = infos[0]
        s = socket.socket(family, socktype, proto)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(sockaddr)
        return s

    # Default: dual-stack IPv6 (::) accepting both IPv6 and IPv4 clients
    if socket.has_ipv6:
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            s.bind(("::", port))
            return s
        except OSError:
            pass

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    return s


def recv_loop(conn: socket.socket, aesgcm, stop_event: threading.Event) -> None:
    try:
        while not stop_event.is_set():
            msg = recv_encrypted(conn, aesgcm)
            print(f"\n[peer] {msg}\n>>> ", end="", flush=True)
    except (ConnectionError, OSError, ValueError):
        print("\n[system] Peer disconnected.")
        stop_event.set()


def main() -> None:
    parser = argparse.ArgumentParser(description="Full-duplex IPv6/IPv4 E2EE chat server")
    parser.add_argument("host", nargs="?", default=None, help="Optional bind address (default: :: dual-stack)")
    parser.add_argument("--port", type=int, default=5747, help="Port to listen on (default: 5747)")
    args = parser.parse_args()

    srv = create_server_socket(args.host, args.port)
    srv.listen(1)
    bound_addr = srv.getsockname()
    print(f"[system] Listening on {bound_addr[0]} port {bound_addr[1]} (IPv6/IPv4)...")

    conn, addr = srv.accept()
    print(f"[system] Connected by {addr[0]}:{addr[1]}")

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
        srv.close()
        print("[system] Closed.")


if __name__ == "__main__":
    main()
