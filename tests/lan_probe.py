"""Probe one LAN leg. Use only on isolated test devices with a known peer.
Run 'serve ADDRESS' on a test device and 'check ADDRESS EXPECTED_SOURCE' on the remote client.
"""
import argparse
import ipaddress
import os
import socket
import subprocess
import threading

PORT = 9001
UDP = bytes(range(256)) * 16
TCP = bytes(range(256)) * 512


def private(text):
    addr = ipaddress.IPv4Address(text)
    if not addr.is_private or addr.is_unspecified or addr.is_multicast:
        raise argparse.ArgumentTypeError("use a private test device address")
    return str(addr)


def read_exact(s, size):
    data = bytearray()
    while len(data) < size:
        part = s.recv(size - len(data))
        if not part:
            raise RuntimeError("unexpected end of TCP stream")
        data.extend(part)
    return bytes(data)


def serve(addr, kind):
    with socket.socket(type=kind) as s:
        s.bind((addr, PORT))
        if kind == socket.SOCK_STREAM:
            s.listen()
        print("Ready", addr, kind.name, flush=True)
        while True:
            if kind == socket.SOCK_DGRAM:
                data, src = s.recvfrom(65535)
                if data == UDP:
                    s.sendto(data + src[0].encode(), src)
            else:
                conn, src = s.accept()
                with conn:
                    conn.settimeout(10)
                    try:
                        if read_exact(conn, len(TCP)) == TCP:
                            conn.sendall(TCP + src[0].encode())
                    except (OSError, RuntimeError) as e:
                        print(e, flush=True)


def check(addr, source):
    opt = ["-n", "2", "-w", "3000", "-l"] if os.name == "nt" else ["-c", "2", "-W", "3", "-s"]
    r = subprocess.run(["ping", *opt, "4096", addr], capture_output=True, timeout=10)
    if r.returncode or b"ttl=" not in r.stdout.lower():
        raise RuntimeError(f"ICMP failed {r.stdout!r}")
    print("ICMP 4096 OK", addr, flush=True)
    for kind, data in [(socket.SOCK_STREAM, TCP), (socket.SOCK_DGRAM, UDP)]:
        with socket.socket(type=kind) as s:
            s.settimeout(10)
            s.connect((addr, PORT))
            s.sendall(data)
            expected = data + source.encode()
            reply = read_exact(s, len(expected)) if kind == socket.SOCK_STREAM else s.recv(65535)
            if reply != expected:
                raise RuntimeError(f"unexpected response {kind.name} ({len(reply)} bytes)")
            print("TCP" if kind == socket.SOCK_STREAM else "UDP", len(data), "OK", addr, "source", source, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("serve").add_argument("address", type=private)
    probe = sub.add_parser("check")
    probe.add_argument("address", type=private)
    probe.add_argument("source", type=private)
    args = parser.parse_args()
    if args.action == "serve":
        threading.Thread(target=serve, args=(args.address, socket.SOCK_DGRAM), daemon=True).start()
        serve(args.address, socket.SOCK_STREAM)
    else:
        check(args.address, args.source)

