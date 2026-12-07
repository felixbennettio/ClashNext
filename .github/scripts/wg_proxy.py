#!/usr/bin/env python3
"""Exercise the real CLI against the kernel peer in the CI network namespace."""
import json
import pathlib
import select
import selectors
import socket
import struct
import subprocess
import sys
import threading

SERVER = "10.90.0.1"
CONNECTION_TIMEOUT = 8


def read_exact(stream, count):
    data = bytearray()
    while len(data) < count:
        chunk = stream.recv(count - len(data))
        if not chunk:
            raise AssertionError("SOCKS5 response ended early")
        data.extend(chunk)
    return bytes(data)


def socks_stream(address):
    stream = socket.create_connection(address, timeout=CONNECTION_TIMEOUT)
    stream.sendall(b"\x05\x01\x00")
    if read_exact(stream, 2) != b"\x05\x00":
        stream.close()
        raise AssertionError("SOCKS5 no-auth greeting failed")
    return stream


def endpoint(host, port):
    return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)


def reply(stream):
    version, status, reserved, family = read_exact(stream, 4)
    assert (version, reserved, family) == (5, 0, 1)
    host = socket.inet_ntoa(read_exact(stream, 4))
    (port,) = struct.unpack("!H", read_exact(stream, 2))
    return status, (host, port)


def verify(binary, fixtures, *, target_host=SERVER, awg=None, expect_rejection=False):
    profile = fixtures / "proxy.json"
    with socket.socket() as tcp_server, socket.socket(type=socket.SOCK_DGRAM) as udp_server:
        tcp_server.bind((target_host, 0))
        tcp_server.listen(1)
        tcp_server.settimeout(CONNECTION_TIMEOUT)
        udp_server.bind((target_host, 0))
        udp_server.settimeout(CONNECTION_TIMEOUT)
        tcp_port = tcp_server.getsockname()[1]
        udp_port = udp_server.getsockname()[1]
        profile.write_text(json.dumps({
            "proxies": [{
                "name": "wg",
                "type": "wireguard",
                "server": "127.0.0.1",
                "port": 51820,
                "private-key": (fixtures / "client.key").read_text().strip(),
                "public-key": (fixtures / "server.pub").read_text().strip(),
                "ip": "10.90.0.2/32",
                "allowed-ips": [f"{target_host}/32"],
                "udp": True,
                **({"amnezia-wg-option": awg} if awg else {}),
            }],
            "rules": [f"IP-CIDR,{target_host}/32,wg,no-resolve", "MATCH,REJECT"],
        }))
        with subprocess.Popen(
            [binary, "proxy", "serve", "--sandbox-loopback", "--profile", str(profile), "--listen", "127.0.0.1:0"],
            stdout=subprocess.PIPE,
            text=True,
        ) as process:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    assert selector.select(CONNECTION_TIMEOUT), "CLI did not report readiness"
                    listen = json.loads(process.stdout.readline())["listening"]
                host, port = listen.rsplit(":", 1)
                proxy = (host, int(port))
                with socks_stream(proxy) as blocked:
                    blocked.sendall(b"\x05\x01\x00" + endpoint("10.90.0.3", tcp_port))
                    assert reply(blocked)[0] == 2

                if expect_rejection:
                    with socks_stream(proxy) as control, socket.socket(type=socket.SOCK_DGRAM) as client:
                        control.sendall(b"\x05\x03\x00" + endpoint("0.0.0.0", 0))
                        status, relay = reply(control)
                        assert status == 0 and relay[0] == "127.0.0.1"
                        client.sendto(bytes(3) + endpoint(target_host, udp_port) + b"wrong header", relay)
                        assert not select.select([udp_server, client], [], [], 3)[0]
                    return

                def tcp_echo():
                    conn, address = tcp_server.accept()
                    with conn:
                        assert address[0] == "10.90.0.2"
                        conn.settimeout(CONNECTION_TIMEOUT)
                        assert read_exact(conn, 4) == b"ping"
                        conn.sendall(b"pong")

                worker = threading.Thread(target=tcp_echo, daemon=True)
                worker.start()
                with socks_stream(proxy) as client:
                    client.sendall(b"\x05\x01\x00" + endpoint(target_host, tcp_port))
                    assert reply(client)[0] == 0
                    client.sendall(b"ping")
                    assert read_exact(client, 4) == b"pong"
                worker.join(CONNECTION_TIMEOUT)
                assert not worker.is_alive()

                with socks_stream(proxy) as control, socket.socket(type=socket.SOCK_DGRAM) as client:
                    control.sendall(b"\x05\x03\x00" + endpoint("0.0.0.0", 0))
                    status, relay = reply(control)
                    assert status == 0 and relay[0] == "127.0.0.1"
                    client.settimeout(CONNECTION_TIMEOUT)
                    client.connect(relay)
                    prefix = b"\x00\x00\x00" + endpoint(target_host, udp_port)
                    client.send(prefix + b"ping")
                    request, address = udp_server.recvfrom(64)
                    assert request == b"ping" and address[0] == "10.90.0.2"
                    udp_server.sendto(b"pong", address)
                    assert client.recv(64) == prefix + b"pong"
            finally:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    peer = "AmneziaWG v0.2.19" if awg else "WireGuard kernel"
    print(f"cn proxy serve routed TCP and UDP through the {peer} peer", flush=True)


if __name__ == "__main__":
    verify(sys.argv[1], pathlib.Path(sys.argv[2]))
