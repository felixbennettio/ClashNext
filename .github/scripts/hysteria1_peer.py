"""Exercise native Hysteria 1 TCP and UDP against the pinned v1.3.5 peer."""

from contextlib import contextmanager, ExitStack
import base64
import hashlib
import json
import os
import runpy
import select
import socket
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

# Juicity loads the shared VMess fixture helpers and adds UDP port reservation.
helpers = runpy.run_path(str(Path(__file__).resolve().with_name("juicity_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
TIMEOUT = helpers["TIMEOUT"]
bind_peer_udp = helpers["bind_peer_udp"]
cn_port = helpers["cn_port"]
exercise_tcp = helpers["exercise_tcp"]
run = helpers["run"]
read_exact = helpers["read_exact"]
socks_request = helpers["socks_request"]
target = helpers["target"]

VERSION = "1.3.5"
SNI = "localhost"
PASSWORD = "hysteria1-peer-fixture"
RELEASES = {
    "linux": (
        "hysteria-linux-amd64", 21725184,
        "41dc8bc3fff6fc1f031666eb294f10b481b80b66229d7c6aca88398d0fba839d",
    ),
    "win32": (
        "hysteria-windows-amd64.exe", 20175872,
        "1001bd4a83f6addac166bfdfc3e777f3b751bb397e11b5d8f1d6ec1c2dd44023",
    ),
}


def fetch_hysteria(directory):
    name, size, digest = RELEASES[sys.platform]
    url = f"https://github.com/HyNetworks/hysteria/releases/download/v{VERSION}/{name}"
    with urllib.request.urlopen(url, timeout=30) as response:
        executable = response.read(size + 1)
    if len(executable) != size or hashlib.sha256(executable).hexdigest() != digest:
        raise ValueError(f"unexpected length or SHA-256 for {name}")
    binary = directory / name
    binary.write_bytes(executable)
    binary.chmod(0o700)
    return binary


def issue_certificates(directory):
    issue = helpers["issue_certificates"]
    # Use the localhost SAN in this fixture's private runpy namespace.
    issue.__globals__["SNI"] = SNI
    ca, cert, key = issue(directory)
    return ca.rename(directory / "fixture_root.der"), cert, key


def run_peer(binary, directory, cert, key, *, obfs="", down_mbps=0):
    config = directory / "hysteria-server.json"
    with bind_peer_udp(0) as port:
        address = f"{LOOPBACK}:{port}"
        config.write_text(json.dumps({
            "listen": address,
            "cert": str(cert),
            "key": str(key),
            "auth": {"mode": "password", "config": {"password": PASSWORD}},
            "disable_udp": False,
            "down_mbps": down_mbps,
            "obfs": obfs,
        }), encoding="utf-8")

    def ready(line):
        if "Server up and running" in line and address in line:
            return port
        return None

    return run([str(binary), "-c", str(config), "server"], ready)


def run_cn(binary, directory, server_port, password, ca=None, *, auth_field="auth-str", udp=False, obfs="", hopping=None):
    profile = directory / "hysteria-client.yaml"
    # JSON syntax is accepted in Clash YAML profiles.
    profile.write_text(json.dumps({
        "proxies": [{
            "type": "hysteria", "name": "edge", "server": LOOPBACK, "port": server_port,
            auth_field: password, "up": "25 Mbps", "down": "50 Mbps", "sni": SNI, "udp": udp,
            "obfs": obfs,
            **({"ports": hopping, "hop-interval": 8} if hopping else {}),
        }],
        "rules": ["MATCH,edge"],
    }), encoding="utf-8")
    command = [str(binary), "proxy", "serve", "--sandbox-loopback", "--profile", str(profile), "--listen", f"{LOOPBACK}:0"]
    if ca is not None:
        command.extend(("--tls-ca-cert", str(ca)))
    return run(command, cn_port)


def exercise_rejected_tcp(listener, echo, reason, *, allow_eof=False):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        address = target(echo.getsockname()[1])
        if allow_eof:
            # Mixed closes the connection if QUIC setup exhausts its handshake deadline.
            stream.sendall(bytes([5, 1, 0]))
            assert read_exact(stream, 2) == bytes([5, 0])
            stream.sendall(bytes([5, 1, 0]) + address)
            version = stream.recv(1)
            if version:
                assert version == bytes([5])
                assert read_exact(stream, 1) != bytes([0]), f"CONNECT succeeded with {reason}"
        else:
            reply, _, _ = socks_request(stream, 1, address)
            assert reply != 0, f"SOCKS CONNECT succeeded with {reason}"
        assert not select.select([echo], [], [], 1)[0], f"TCP target was dialed with {reason}"


def exercise_fragmented_udp(listener):
    with (socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client,
          socket.socket(type=socket.SOCK_DGRAM) as echo,
          socket.socket(type=socket.SOCK_DGRAM) as wrong_source):
        echo.bind((LOOPBACK, 0))
        wrong_source.bind((LOOPBACK, 0))
        echo.settimeout(TIMEOUT)
        client.settimeout(TIMEOUT)
        reply, host, relay = socks_request(control, 3, bytes([1, 0, 0, 0, 0, 0, 0]))
        assert (reply, host) == (0, socket.inet_aton(LOOPBACK)) and relay > 0
        client.connect((LOOPBACK, relay))
        header = bytes(3) + target(echo.getsockname()[1])
        for payload in (b"hysteria1 udp", bytes(range(250)) * 14):
            client.send(header + payload)
            actual, sender = echo.recvfrom(4096)
            assert actual == payload
            wrong_source.sendto(b"wrong source port", sender)
            assert not select.select([client], [], [], 0.15)[0], "accepted an unrelated UDP source"
            response = payload[::-1]
            echo.sendto(response, sender)
            assert client.recv(4096) == header + response


@contextmanager
def hopping_relay(server_port):
    # Model two DNAT ports without requiring OS firewall privileges. The
    # official peer owns all QUIC, authentication and stream handling.
    with ExitStack() as stack:
        def udp_socket():
            sock = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            sock.bind((LOOPBACK, 0))
            return sock

        fronts = [udp_socket(), udp_socket()]
        back = udp_socket()
        back.connect((LOOPBACK, server_port))
        ports = [s.getsockname()[1] for s in fronts]
        stop = threading.Event()
        hopped = threading.Event()
        errors = []

        def forward():
            last = None
            seen = set()
            try:
                while not stop.is_set():
                    for sock in select.select([*fronts, back], [], [], 0.1)[0]:
                        if sock is back:
                            data = back.recv(65535)
                            if last is not None:
                                front, client = last
                                front.sendto(data, client)
                        else:
                            data, client = sock.recvfrom(65535)
                            if client[0] != LOOPBACK:
                                continue
                            last = sock, client
                            seen.add(sock)
                            back.send(data)
                            if len(seen) == 2:
                                hopped.set()
            except OSError as error:
                errors.append(error)

        thread = threading.Thread(target=forward)
        thread.start()
        try:
            yield ports, hopped
        finally:
            stop.set()
            thread.join()
            if errors:
                raise errors[0]


def exercise_negotiated_rate(listener, echo):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        reply, _, _ = socks_request(stream, 1, target(echo.getsockname()[1]))
        assert reply == 0
        upstream, _ = echo.accept()
        with upstream:
            upstream.settimeout(TIMEOUT)
            payload = bytes(range(256)) * 2048
            start = time.monotonic()
            stream.sendall(payload)
            assert read_exact(upstream, len(payload)) == payload
            elapsed = time.monotonic() - start
            # 1 Mbps takes about 4.2 seconds. Allow burst credit and CI jitter.
            assert 3 <= elapsed <= 20, f"unexpected upload duration {elapsed:.2f}s"
            return elapsed


def exercise_hopping(listener, echo, hopped):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        reply, _, _ = socks_request(stream, 1, target(echo.getsockname()[1]))
        assert reply == 0
        upstream, _ = echo.accept()
        with upstream:
            upstream.settimeout(TIMEOUT)
            deadline = time.monotonic() + 20
            seq = 0
            while True:
                # Complete a fresh exchange after observing the second port.
                after_hop = hopped.is_set()
                payload = f"hop {seq}".encode("ascii")
                stream.sendall(payload)
                assert read_exact(upstream, len(payload)) == payload
                upstream.sendall(payload[::-1])
                assert read_exact(stream, len(payload)) == payload[::-1]
                if after_hop:
                    return
                assert time.monotonic() < deadline, "only one relay port received QUIC packets"
                seq += 1
                time.sleep(0.1)


def main():
    cn = Path(os.environ["CLASHNEXT_TEST_CN"]).resolve(strict=True)
    with (tempfile.TemporaryDirectory(prefix="clashnext-hysteria1-") as temp,
          socket.socket() as tcp_echo):
        directory = Path(temp).resolve()
        peer = fetch_hysteria(directory)
        ca, cert, key = issue_certificates(directory)
        tcp_echo.bind((LOOPBACK, 0))
        tcp_echo.listen(1)
        tcp_echo.settimeout(TIMEOUT)
        with run_peer(peer, directory, cert, key) as server_port:
            for reason, password, trust in (
                ("the wrong password", "wrong-fixture-password", ca),
                ("no fixture CA", PASSWORD, None),
            ):
                with run_cn(cn, directory, server_port, password, trust) as listener:
                    exercise_rejected_tcp(listener, tcp_echo, reason)
                print(f"Hysteria 1 rejects {reason} before dialing the target: ok", flush=True)

            # A round trip also confirms the peer stayed available during the rejection cases.
            for auth_field, password in (
                ("auth-str", PASSWORD),
                ("auth", base64.b64encode(PASSWORD.encode("ascii")).decode("ascii")),
            ):
                with run_cn(cn, directory, server_port, password, ca, auth_field=auth_field) as listener:
                    exercise_tcp(listener, tcp_echo)
                print(f"Hysteria v{VERSION} TCP forwarding with {auth_field}: ok", flush=True)

            with run_cn(cn, directory, server_port, PASSWORD, ca, udp=True) as listener:
                exercise_fragmented_udp(listener)
            print(f"Hysteria v{VERSION} UDP forwarding, 3500-byte fragments and source filtering: ok", flush=True)

        obfs = "hysteria1-xplus-fixture"
        with run_peer(peer, directory, cert, key, obfs=obfs, down_mbps=1) as server_port:
            with run_cn(cn, directory, server_port, PASSWORD, ca, udp=True, obfs=obfs) as listener:
                exercise_tcp(listener, tcp_echo)
                elapsed = exercise_negotiated_rate(listener, tcp_echo)
                print(f"Hysteria v{VERSION} 512 KiB upload at negotiated 1 Mbps: {elapsed:.2f}s", flush=True)
                exercise_fragmented_udp(listener)
            print(f"Hysteria v{VERSION} XPlus TCP and fragmented UDP forwarding: ok", flush=True)
            with hopping_relay(server_port) as (ports, hopped):
                hopping = ",".join(map(str, ports))
                with run_cn(cn, directory, ports[0], PASSWORD, ca, obfs=obfs, hopping=hopping) as listener:
                    exercise_hopping(listener, tcp_echo, hopped)
            print(f"Hysteria v{VERSION} XPlus TCP stream survived a hop across two observed UDP ports: ok", flush=True)
            with run_cn(cn, directory, server_port, PASSWORD, ca, obfs="wrong-fixture-key") as listener:
                exercise_rejected_tcp(listener, tcp_echo, "the wrong XPlus key", allow_eof=True)
            print(f"Hysteria v{VERSION} wrong XPlus key blocks the TCP target: ok", flush=True)


if __name__ == "__main__":
    main()
