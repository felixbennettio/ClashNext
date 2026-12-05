"""Verify native TUIC v4 TCP and UDP against the pinned official 0.8.5 server."""

import hashlib
import json
import os
import runpy
import select
import socket
import sys
import tempfile
import urllib.request
from pathlib import Path

helpers = runpy.run_path(str(Path(__file__).with_name("hysteria1_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
SNI = helpers["SNI"]
TIMEOUT = helpers["TIMEOUT"]
TOKEN = "tuic-v4-peer-fixture"
VERSION = "0.8.5"
RELEASES = {
    "linux": (
        "tuic-server-0.8.5-x86_64-linux-gnu", 2050488,
        "29e58e8527b7511bcf9f5719a5d292ae07e2ae0d972320ae0992c613c8abab86",
    ),
    "win32": (
        "tuic-server-0.8.5-x86_64-windows-msvc.exe", 1816064,
        "2f073b34b4da510a561613c68bfd8ba667bb0ffba7a7b9870420b58d8811d1db",
    ),
}


def fetch_peer(directory):
    name, size, digest = RELEASES[sys.platform]
    url = f"https://github.com/tuic-protocol/tuic/releases/download/{VERSION}/{name}"
    with urllib.request.urlopen(url, timeout=30) as response:
        data = response.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"unexpected length or SHA-256 for {name}")
    binary = directory / name
    binary.write_bytes(data)
    binary.chmod(0o700)
    return binary


def run_peer(binary, directory, cert, key):
    config = directory / "tuic-server.json"
    with helpers["bind_peer_udp"](0) as port:
        config.write_text(json.dumps({
            "ip": LOOPBACK, "port": port, "token": [TOKEN],
            "certificate": str(cert), "private_key": str(key),
            "alpn": ["h3"], "authentication_timeout": 2,
        }), encoding="utf-8")

    def ready(line):
        if f"Server started. Listening: {LOOPBACK}:{port}" in line:
            return port
        return None

    return helpers["run"]([str(binary), "-c", str(config)], ready)


def run_cn(binary, directory, peer_port, token, ca, *, udp_mode=None):
    profile = directory / "tuic-client.yaml"
    profile.write_text(json.dumps({
        "proxies": [{
            "type": "tuic", "name": "edge", "server": LOOPBACK, "port": peer_port,
            "token": token, "sni": SNI, "alpn": ["h3"],
            "udp": udp_mode is not None, "udp-relay-mode": udp_mode or "native",
        }],
        "rules": ["MATCH,edge"],
    }), encoding="utf-8")
    command = [str(binary), "proxy", "--profile", str(profile), "--listen", f"{LOOPBACK}:0"]
    if ca is not None:
        command.extend(("--tls-ca-cert", str(ca)))
    return helpers["run"](command, helpers["cn_port"])


def exercise_udp(listener, payloads):
    with (socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client,
          socket.socket(type=socket.SOCK_DGRAM) as echo,
          socket.socket(type=socket.SOCK_DGRAM) as wrong_source):
        echo.bind((LOOPBACK, 0))
        wrong_source.bind((LOOPBACK, 0))
        echo.settimeout(TIMEOUT)
        client.settimeout(TIMEOUT)
        reply, host, relay = helpers["socks_request"](control, 3, bytes([1]) + bytes(6))
        assert (reply, host) == (0, socket.inet_aton(LOOPBACK)) and relay > 0
        client.connect((LOOPBACK, relay))
        header = bytes(3) + helpers["target"](echo.getsockname()[1])
        for payload in payloads:
            client.send(header + payload)
            actual, sender = echo.recvfrom(4096)
            assert actual == payload and sender[0] == LOOPBACK
            wrong_source.sendto(b"unexpected source", sender)
            assert not select.select([client], [], [], 0.15)[0], "accepted an unrelated UDP source"
            response = payload[::-1]
            echo.sendto(response, sender)
            assert client.recv(4096) == header + response


def main():
    cn = Path(os.environ["CLASHNEXT_TEST_CN"]).resolve(strict=True)
    with (tempfile.TemporaryDirectory(prefix="clashnext-tuic4-") as temp,
          socket.socket() as echo, socket.socket() as closed_target):
        directory = Path(temp).resolve()
        peer = fetch_peer(directory)
        ca, cert, key = helpers["issue_certificates"](directory)
        echo.bind((LOOPBACK, 0))
        echo.listen(1)
        echo.settimeout(TIMEOUT)
        closed_target.bind((LOOPBACK, 0))
        with run_peer(peer, directory, cert, key) as peer_port:
            for reason, token, trust in (
                ("a wrong token", "invalid-tuic-v4-token", ca),
                ("an untrusted certificate", TOKEN, None),
            ):
                with run_cn(cn, directory, peer_port, token, trust) as listener:
                    helpers["exercise_rejected_tcp"](listener, echo, reason)
                print(f"TUIC {VERSION} rejects {reason} before target dial: ok", flush=True)
            with run_cn(cn, directory, peer_port, TOKEN, ca) as listener:
                with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
                    reply, _, _ = helpers["socks_request"](
                        stream, 1, helpers["target"](closed_target.getsockname()[1]),
                    )
                    assert reply != 0, "CONNECT succeeded for a non-listening target"
                print(f"TUIC {VERSION} rejects a non-listening TCP target: ok", flush=True)
                helpers["exercise_tcp"](listener, echo)
            print(f"TUIC {VERSION} TCP forwarding: ok", flush=True)
            for mode, payload in (("native", b"TUIC datagram"), ("quic", bytes(range(250)) * 14)):
                with run_cn(cn, directory, peer_port, TOKEN, ca, udp_mode=mode) as listener:
                    exercise_udp(listener, (b"TUIC UDP", payload))
                print(f"TUIC {VERSION} {mode} UDP forwarding and source filtering: ok", flush=True)


if __name__ == "__main__":
    main()
