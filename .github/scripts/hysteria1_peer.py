"""Exercise native Hysteria 1 TCP against the pinned v1.3.5 protocol v3 peer."""

import base64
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

# Juicity loads the shared VMess fixture helpers and adds UDP port reservation.
helpers = runpy.run_path(str(Path(__file__).resolve().with_name("juicity_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
TIMEOUT = helpers["TIMEOUT"]
bind_peer_udp = helpers["bind_peer_udp"]
cn_port = helpers["cn_port"]
exercise_tcp = helpers["exercise_tcp"]
run = helpers["run"]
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


def run_peer(binary, directory, cert, key):
    config = directory / "hysteria-server.json"
    with bind_peer_udp(0) as port:
        address = f"{LOOPBACK}:{port}"
        config.write_text(json.dumps({
            "listen": address,
            "cert": str(cert),
            "key": str(key),
            "auth": {"mode": "password", "config": {"password": PASSWORD}},
            "disable_udp": True,
        }), encoding="utf-8")

    def ready(line):
        if "Server up and running" in line and address in line:
            return port
        return None

    return run([str(binary), "-c", str(config), "server"], ready)


def run_cn(binary, directory, server_port, password, ca=None, *, auth_field="auth-str"):
    profile = directory / "hysteria-client.yaml"
    # JSON syntax is accepted in Clash YAML profiles.
    profile.write_text(json.dumps({
        "proxies": [{
            "type": "hysteria", "name": "edge", "server": LOOPBACK, "port": server_port,
            auth_field: password, "up": "25 Mbps", "down": "50 Mbps", "sni": SNI, "udp": False,
        }],
        "rules": ["MATCH,edge"],
    }), encoding="utf-8")
    command = [str(binary), "proxy", "--profile", str(profile), "--listen", f"{LOOPBACK}:0"]
    if ca is not None:
        command.extend(("--tls-ca-cert", str(ca)))
    return run(command, cn_port)


def exercise_rejected_tcp(listener, echo, reason):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        reply, _, _ = socks_request(stream, 1, target(echo.getsockname()[1]))
        assert reply != 0, f"SOCKS CONNECT succeeded with {reason}"
        assert not select.select([echo], [], [], 1)[0], f"TCP target was dialed with {reason}"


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


if __name__ == "__main__":
    main()
