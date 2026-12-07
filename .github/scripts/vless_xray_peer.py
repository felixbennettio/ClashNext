"""Exercise VLESS REALITY Vision and XHTTP against a pinned Xray process."""

import base64
import hashlib
import io
import json
import os
import runpy
import select
import socket
import sys
import tempfile
import urllib.request
import zipfile
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

helpers = runpy.run_path(str(Path(__file__).with_name("vmess_singbox_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
SNI = helpers["SNI"]
USER = helpers["USER"]
TIMEOUT = helpers["TIMEOUT"]
fallback_tls = helpers["fallback_tls"]
issue_certificates = helpers["issue_certificates"]
run = helpers["run"]
cn_port = helpers["cn_port"]
exercise_tcp = helpers["exercise_tcp"]
exercise_udp = helpers["exercise_udp"]
socks_request = helpers["socks_request"]
target = helpers["target"]

VERSION = "25.10.15"
RELEASES = {
    "linux": (
        "Xray-linux-64.zip", 20373462,
        "df22ad60c1251c9fb63d7f85b3677872edf61c6715eba64b06adbfec658f4938",
    ),
    "win32": (
        "Xray-windows-64.zip", 19948440,
        "bdda983f3ea16e8ec33822e3a04f27e0983797885507e4e3b52c6ae33d602341",
    ),
}
SHORT_ID = "0123456789abcdef"
XHTTP_PATH = "/vless-xhttp/"


def fetch_xray(directory):
    name, size, digest = RELEASES[sys.platform]
    url = f"https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/{name}"
    with urllib.request.urlopen(url, timeout=30) as response:
        archive = response.read(size + 1)
    assert len(archive) == size and hashlib.sha256(archive).hexdigest() == digest
    binary = directory / ("xray.exe" if sys.platform == "win32" else "xray")
    with zipfile.ZipFile(io.BytesIO(archive)) as package:
        binary.write_bytes(package.read(binary.name))
    binary.chmod(0o700)
    return binary


@contextmanager
def run_xray(binary, directory, stream, user, echo_ports):
    # Xray's startup event does not include the kernel-selected TCP port.
    with socket.socket() as reservation:
        reservation.bind((LOOPBACK, 0))
        port = reservation.getsockname()[1]
        config = {
            "log": {"loglevel": "info"},
            "inbounds": [{
                "tag": "fixture", "listen": LOOPBACK, "port": port, "protocol": "vless",
                "settings": {"clients": [user], "decryption": "none"},
                "streamSettings": stream,
            }],
            "outbounds": [
                {"tag": "blocked", "protocol": "blackhole"},
                {"tag": "echo", "protocol": "freedom"},
            ],
            "routing": {"rules": [{
                "type": "field", "inboundTag": ["fixture"], "ip": ["127.0.0.1/32"],
                "port": ",".join(map(str, echo_ports)), "outboundTag": "echo",
            }]},
        }
        path = directory / "xray.json"
        path.write_text(json.dumps(config), encoding="utf-8")
    ready = f"Xray {VERSION} started"
    with run([str(binary), "run", "-c", str(path)],
             lambda line: port if line.endswith(ready) else None) as bound:
        yield bound


@contextmanager
def run_cn(directory, peer_port, options, ca=None):
    path = directory / "cn.yaml"
    # JSON is a subset of YAML. Keep the Clash field names and quoting semantics.
    path.write_text(json.dumps({
        "proxies": [{
            "name": "edge", "type": "vless", "server": LOOPBACK, "port": peer_port,
            "uuid": USER, "servername": SNI, "tls": True, **options,
        }],
        "rules": ["MATCH,edge"],
    }), encoding="utf-8")
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
               "--profile", str(path)]
    if ca is not None:
        command.extend(("--tls-ca-cert", str(ca)))
    with run(command, cn_port) as port:
        yield port


def encode_key(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def reality_vision(binary, directory, certificates, tcp_echo, udp_echo):
    _, cert, key = certificates
    private_key = X25519PrivateKey.generate()
    options = {
        "network": "tcp", "flow": "xtls-rprx-vision", "udp": True,
        "reality-opts": {"public-key": encode_key(private_key.public_key().public_bytes_raw()),
                         "short-id": SHORT_ID},
    }
    tcp_port, udp_port = (echo.getsockname()[1] for echo in (tcp_echo, udp_echo))
    with fallback_tls(cert, key) as fallback:
        stream = {"network": "raw", "security": "reality", "realitySettings": {
            "target": f"{LOOPBACK}:{fallback}", "serverNames": [SNI],
            "privateKey": encode_key(private_key.private_bytes_raw()), "shortIds": [SHORT_ID],
        }}
        user = {"id": USER, "flow": "xtls-rprx-vision"}
        with run_xray(binary, directory, stream, user, (tcp_port, udp_port)) as peer:
            with run_cn(directory, peer, options) as port:
                exercise_tcp(port, tcp_echo)
                exercise_udp(port, udp_echo)
            print(f"VLESS REALITY Vision TCP and XUDP through Xray v{VERSION}: ok", flush=True)

            options["reality-opts"]["short-id"] = "1123456789abcdef"
            with run_cn(directory, peer, options) as port:
                with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
                    reply, _, _ = socks_request(stream, 1, target(tcp_port))
                    assert reply != 0
            assert not select.select([tcp_echo], [], [], 0.25)[0]
            print("VLESS REALITY wrong short ID does not reach the target: ok", flush=True)


def xhttp_modes(binary, directory, certificates, tcp_echo):
    ca, cert, key = certificates
    stream = {
        "network": "xhttp", "security": "tls",
        "tlsSettings": {"alpn": ["h2"], "certificates": [{
            "certificateFile": str(cert), "keyFile": str(key),
        }]},
        "xhttpSettings": {"path": XHTTP_PATH, "mode": "auto"},
    }
    with run_xray(binary, directory, stream, {"id": USER}, (tcp_echo.getsockname()[1],)) as peer:
        for mode in ("stream-one", "stream-up", "packet-up"):
            options = {"network": "xhttp", "xhttp-opts": {"path": XHTTP_PATH, "mode": mode}}
            with run_cn(directory, peer, options, ca) as port:
                exercise_tcp(port, tcp_echo)
            print(f"VLESS XHTTP {mode} TCP through Xray v{VERSION}: ok", flush=True)


def main():
    with (tempfile.TemporaryDirectory(prefix="clashnext-xray-") as temp,
          socket.socket() as tcp_echo, socket.socket(type=socket.SOCK_DGRAM) as udp_echo):
        directory = Path(temp)
        binary = fetch_xray(directory)
        certificates = issue_certificates(directory)
        for echo in (tcp_echo, udp_echo):
            echo.bind((LOOPBACK, 0))
            echo.settimeout(TIMEOUT)
        tcp_echo.listen(4)
        reality_vision(binary, directory, certificates, tcp_echo, udp_echo)
        xhttp_modes(binary, directory, certificates, tcp_echo)


if __name__ == "__main__":
    main()
