"""Exercise ShadowTLS v3 with Shadowsocks against a separate Sing-box peer."""

import base64
import json
import os
import runpy
import select
import socket
import tempfile
from pathlib import Path

helpers = runpy.run_path(str(Path(__file__).with_name("vmess_singbox_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
SNI = helpers["SNI"]
TIMEOUT = helpers["TIMEOUT"]
VERSION = helpers["VERSION"]
fetch_singbox = helpers["fetch_singbox"]
issue_certificates = helpers["issue_certificates"]
fallback_tls = helpers["fallback_tls"]
run = helpers["run"]
peer_port = helpers["peer_port"]
cn_port = helpers["cn_port"]
exercise_tcp = helpers["exercise_tcp"]
socks_request = helpers["socks_request"]
target = helpers["target"]

PASSWORD = "shadowtls-peer-fixture"
METHODS = {
    "aes-128-gcm": "classic-aead-fixture",
    "2022-blake3-aes-128-gcm": base64.b64encode(bytes([29]) * 16).decode("ascii"),
}


def run_case(binary, directory, certificates, camouflage_port, echo, method, ss_password):
    ca, _, _ = certificates
    echo_port = echo.getsockname()[1]
    peer = {
        "log": {"level": "info"},
        "inbounds": [{
            "type": "shadowtls", "tag": "outer", "version": 3,
            "listen": LOOPBACK, "listen_port": 0, "detour": "ss-backend",
            "strict_mode": True, "users": [{"name": "fixture", "password": PASSWORD}],
            "handshake": {"server": LOOPBACK, "server_port": camouflage_port},
        }, {
            "type": "shadowsocks", "tag": "ss-backend", "network": "tcp",
            "listen": LOOPBACK, "listen_port": 0, "method": method, "password": ss_password,
        }],
        "outbounds": [{"type": "direct", "tag": "loopback"}],
        "route": {"rules": [{
            "inbound": ["ss-backend"], "ip_cidr": ["127.0.0.1/32"], "port": [echo_port],
            "action": "route", "outbound": "loopback",
        }, {"action": "reject"}]},
    }
    peer_path = directory / "shadowtls-peer.json"
    peer_path.write_text(json.dumps(peer), encoding="utf-8")
    profile_path = directory / "shadowtls-client.yaml"
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "--listen", f"{LOOPBACK}:0",
               "--profile", str(profile_path), "--tls-ca-cert", str(ca)]

    def outer_port(line):
        return peer_port(line) if "inbound/shadowtls[outer]" in line else None

    with run([str(binary), "run", "-c", str(peer_path)], outer_port) as port:
        profile = {
            "proxies": [{
                "name": "edge", "type": "ss", "server": LOOPBACK, "port": port,
                "cipher": method, "password": ss_password, "udp": False,
                "plugin": "shadow-tls", "plugin-opts": {
                    "host": SNI, "password": PASSWORD, "version": 3,
                },
            }],
            "rules": ["MATCH,edge"],
        }
        profile_path.write_text(json.dumps(profile), encoding="utf-8")
        with run(command, cn_port) as listener:
            exercise_tcp(listener, echo)
        print(f"ShadowTLS v3 with {method} TCP through Sing-box v{VERSION}: ok", flush=True)

        if method == "aes-128-gcm":
            profile["proxies"][0]["plugin-opts"]["password"] = "wrong-fixture-password"
            profile_path.write_text(json.dumps(profile), encoding="utf-8")
            with run(command, cn_port) as listener:
                with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
                    reply, _, _ = socks_request(stream, 1, target(echo_port))
                    assert reply != 0
            assert not select.select([echo], [], [], 0.25)[0]
            print("ShadowTLS v3 wrong password does not reach the target: ok", flush=True)


def main():
    with (tempfile.TemporaryDirectory(prefix="clashnext-shadowtls-") as temp,
          socket.socket() as echo):
        directory = Path(temp)
        binary = fetch_singbox(directory)
        certificates = issue_certificates(directory)
        _, cert, key = certificates
        echo.bind((LOOPBACK, 0))
        echo.listen(4)
        echo.settimeout(TIMEOUT)
        with fallback_tls(cert, key) as camouflage_port:
            for method, password in METHODS.items():
                run_case(binary, directory, certificates, camouflage_port, echo, method, password)


if __name__ == "__main__":
    main()
