"""Exercise ShadowTLS v1/v2/v3 with Shadowsocks against a separate Sing-box peer."""

import base64
import json
import os
import runpy
import select
import socket
import ssl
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


def client_profile(version, port, method, ss_password):
    if version == 1:
        # A standalone v1 carrier has no ShadowTLS password. SS has its own credentials.
        return {
            "outbounds": [{
                "type": "shadowsocks", "tag": "edge", "network": "tcp", "detour": "outer",
                "server": LOOPBACK, "server_port": port, "method": method, "password": ss_password,
            }, {
                "type": "shadowtls", "tag": "outer", "version": 1,
                "server": LOOPBACK, "server_port": port, "tls": {"enabled": True, "server_name": SNI},
            }],
            "route": {"final": "edge"},
        }
    return {
        "proxies": [{
            "name": "edge", "type": "ss", "server": LOOPBACK, "port": port,
            "cipher": method, "password": ss_password, "udp": False,
            "plugin": "shadow-tls", "plugin-opts": {
                "host": SNI, "password": PASSWORD, "version": version,
            },
        }],
        "rules": ["MATCH,edge"],
    }


def check_rejected(command, echo, *, optimistic=False):
    with run(command, cn_port) as listener:
        with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
            reply, _, _ = socks_request(stream, 1, target(echo.getsockname()[1]))
            if reply == 0:
                assert optimistic, "expected SOCKS failure before CONNECT succeeded"
                # v2 authenticates the first application record after the verified handshake.
                try:
                    stream.sendall(b"tcp ping")
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass
            # Keep the client and peer alive while observing the actual target listener.
            wait = 3 if reply == 0 else 0.25
            assert not select.select([echo], [], [], wait)[0], "rejected stream reached the target"


def run_case(binary, directory, ca, camouflage_port, echo, version, method, ss_password):
    outer = {
        "type": "shadowtls", "tag": "outer", "version": version,
        "listen": LOOPBACK, "listen_port": 0, "detour": "ss-backend",
        "handshake": {"server": LOOPBACK, "server_port": camouflage_port},
    }
    if version == 2:
        outer["password"] = PASSWORD
    elif version == 3:
        outer.update(strict_mode=True, users=[{"name": "fixture", "password": PASSWORD}])
    peer = {
        "log": {"level": "info"},
        "inbounds": [outer, {
            "type": "shadowsocks", "tag": "ss-backend", "network": "tcp",
            "listen": LOOPBACK, "listen_port": 0, "method": method, "password": ss_password,
        }],
        "outbounds": [{"type": "direct", "tag": "loopback"}],
        "route": {"rules": [{
            "inbound": ["ss-backend"], "ip_cidr": ["127.0.0.1/32"], "port": [echo.getsockname()[1]],
            "action": "route", "outbound": "loopback",
        }, {"action": "reject"}]},
    }
    peer_path = directory / "shadowtls-peer.json"
    peer_path.write_text(json.dumps(peer), encoding="utf-8")
    profile_path = directory / "shadowtls-client.json"
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
               "--format", "singbox" if version == 1 else "clash", "--profile", str(profile_path)]
    trusted = command + ["--tls-ca-cert", str(ca)]

    def outer_port(line):
        return peer_port(line) if "inbound/shadowtls[outer]" in line else None

    with run([str(binary), "run", "-c", str(peer_path)], outer_port) as port:
        profile = client_profile(version, port, method, ss_password)
        profile_path.write_text(json.dumps(profile), encoding="utf-8")
        with run(trusted, cn_port) as listener:
            exercise_tcp(listener, echo)
        print(f"ShadowTLS v{version} with {method} TCP through Sing-box v{VERSION}: ok", flush=True)

        if method == "aes-128-gcm":
            check_rejected(command, echo)
            print(f"ShadowTLS v{version} rejected untrusted TLS before target: ok", flush=True)
            if version >= 2:
                profile["proxies"][0]["plugin-opts"]["password"] = "wrong-fixture-password"
                profile_path.write_text(json.dumps(profile), encoding="utf-8")
                check_rejected(trusted, echo, optimistic=version == 2)
                print(f"ShadowTLS v{version} wrong password did not reach target: ok", flush=True)


def main():
    with (tempfile.TemporaryDirectory(prefix="clashnext-shadowtls-") as temp,
          socket.socket() as echo):
        directory = Path(temp)
        binary = fetch_singbox(directory)
        ca, cert, key = issue_certificates(directory)
        echo.bind((LOOPBACK, 0))
        echo.listen(4)
        echo.settimeout(TIMEOUT)
        for version in (1, 2, 3):
            # v1 recognizes TLS 1.2 ChangeCipherSpec/Finished. Use TLS 1.3 for v2/v3.
            tls_version = ssl.TLSVersion.TLSv1_2 if version == 1 else ssl.TLSVersion.TLSv1_3
            # Keep TLS 1.3 post-handshake session tickets out of the v2 transcript.
            with fallback_tls(cert, key, tls_version=tls_version, disable_tickets=version == 2) as port:
                for method, password in METHODS.items():
                    run_case(binary, directory, ca, port, echo, version, method, password)


if __name__ == "__main__":
    main()
