"""Exercise AnyTLS TCP and authentication failures against the pinned sing-box peer."""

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
run = helpers["run"]
peer_port = helpers["peer_port"]
cn_port = helpers["cn_port"]
exercise_tcp = helpers["exercise_tcp"]
socks_request = helpers["socks_request"]
target = helpers["target"]

PASSWORD = "anytls-peer-fixture"


def expect_rejection(command, echo, case):
    with run(command, cn_port) as listener:
        with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
            reply, _, _ = socks_request(stream, 1, target(echo.getsockname()[1]))
            assert reply != 0, f"{case}: unexpected SOCKS5 CONNECT success"
        assert not select.select([echo], [], [], 0.25)[0], f"{case}: target was dialed"
    print(f"AnyTLS {case} rejected before target dial: ok", flush=True)


def main():
    with (tempfile.TemporaryDirectory(prefix="clashnext-anytls-") as temp,
          socket.socket() as echo):
        directory = Path(temp)
        binary = fetch_singbox(directory)
        ca, cert, key = issue_certificates(directory)
        echo.bind((LOOPBACK, 0))
        echo.listen(4)
        echo.settimeout(TIMEOUT)
        peer = {
            "log": {"level": "info"},
            "inbounds": [{
                "type": "anytls", "tag": "peer", "listen": LOOPBACK, "listen_port": 0,
                "users": [{"name": "fixture", "password": PASSWORD}],
                "tls": {"enabled": True, "certificate_path": str(cert), "key_path": str(key)},
            }],
            "outbounds": [{"type": "direct", "tag": "loopback"}],
            "route": {"rules": [{
                "network": "tcp", "ip_cidr": ["127.0.0.1/32"], "port": [echo.getsockname()[1]],
                "action": "route", "outbound": "loopback",
            }, {"action": "reject"}]},
        }
        peer_path = directory / "anytls-peer.json"
        peer_path.write_text(json.dumps(peer), encoding="utf-8")
        with run([str(binary), "run", "-c", str(peer_path)], peer_port) as port:
            outbound = {
                "type": "anytls", "tag": "edge", "server": LOOPBACK, "server_port": port,
                "password": PASSWORD, "tls": {"enabled": True, "server_name": SNI},
            }
            profile = {"outbounds": [outbound], "route": {"final": "edge"}}
            profile_path = directory / "cn.json"
            profile_path.write_text(json.dumps(profile), encoding="utf-8")
            command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
                       "--format", "singbox", "--profile", str(profile_path)]
            trusted = command + ["--tls-ca-cert", str(ca)]
            with run(trusted, cn_port) as listener:
                exercise_tcp(listener, echo)
            print(f"AnyTLS TCP through sing-box v{VERSION}: ok", flush=True)

            expect_rejection(command, echo, "untrusted certificate")
            outbound["password"] = "wrong-fixture-password"
            profile_path.write_text(json.dumps(profile), encoding="utf-8")
            expect_rejection(trusted, echo, "wrong password")


if __name__ == "__main__":
    main()
