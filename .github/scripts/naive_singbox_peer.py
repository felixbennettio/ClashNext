"""Check padded NaiveProxy HTTP/2 CONNECT against the pinned sing-box inbound."""

import json
import os
import runpy
import select
import socket
import subprocess
import tempfile
from pathlib import Path

helpers = runpy.run_path(str(Path(__file__).with_name("vmess_singbox_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
TIMEOUT = helpers["TIMEOUT"]
run = helpers["run"]
read_exact = helpers["read_exact"]


def connect(listener, target_port):
    stream = socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT)
    try:
        reply, _, _ = helpers["socks_request"](stream, 1, helpers["target"](target_port))
        return stream, reply
    except BaseException:
        stream.close()
        raise


def exercise(listener, echo):
    stream, reply = connect(listener, echo.getsockname()[1])
    with stream:
        assert reply == 0
        # Some peers start dialing after the first bytes become available.
        stream.sendall(b"start")
        upstream, source = echo.accept()
        with upstream:
            assert source[0] == LOOPBACK
            upstream.settimeout(TIMEOUT)
            assert read_exact(upstream, 5) == b"start"
            # Serialize exchanges so each direction crosses the eight-record
            # boundary on this same stream, independent of OS coalescing.
            for i in range(12):
                download = bytes([i]) * (200 + i)
                upload = bytes([255 - i]) * (300 + i)
                upstream.sendall(download)
                assert read_exact(stream, len(download)) == download
                stream.sendall(upload)
                assert read_exact(upstream, len(upload)) == upload


def rejected(command, echo, case):
    with run(command, helpers["cn_port"]) as listener:
        stream, reply = connect(listener, echo.getsockname()[1])
        with stream:
            assert reply != 0, f"{case}: CONNECT succeeded"
        assert not select.select([echo], [], [], 0.5)[0], f"{case}: target was dialed"
    print(f"NaiveProxy {case} rejected before target dial", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="clashnext-naive-") as temp, socket.socket() as echo:
        directory = Path(temp)
        binary = helpers["fetch_singbox"](directory)
        ca, cert, key = helpers["issue_certificates"](directory)
        echo.bind((LOOPBACK, 0))
        echo.listen(4)
        echo.settimeout(TIMEOUT)
        creds = {"username": "fixture", "password": "naive-peer-fixture"}
        peer = {
            "log": {"level": "info"},
            "inbounds": [{"type": "naive", "tag": "peer", "listen": LOOPBACK, "listen_port": 0,
                          "network": "tcp", "users": [creds], "tls": {"enabled": True,
                          "certificate_path": str(cert), "key_path": str(key), "alpn": ["h2"]}}],
            "outbounds": [{"type": "direct", "tag": "loopback"}],
            "route": {"rules": [{"ip_cidr": ["127.0.0.1/32"], "network": "tcp",
                                 "port": [echo.getsockname()[1]], "action": "route",
                                 "outbound": "loopback"}, {"action": "reject"}]},
        }
        peer_path = directory / "peer.json"
        peer_path.write_text(json.dumps(peer), encoding="utf-8")
        with run([str(binary), "run", "-c", str(peer_path)], helpers["peer_port"]) as port:
            edge = {"type": "naive", "tag": "edge", "server": LOOPBACK, "server_port": port,
                    **creds, "tls": {"enabled": True, "server_name": helpers["SNI"]}}
            profile = {"outbounds": [edge], "route": {"final": "edge"}}
            input_path, output_path = directory / "in.json", directory / "out.json"
            input_path.write_text(json.dumps(profile), encoding="utf-8")
            cn = os.environ["CLASHNEXT_TEST_CN"]
            subprocess.run([cn, "profile", "convert", "--from", "singbox", "--to", "singbox", "--profile",
                            str(input_path), "--output", str(output_path)], check=True, timeout=TIMEOUT)
            converted = json.loads(output_path.read_text(encoding="utf-8"))
            outbound = next(item for item in converted["outbounds"] if item["tag"] == "edge")
            assert outbound == edge
            assert all(i["listen"] == LOOPBACK for i in converted["inbounds"])
            assert converted["route"]["final"] == "edge"
            command = [cn, "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0", "--format", "singbox",
                       "--profile", str(output_path)]
            trusted = command + ["--tls-ca-cert", str(ca)]
            with run(trusted, helpers["cn_port"]) as listener:
                exercise(listener, echo)
            print(f"NaiveProxy HTTP/2 TCP through sing-box v{helpers['VERSION']}: ok", flush=True)
            rejected(command, echo, "untrusted certificate")
            outbound["tls"]["server_name"] = "wrong.peer.test"
            output_path.write_text(json.dumps(converted), encoding="utf-8")
            rejected(trusted, echo, "wrong TLS server name")
            outbound["tls"]["server_name"] = helpers["SNI"]
            outbound["password"] = "wrong-password"
            output_path.write_text(json.dumps(converted), encoding="utf-8")
            rejected(trusted, echo, "wrong credentials")


if __name__ == "__main__":
    main()
