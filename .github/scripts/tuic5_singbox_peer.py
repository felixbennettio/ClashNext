"""Exercise TUIC v5 TCP and UDP against the pinned sing-box peer."""

import json
import os
import re
import runpy
import select
import socket
import tempfile
from pathlib import Path

helpers = runpy.run_path(str(Path(__file__).with_name("vmess_singbox_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
SNI = helpers["SNI"]
TIMEOUT = helpers["TIMEOUT"]
UUID = helpers["USER"]
PASSWORD = "tuic-v5-peer-fixture"


def peer_port(line):
    match = re.search(r"udp server started at 127\.0\.0\.1:(\d+)\s*$", line)
    return int(match[1]) if match else None


def run_cn(cn, directory, port, *, ca, mode="native", password=PASSWORD):
    profile = directory / "cn.json"
    profile.write_text(json.dumps({
        "outbounds": [{
            "type": "tuic", "tag": "edge", "server": LOOPBACK, "server_port": port,
            "uuid": UUID, "password": password, "udp_relay_mode": mode,
            "tls": {"enabled": True, "server_name": SNI, "alpn": ["h3"]},
        }],
        "route": {"final": "edge"},
    }), encoding="utf-8")
    command = [cn, "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0", "--format", "singbox",
               "--profile", str(profile)]
    if ca is not None:
        command.extend(["--tls-ca-cert", str(ca)])
    return helpers["run"](command, helpers["cn_port"])


def rejected_tcp(listener, echo, *, provisional_connect):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        reply, _, _ = helpers["socks_request"](stream, 1, helpers["target"](echo.getsockname()[1]))
        if reply == 0:
            assert provisional_connect, "SOCKS CONNECT succeeded with an untrusted certificate"
            # TUIC v5 can report local CONNECT success before remote authentication finishes.
            try:
                stream.sendall(b"authentication probe")
                assert stream.recv(1) == b"", "received data with the wrong TUIC password"
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass
        assert not select.select([echo], [], [], 0.5)[0], "rejected client reached TCP target"


def exercise_udp(listener, echo):
    with (socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client):
        reply, host, port = helpers["socks_request"](control, 3, b"\x01" + bytes(6))
        assert (reply, host) == (0, socket.inet_aton(LOOPBACK)) and port > 0
        client.connect((LOOPBACK, port))
        client.settimeout(TIMEOUT)
        header = bytes(3) + helpers["target"](echo.getsockname()[1])
        # Use one association for both sizes. The larger payload requires native fragmentation.
        for payload in (b"TUIC UDP", bytes(range(256)) * 12):
            client.send(header + payload)
            actual, source = echo.recvfrom(4096)
            assert actual == payload and source[0] == LOOPBACK
            echo.sendto(payload[::-1], source)
            assert client.recv(4096) == header + payload[::-1]


def main():
    cn = os.environ["CLASHNEXT_TEST_CN"]
    with (tempfile.TemporaryDirectory(prefix="clashnext-tuic5-") as temp,
          socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp):
        directory = Path(temp).resolve()
        binary = helpers["fetch_singbox"](directory)
        ca, cert, key = helpers["issue_certificates"](directory)
        for echo in (tcp, udp):
            echo.bind((LOOPBACK, 0))
            echo.settimeout(TIMEOUT)
        tcp.listen(4)
        config = directory / "peer.json"
        config.write_text(json.dumps({
            "log": {"level": "info"},
            "inbounds": [{
                "type": "tuic", "tag": "peer", "listen": LOOPBACK, "listen_port": 0,
                "users": [{"name": "fixture", "uuid": UUID, "password": PASSWORD}],
                "tls": {"enabled": True, "certificate_path": str(cert), "key_path": str(key),
                        "alpn": ["h3"]},
            }],
            "outbounds": [{"type": "direct", "tag": "loopback"}],
            "route": {"rules": [{
                "ip_cidr": ["127.0.0.1/32"], "network": network, "port": [sock.getsockname()[1]],
                "action": "route", "outbound": "loopback",
            } for network, sock in (("tcp", tcp), ("udp", udp))] + [{"action": "reject"}]},
        }), encoding="utf-8")
        with helpers["run"]([str(binary), "run", "-c", str(config)], peer_port) as port:
            for mode in ("native", "quic"):
                with run_cn(cn, directory, port, ca=ca, mode=mode) as listener:
                    if mode == "native":
                        helpers["exercise_tcp"](listener, tcp)
                        print("TUIC v5 TCP forwarding: ok", flush=True)
                    exercise_udp(listener, udp)
                    print(f"TUIC v5 {mode} UDP forwarding: ok", flush=True)
            with run_cn(cn, directory, port, ca=ca, password="incorrect") as listener:
                rejected_tcp(listener, tcp, provisional_connect=True)
            print("TUIC v5 wrong password rejected before target dial: ok", flush=True)
            with run_cn(cn, directory, port, ca=None) as listener:
                rejected_tcp(listener, tcp, provisional_connect=False)
            print("TUIC v5 untrusted certificate rejected before target dial: ok", flush=True)


if __name__ == "__main__":
    main()
