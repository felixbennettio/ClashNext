"""Exercise native Hysteria 2 TCP, UDP and verified TLS against the pinned sing-box peer."""

import json
import os
import re
import runpy
import select
import socket
import tempfile
from pathlib import Path

# Load the same checksum-pinned release, CA generator and SOCKS fixtures under python -I.
helpers = runpy.run_path(str(Path(__file__).resolve().with_name("vmess_singbox_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
SNI = helpers["SNI"]
TIMEOUT = helpers["TIMEOUT"]
VERSION = helpers["VERSION"]
run = helpers["run"]
PASSWORD = "hysteria2-peer-fixture"
SALAMANDER = "hysteria2-salamander-fixture"


def peer_port(line):
    match = re.search(r"udp server started at 127\.0\.0\.1:(\d+)\s*$", line)
    return int(match[1]) if match else None


def run_peer(binary, directory, cert, key, tcp_echo, udp_echo, obfs):
    inbound = {
        "type": "hysteria2", "tag": "peer", "listen": LOOPBACK, "listen_port": 0,
        "users": [{"name": "fixture", "password": PASSWORD}],
        "ignore_client_bandwidth": True,
        "tls": {"enabled": True, "alpn": ["h3"], "certificate_path": str(cert), "key_path": str(key)},
    }
    if obfs:
        inbound["obfs"] = {"type": "salamander", "password": obfs}
    rules = [{
        "network": network, "ip_cidr": [f"{LOOPBACK}/32"], "port": echo.getsockname()[1],
        "action": "route", "outbound": "loopback",
    } for network, echo in (("tcp", tcp_echo), ("udp", udp_echo))]
    peer = {
        "log": {"level": "info"}, "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "loopback"}],
        "route": {"rules": [*rules, {"action": "reject"}]},
    }
    profile = directory / "peer.json"
    profile.write_text(json.dumps(peer), encoding="utf-8")
    return run([str(binary), "run", "-c", str(profile)], peer_port)


def run_cn(binary, directory, port, ca, *, password=PASSWORD, sni=SNI, obfs=None, ports=None):
    node = {
        "name": "edge", "type": "hysteria2", "server": LOOPBACK, "port": port,
        "password": password, "sni": sni, "udp": True,
    }
    if obfs:
        node.update({"obfs": "salamander", "obfs-password": obfs})
    if ports:
        node.update({"ports": ",".join(map(str, ports)), "hop-interval": 5})
    profile = directory / "client.yaml"
    profile.write_text(json.dumps({"proxies": [node], "rules": ["MATCH,edge"]}), encoding="utf-8")
    command = [str(binary), "proxy", "--profile", str(profile), "--listen", f"{LOOPBACK}:0"]
    if ca is not None:
        command.extend(["--tls-ca-cert", str(ca)])
    return run(command, helpers["cn_port"])


def check_rejected(listener, echo, reason):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        reply, _, _ = helpers["socks_request"](stream, 1, helpers["target"](echo.getsockname()[1]))
        assert reply != 0, f"SOCKS CONNECT succeeded with {reason}"
    assert not select.select([echo], [], [], 0.5)[0], f"TCP target was dialed with {reason}"
    print(f"Hysteria 2 rejected {reason} before dialing the target", flush=True)


def main():
    cn = Path(os.environ["CLASHNEXT_TEST_CN"]).resolve(strict=True)
    with (tempfile.TemporaryDirectory(prefix="clashnext-hysteria2-") as temp,
          socket.socket() as tcp_echo, socket.socket(type=socket.SOCK_DGRAM) as udp_echo):
        directory = Path(temp).resolve()
        binary = helpers["fetch_singbox"](directory)
        ca, cert, key = helpers["issue_certificates"](directory)
        for echo in (tcp_echo, udp_echo):
            echo.bind((LOOPBACK, 0))
            echo.settimeout(TIMEOUT)
        tcp_echo.listen(1)
        for mode, obfs in (("plain", None), ("Salamander", SALAMANDER)):
            with run_peer(binary, directory, cert, key, tcp_echo, udp_echo, obfs) as port:
                if obfs is None:
                    for reason, trust, credentials in (
                        ("the wrong password", ca, {"password": "wrong-fixture-password"}),
                        ("an untrusted certificate", None, {}),
                        ("a mismatched server name", ca, {"sni": "wrong.peer.test"}),
                    ):
                        with run_cn(cn, directory, port, trust, **credentials) as listener:
                            check_rejected(listener, tcp_echo, reason)
                # Fresh client and a positive control against the same peer after rejection.
                with run_cn(cn, directory, port, ca, obfs=obfs) as listener:
                    helpers["exercise_tcp"](listener, tcp_echo)
                    helpers["exercise_udp"](listener, udp_echo)
                print(f"Hysteria 2 {mode} TCP and UDP through sing-box v{VERSION}: ok", flush=True)
                if obfs:
                    hopping = runpy.run_path(str(Path(__file__).with_name("hysteria1_peer.py")))
                    with hopping["hopping_relay"](port) as (ports, observed):
                        with run_cn(cn, directory, ports[0], ca, obfs=obfs, ports=ports) as listener:
                            hopping["exercise_hopping"](listener, tcp_echo, observed)
                    print("Hysteria 2 Salamander TCP crossed both UDP ports: ok", flush=True)


if __name__ == "__main__":
    main()
