"""Exercise native Hysteria 2 TCP, UDP and verified TLS against the pinned sing-box peer."""

import json
import os
import re
import runpy
import select
import socket
import tempfile
import time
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


def run_peer(binary, directory, cert, key, tcp_echo, udp_echo, obfs, *,
             down_mbps=0, ignore_client_bandwidth=True):
    inbound = {
        "type": "hysteria2", "tag": "peer", "listen": LOOPBACK, "listen_port": 0,
        "users": [{"name": "fixture", "password": PASSWORD}],
        "ignore_client_bandwidth": ignore_client_bandwidth,
        "down_mbps": down_mbps, "up_mbps": 16,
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


def run_cn(binary, directory, port, ca, *, password=PASSWORD, sni=SNI, obfs=None, ports=None, up=None, down=None):
    node = {
        "name": "edge", "type": "hysteria2", "server": LOOPBACK, "port": port,
        "password": password, "sni": sni, "udp": True,
    }
    if up is not None:
        node["up"] = up
    if down is not None:
        node["down"] = down
    if obfs:
        node.update({"obfs": "salamander", "obfs-password": obfs})
    if ports:
        node.update({"ports": ",".join(map(str, ports)), "hop-interval": 5})
    profile = directory / "client.yaml"
    profile.write_text(json.dumps({"proxies": [node], "rules": ["MATCH,edge"]}), encoding="utf-8")
    command = [str(binary), "proxy", "serve", "--sandbox-loopback", "--profile", str(profile), "--listen", f"{LOOPBACK}:0"]
    if ca is not None:
        command.extend(["--tls-ca-cert", str(ca)])
    return run(command, helpers["cn_port"])


def check_rejected(listener, echo, reason):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        reply, _, _ = helpers["socks_request"](stream, 1, helpers["target"](echo.getsockname()[1]))
        assert reply != 0, f"SOCKS CONNECT succeeded with {reason}"
    assert not select.select([echo], [], [], 0.5)[0], f"TCP target was dialed with {reason}"
    print(f"Hysteria 2 rejected {reason} before dialing the target", flush=True)


def measure_transfers(listener, echo):
    payload = bytes(range(256)) * 2048
    durations = []
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as client:
        reply, _, _ = helpers["socks_request"](client, 1, helpers["target"](echo.getsockname()[1]))
        assert reply == 0
        client.sendall(b"!")
        upstream, _ = echo.accept()
        with upstream:
            upstream.settimeout(TIMEOUT)
            assert helpers["read_exact"](upstream, 1) == b"!"
            for sender, receiver in ((client, upstream), (upstream, client)):
                start = time.monotonic()
                sender.sendall(payload)
                assert helpers["read_exact"](receiver, len(payload)) == payload
                durations.append(time.monotonic() - start)
    return durations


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
                if obfs is None:
                    # The peer requests auto, overriding even an explicit 1 Mbps client upload.
                    with run_cn(cn, directory, port, ca, up=1, down=1) as listener:
                        auto = measure_transfers(listener, tcp_echo)
                if obfs:
                    hopping = runpy.run_path(str(Path(__file__).with_name("hysteria1_peer.py")))
                    with hopping["hopping_relay"](port) as (ports, observed):
                        with run_cn(cn, directory, ports[0], ca, obfs=obfs, ports=ports) as listener:
                            hopping["exercise_hopping"](listener, tcp_echo, observed)
                    print("Hysteria 2 Salamander TCP crossed both UDP ports: ok", flush=True)

        with run_peer(binary, directory, cert, key, tcp_echo, udp_echo, None, down_mbps=1) as port:
            with run_cn(cn, directory, port, ca, up=16) as listener:
                check_rejected(listener, tcp_echo, "unknown client RX on a fixed-rate-only peer")
            with run_cn(cn, directory, port, ca, up=16, down="1 Mbps") as listener:
                fixed = measure_transfers(listener, tcp_echo)
                helpers["exercise_udp"](listener, udp_echo)
            for direction, elapsed, baseline in zip(("upload", "download"), fixed, auto):
                print(f"Hysteria 2 {direction}, 512 KiB: fixed={elapsed:.2f}s, "
                      f"auto={baseline:.2f}s (sing-box v{VERSION})", flush=True)
                # Upload is limited by the peer's RX and download by the client's RX.
                # Both take about 4.2s at 1 Mbps, with room for burst credit and CI jitter.
                assert 3 <= elapsed <= 20 and elapsed > 1.5 * baseline, direction

        # With a zero server RX and client bandwidth enabled, the client picks its own upload.
        with run_peer(binary, directory, cert, key, tcp_echo, udp_echo, None,
                      ignore_client_bandwidth=False) as port:
            with run_cn(cn, directory, port, ca, up=1, down=16) as listener:
                upload, _ = measure_transfers(listener, tcp_echo)
                print(f"Hysteria 2 upload, 512 KiB: server RX=0, client up=1 Mbps, "
                      f"elapsed={upload:.2f}s", flush=True)
                assert 3 <= upload <= 20 and upload > 1.5 * auto[0]


if __name__ == "__main__":
    main()
