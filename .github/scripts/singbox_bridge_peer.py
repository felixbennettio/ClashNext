"""Exercise the explicit Sing-box engine backend over TCP and UDP against a loopback VMess TLS peer."""

import json
import os
import queue
import runpy
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

scripts = Path(__file__).parent
vmess = runpy.run_path(str(scripts / "vmess_singbox_peer.py"))
bridge = runpy.run_path(str(scripts / "ssr_mihomo_peer.py"))
xray_peer = runpy.run_path(str(scripts / "xray_bridge_peer.py"))
LOOPBACK = vmess["LOOPBACK"]
TIMEOUT = vmess["TIMEOUT"]
http_ctrl = xray_peer["http_ctrl"]


@contextmanager
def client(directory, binary, ca, upstream, routed_ports, user):
    profile = directory / "singbox-bridge.json"
    profile.write_text(json.dumps({
        "proxies": [{
            "name": "edge",
            "type": "vmess",
            "server": LOOPBACK,
            "port": upstream,
            "uuid": user,
            "alterId": 0,
            "cipher": "auto",
            "tls": True,
            "servername": vmess["SNI"],
            "udp": True,
        }],
        "rules": [
            *(f"DST-PORT,{p},edge" for p in sorted(set(routed_ports))),
            f"IP-CIDR,{LOOPBACK}/32,DIRECT,no-resolve",
            "MATCH,REJECT",
        ],
    }), encoding="utf-8")
    command = [
        os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve",
        "--sandbox-loopback",
        "--profile", str(profile),
        "--listen", f"{LOOPBACK}:0",
        "--http-controller", f"{LOOPBACK}:0",
        "--control", f"{LOOPBACK}:0",
        "--tls-ca-cert", str(ca),
        "--engine", "sing-box",
        "--engine-bin", str(binary),
    ]
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                          stdin=subprocess.DEVNULL, creationflags=flags) as process:
        output = queue.Queue(maxsize=1)
        threading.Thread(target=lambda: output.put(process.stdout.readline()), daemon=True).start()
        completed = False
        try:
            line = output.get(timeout=TIMEOUT)
            port = vmess["cn_port"](line)
            ready = json.loads(line)
            http_host, http_port = ready["http_controller"].rsplit(":", 1)
            ctrl_host, ctrl_port = ready["control"].rsplit(":", 1)
            assert http_host == LOOPBACK and ctrl_host == LOOPBACK
            assert port and len(bridge["mihomo_pids"](binary, parent=process.pid)) == 1
            yield port, int(http_port), int(ctrl_port), process.pid
            completed = True
        finally:
            bridge["stop_cn"](process, binary, completed)


def assert_tcp_refused(port, echo):
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
        reply, _, _ = vmess["socks_request"](stream, 1, vmess["target"](echo.getsockname()[1]))
        if reply == 0:
            try:
                stream.sendall(b"tcp ping")
                assert stream.recv(1) == b""
            except ConnectionError:
                pass
    assert not select.select([echo], [], [], 0.25)[0], "failed Sing-box route reached TCP target"


def main():
    with (tempfile.TemporaryDirectory(prefix="cn-singbox-runtime-") as temp,
          socket.socket() as routed_tcp,
          socket.socket(type=socket.SOCK_DGRAM) as routed_udp,
          socket.socket() as direct_tcp,
          socket.socket(type=socket.SOCK_DGRAM) as direct_udp):
        directory = Path(temp).resolve()
        peer_bin = vmess["fetch_singbox"](directory)
        (directory / "worker").mkdir()
        worker_bin = Path(shutil.copy2(peer_bin, directory / "worker" / peer_bin.name))
        ca, cert, key = vmess["issue_certificates"](directory)

        routed_tcp_port = bridge["listen_tcp"](routed_tcp)
        bridge["listen_tcp"](direct_tcp)
        for sock in (routed_udp, direct_udp):
            sock.bind((LOOPBACK, 0))
            sock.settimeout(TIMEOUT)
        routed_udp_port = routed_udp.getsockname()[1]

        peer_cfg = {
            "log": {"level": "info"},
            "inbounds": [{
                "type": "vmess",
                "tag": "peer-fixture",
                "listen": LOOPBACK,
                "listen_port": 0,
                "users": [{"name": "fixture", "uuid": vmess["USER"], "alterId": 0}],
                "tls": {"enabled": True, "certificate_path": str(cert), "key_path": str(key)},
            }],
            "outbounds": [{"type": "direct", "tag": "loopback"}],
            "route": {"rules": [{
                "ip_cidr": ["127.0.0.1/32"],
                "port": [routed_tcp_port, routed_udp_port],
                "action": "route",
                "outbound": "loopback",
            }, {"action": "reject"}]},
        }
        peer_path = directory / "peer.json"
        peer_path.write_text(json.dumps(peer_cfg), encoding="utf-8")

        with vmess["run"]([str(peer_bin), "run", "-c", str(peer_path)], vmess["peer_port"]) as upstream:
            routed_ports = (routed_tcp_port, routed_udp_port)
            with client(directory, worker_bin, ca, upstream, routed_ports, vmess["USER"]) as (
                port, http_port, ctrl_port, pid
            ):
                report = json.loads(subprocess.check_output([
                    os.environ["CLASHNEXT_TEST_CN"], "doctor",
                    "--profile", str(directory / "singbox-bridge.json"),
                    "--control", f"{LOOPBACK}:{ctrl_port}",
                    "--tls-ca-cert", str(ca),
                    "--engine", "sing-box",
                    "--engine-bin", str(worker_bin),
                ], timeout=TIMEOUT))
                assert report["checks"]["outbounds"]["engines"] == [
                    {"engine": "sing-box", "status": "observed", "version": vmess["VERSION"]}
                ]
                assert report["checks"]["controller"]["engine"] == "sing-box"
                print(f"Doctor observed pinned sing-box {vmess['VERSION']}", flush=True)

                assert http_ctrl(http_port, "GET", "/configs") == (
                    200, {"mode": "rule", "allow-lan": False, "engine": "sing-box"}
                )
                assert http_ctrl(http_port, "PUT", "/configs", b'{"payload":"rules: [MATCH,DIRECT]"}')[0] == 400
                with socket.create_connection((LOOPBACK, ctrl_port), timeout=TIMEOUT) as ctrl_sock:
                    ctrl_sock.sendall(b'{"op":"stats"}\n')
                    with ctrl_sock.makefile("r", encoding="utf-8") as reader:
                        stats_line = json.loads(reader.readline())
                    assert (
                        stats_line["ok"] is True
                        and stats_line["mode"] == "rule"
                        and stats_line["engine"] == "sing-box"
                    )

                vmess["exercise_tcp"](port, routed_tcp)
                vmess["exercise_udp"](port, routed_udp)
                vmess["exercise_tcp"](port, direct_tcp)
                vmess["exercise_udp"](port, direct_udp)

                bridge["kill_bridge"](worker_bin, pid)
                assert_tcp_refused(port, routed_tcp)
                bridge["check_udp_unavailable"](port, routed_udp)
                vmess["exercise_tcp"](port, direct_tcp)
                vmess["exercise_udp"](port, direct_udp)
            print("Explicit Sing-box runtime: VMess TLS TCP/UDP, live controllers, worker exit and independent DIRECT passed", flush=True)

            with client(
                directory, worker_bin, ca, upstream, routed_ports,
                "4d6264a0-9e00-49ee-af62-5e33dcc31df3",
            ) as (port, _, _, _):
                assert_tcp_refused(port, routed_tcp)
                bridge["check_udp_unavailable"](port, routed_udp)
                vmess["exercise_tcp"](port, direct_tcp)
            assert not bridge["mihomo_pids"](worker_bin)
            print("Explicit Sing-box runtime: wrong UUID rejected before target, worker cleanup passed", flush=True)


if __name__ == "__main__":
    main()
