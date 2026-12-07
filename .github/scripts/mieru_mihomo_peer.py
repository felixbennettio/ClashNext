"""CI interop test for cn -> Mihomo v1.19.15 -> Mieru v3.20.0 over TCP.

Ubuntu/Windows x64 CI, with Go >=1.20, Python 3.12 and a Mieru-capable
CLASHNEXT_TEST_CN built with --features direct_edition:

    python -m pip install psutil==7.0.0 cryptography==45.0.8 cffi==2.0.0 pycparser==2.23
    python -I .github/scripts/mieru_mihomo_peer.py
"""

import json
import os
import queue
import runpy
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import psutil


scripts = Path(__file__).resolve().parent
shared = runpy.run_path(str(scripts / "ssr_mihomo_peer.py"))
LOOPBACK = shared["LOOPBACK"]
TIMEOUT = shared["TIMEOUT"]
PASSWORD = "mieru-peer-fixture"


def peer_port(peer):
    # Mux.Start binds asynchronously. Discover the kernel-assigned port without
    # sending an unauthenticated probe that could contaminate the bad-key count.
    process = psutil.Process(peer.pid)
    deadline = time.monotonic() + TIMEOUT
    while peer.poll() is None and time.monotonic() < deadline:
        listeners = [c for c in process.net_connections(kind="inet")
                     if c.status == psutil.CONN_LISTEN]
        if listeners:
            assert len(listeners) == 1 and listeners[0].laddr.ip == LOOPBACK, listeners
            return listeners[0].laddr.port
        time.sleep(0.05)
    raise RuntimeError(f"Mieru peer did not bind to loopback (exit {peer.poll()})")


@contextmanager
def run_cn(directory, binary, upstream, ports, password):
    profile = directory / "mieru.json"
    profile.write_text(json.dumps({
        "proxies": [{"name": "edge", "type": "mieru", "server": LOOPBACK,
                     "port": upstream, "transport": "TCP", "username": "fixture",
                     "password": password, "udp": True}],
        "rules": [*(f"DST-PORT,{port},edge" for port in sorted(set(ports))), "MATCH,REJECT"],
    }), encoding="utf-8")
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
               "--profile", profile, "--engine", "mihomo", "--engine-bin", binary]
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    with subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                          text=True, encoding="utf-8", creationflags=flags) as cn:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(cn.stdout.readline()), daemon=True).start()
        completed = False
        try:
            line = ready.get(timeout=TIMEOUT)
            port = shared["cn_port"](line)
            assert port, f"cn did not report readiness: {line!r}"
            assert len(shared["mihomo_pids"](binary, parent=cn.pid)) == 1, "missing Mihomo bridge"
            yield port
            completed = True
        finally:
            shared["stop_cn"](cn, binary, completed)


def bad_tcp(port, target_port):
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
        reply, _, _ = shared["socks_request"](stream, 1, shared["target"](target_port))
        if reply == 0:
            # The bridge can acknowledge CONNECT before upstream authentication.
            try:
                stream.sendall(b"tcp ping")
                assert not stream.recv(1), "wrong password returned TCP data"
            except (ConnectionError, TimeoutError):
                pass


def bad_udp(port, echo):
    with (socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client):
        reply, host, relay = shared["socks_request"](control, 3, b"\x01" + bytes(6))
        assert (reply, host) == (0, socket.inet_aton(LOOPBACK)) and relay > 0
        client.connect((LOOPBACK, relay))
        client.send(bytes(3) + shared["target"](echo.getsockname()[1]) + b"udp ping")
        assert not select.select([client, echo], [], [], 3)[0], "wrong password relayed UDP"


def run_case(directory, binary, server, case):
    with (socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp):
        for echo in (tcp, udp):
            echo.bind((LOOPBACK, 0))
            echo.settimeout(TIMEOUT)
        tcp.listen(1)
        ports = [echo.getsockname()[1] for echo in (tcp, udp)]
        report = directory / f"{case}.json"
        with subprocess.Popen([server, *map(str, ports), report], stdin=subprocess.PIPE) as peer:
            try:
                upstream = peer_port(peer)
                password = PASSWORD if case == "good" else PASSWORD + "-wrong"
                with run_cn(directory, binary, upstream, ports, password) as port:
                    if case == "good":
                        shared["exercise_tcp"](port, tcp)
                        shared["exercise_udp"](port, udp)
                    elif case == "bad-tcp":
                        bad_tcp(port, ports[0])
                    else:
                        bad_udp(port, udp)
                # Keep the echo sockets open through bridge shutdown. A queued
                # connect/datagram reveals even a fallback that returned no data.
                if case != "good":
                    assert not select.select([tcp, udp], [], [], 0.25)[0], "traffic reached echo target"
                peer.stdin.close()
                assert peer.wait(timeout=TIMEOUT) == 0, "Mieru peer exited unsuccessfully"
            finally:
                if peer.poll() is None:
                    peer.kill()
                    peer.wait(timeout=TIMEOUT)
        stats = json.loads(report.read_text(encoding="utf-8"))
        if case == "good":
            assert stats["tcp"] == stats["udp"] == 1, f"missing authenticated round trip: {stats}"
        else:
            assert stats["sessions"] == 0 and stats["bad_keys"] > 0, f"missing peer rejection: {stats}"
        print(f"Mieru via Mihomo {shared['VERSION']} {case}: ok", flush=True)


def main():
    if os.environ.get("CI") != "true":
        raise SystemExit("Run the Mieru fixture on CI")
    assert shared["VERSION"] == "v1.19.15", "review Mieru fixture before updating the bridge pin"
    with tempfile.TemporaryDirectory(prefix="clashnext-mieru-") as temp:
        directory = Path(temp).resolve()
        binary = shared["fetch_mihomo"](directory)
        server = directory / ("mieru-peer.exe" if sys.platform == "win32" else "mieru-peer")
        subprocess.run(["go", "build", "-mod=readonly", "-buildvcs=false", "-o", server, "."],
                       cwd=scripts / "mieru_peer", check=True, timeout=300,
                       env={**os.environ, "GOWORK": "off", "CGO_ENABLED": "0"})
        for case in ("good", "bad-tcp", "bad-udp"):
            run_case(directory, binary, server, case)


if __name__ == "__main__":
    main()
