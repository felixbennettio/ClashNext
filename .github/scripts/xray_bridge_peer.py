"""Exercise the explicit Xray runtime against a separate loopback VLESS peer."""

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
xray = runpy.run_path(str(scripts / "vless_xray_peer.py"))
bridge = runpy.run_path(str(scripts / "ssr_mihomo_peer.py"))
LOOPBACK = xray["LOOPBACK"]
TIMEOUT = xray["TIMEOUT"]


@contextmanager
def client(directory, binary, upstream, routed_port, user):
    profile = directory / "bridge.json"
    profile.write_text(json.dumps({
        "proxies": [{"name": "edge", "type": "vless", "server": LOOPBACK,
                     "port": upstream, "uuid": user, "network": "tcp", "udp": False}],
        "rules": [f"DST-PORT,{routed_port},edge", f"IP-CIDR,{LOOPBACK}/32,DIRECT,no-resolve", "MATCH,REJECT"],
    }), encoding="utf-8")
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--profile", str(profile),
               "--listen", f"{LOOPBACK}:0", "--bridge-xray", str(binary)]
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                          stdin=subprocess.DEVNULL, creationflags=flags) as process:
        output = queue.Queue(maxsize=1)
        threading.Thread(target=lambda: output.put(process.stdout.readline()), daemon=True).start()
        completed = False
        try:
            port = xray["cn_port"](output.get(timeout=TIMEOUT))
            assert port and len(bridge["mihomo_pids"](binary, parent=process.pid)) == 1
            yield port, process.pid
            completed = True
        finally:
            bridge["stop_cn"](process, binary, completed)


def assert_refused(port, echo):
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
        reply, _, _ = xray["socks_request"](stream, 1, xray["target"](echo.getsockname()[1]))
        if reply == 0:
            # A SOCKS acknowledgement can precede remote VLESS authentication.
            try:
                stream.sendall(b"tcp ping")
                assert stream.recv(1) == b""
            except ConnectionError:
                pass
    assert not select.select([echo], [], [], 0.25)[0], "failed compatibility route reached target"


def main():
    with (tempfile.TemporaryDirectory(prefix="cn-xray-runtime-") as temp,
          socket.socket() as routed, socket.socket() as direct):
        directory = Path(temp).resolve()
        peer = xray["fetch_xray"](directory)
        (directory / "worker").mkdir()
        binary = Path(shutil.copy2(peer, directory / "worker" / peer.name))
        routed_port = bridge["listen_tcp"](routed)
        bridge["listen_tcp"](direct)
        with xray["run_xray"](peer, directory, {"network": "raw"}, {"id": xray["USER"]}, (routed_port,)) as upstream:
            with client(directory, binary, upstream, routed_port, xray["USER"]) as (port, pid):
                report = json.loads(subprocess.check_output([
                    os.environ["CLASHNEXT_TEST_CN"], "doctor", "--profile", str(directory / "bridge.json"),
                    "--bridge-xray", str(binary),
                ], timeout=TIMEOUT))
                assert report["checks"]["outbounds"]["engines"] == [
                    {"engine": "Xray", "status": "observed", "version": "25.10.15"}
                ]
                print("Doctor observed pinned Xray 25.10.15", flush=True)
                xray["exercise_tcp"](port, routed)
                xray["exercise_tcp"](port, direct)
                bridge["kill_bridge"](binary, pid)
                assert_refused(port, routed)
                xray["exercise_tcp"](port, direct)
            print("Explicit Xray runtime: VLESS TCP, worker exit and independent DIRECT passed", flush=True)
            with client(directory, binary, upstream, routed_port, "4d6264a0-9e00-49ee-af62-5e33dcc31df3") as (port, _):
                assert_refused(port, routed)
                xray["exercise_tcp"](port, direct)
            assert not bridge["mihomo_pids"](binary)
            print("Explicit Xray runtime: wrong UUID rejected before target, worker cleanup passed", flush=True)


if __name__ == "__main__":
    main()
