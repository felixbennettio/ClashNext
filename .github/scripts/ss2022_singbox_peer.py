"""Exercise native SS-2022 multiuser TCP and UDP against the pinned sing-box peer."""

import base64
import errno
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
TIMEOUT = helpers["TIMEOUT"]


def run_cn(directory, method, port, server_key, user_key):
    profile = directory / "cn.json"
    profile.write_text(json.dumps({
        "outbounds": [{
            "type": "shadowsocks", "tag": "edge", "server": LOOPBACK, "server_port": port,
            "method": method, "password": f"{server_key}:{user_key}",
        }],
        "route": {"final": "edge"},
    }), encoding="utf-8")
    return helpers["run"]([os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
                           "--format", "singbox", "--profile", str(profile)], helpers["cn_port"])


def reject_tcp(listener, echo):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        reply, _, _ = helpers["socks_request"](stream, 1, helpers["target"](echo.getsockname()[1]))
        if reply == 0:
            # SS can acknowledge local CONNECT before the peer authenticates the request.
            try:
                stream.sendall(b"rejected TCP probe")
                try:
                    stream.shutdown(socket.SHUT_WR)
                except OSError as exc:
                    # Linux can finish the peer's close before this half-close.
                    if exc.errno != errno.ENOTCONN:
                        raise
                assert stream.recv(1) == b"", "rejected TCP probe received data"
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass
        assert not select.select([echo], [], [], 1)[0], "rejected credentials reached TCP target"


def reject_udp(listener, echo):
    with (socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client):
        reply, host, port = helpers["socks_request"](control, 3, b"\x01" + bytes(6))
        assert (reply, host) == (0, socket.inet_aton(LOOPBACK)) and port > 0
        client.connect((LOOPBACK, port))
        client.send(bytes(3) + helpers["target"](echo.getsockname()[1]) + b"rejected UDP probe")
        assert not select.select([echo, client], [], [], 1)[0], "rejected UDP probe was forwarded"


def run_case(binary, directory, key_size, network):
    method = f"2022-blake3-aes-{key_size * 8}-gcm"
    server, alice, bob, unknown = (base64.b64encode(bytes([i]) * key_size).decode("ascii")
                                   for i in range(1, 5))
    tcp = network == "tcp"
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as echo:
        echo.bind((LOOPBACK, 0))
        echo.settimeout(TIMEOUT)
        if tcp:
            echo.listen(4)
        # Use one transport per ephemeral listener. TCP and UDP may get different ports at :0.
        peer = directory / "peer.json"
        peer.write_text(json.dumps({
            "log": {"level": "info"},
            "inbounds": [{
                "type": "shadowsocks", "tag": "peer", "listen": LOOPBACK, "listen_port": 0,
                "network": network, "method": method, "password": server,
                "users": [{"name": "alice", "password": alice}, {"name": "bob", "password": bob}],
            }],
            "outbounds": [{"type": "direct", "tag": "loopback"}],
            "route": {"rules": [{
                "ip_cidr": ["127.0.0.1/32"], "port": [echo.getsockname()[1]], "network": network,
                "action": "route", "outbound": "loopback",
            }, {"action": "reject"}]},
        }), encoding="utf-8")

        def peer_port(line):
            match = re.search(rf"{network} server started at 127\.0\.0\.1:(\d+)\s*$", line)
            return int(match[1]) if match else None

        exercise = helpers[f"exercise_{network}"]
        reject = reject_tcp if tcp else reject_udp
        with helpers["run"]([str(binary), "run", "-c", str(peer)], peer_port) as port:
            with run_cn(directory, method, port, server, alice) as listener:
                exercise(listener, echo)
            for reason, identity, user in (("unknown user", server, unknown),
                                           ("wrong server key", unknown, alice)):
                with run_cn(directory, method, port, identity, user) as listener:
                    reject(listener, echo)
                print(f"{method} {network} {reason} did not reach target", flush=True)
            # Verify a second authorized user still forwards through the same peer and target.
            with run_cn(directory, method, port, server, bob) as listener:
                exercise(listener, echo)
            print(f"{method} {network} forwarded for both users", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="clashnext-ss2022-") as temp:
        directory = Path(temp)
        binary = helpers["fetch_singbox"](directory)
        for key_size in (16, 32):
            for network in ("tcp", "udp"):
                run_case(binary, directory, key_size, network)


if __name__ == "__main__":
    main()
