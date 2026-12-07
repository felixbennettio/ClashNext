"""Exercise SSH direct-tcpip through the cn proxy serve process against Paramiko."""

import json
import os
import queue
import socket
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
from pathlib import Path

import paramiko


TARGET = ("echo.test", 8080)
USERNAME = "fixture-user"
PASSWORD = "fixture-password"
TIMEOUT = 15


class Peer(paramiko.ServerInterface):
    def __init__(self, user_key):
        self.user_key = user_key
        self.attempts = []
        self.destinations = []

    def get_allowed_auths(self, _username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        self.attempts.append("password")
        if (username, password) == (USERNAME, PASSWORD):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.attempts.append("publickey")
        if username == USERNAME and key == self.user_key:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_direct_tcpip_request(self, _channel_id, _origin, destination):
        self.destinations.append(destination)
        if destination == TARGET:
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def read_exact(stream, size):
    result = bytearray()
    while len(result) < size:
        data = stream.recv(size - len(result))
        if not data:
            raise AssertionError("unexpected EOF from peer")
        result.extend(data)
    return bytes(result)


def serve(listener, host_key, peer, expect_forwarding, client_done):
    connection, _ = listener.accept()
    with connection, paramiko.Transport(connection) as transport:
        transport.add_server_key(host_key)
        transport.start_server(server=peer)
        channel = transport.accept(TIMEOUT)
        if not expect_forwarding:
            assert channel is None
            return
        assert channel is not None
        channel.settimeout(TIMEOUT)
        assert read_exact(channel, 8) == b"tcp ping"
        assert channel.recv(1) == b""
        channel.sendall(b"tcp pong")
        channel.shutdown_write()
        # Keep the transport open until the SOCKS client reads the response.
        # Transport teardown owns the channel after the client closes.
        assert client_done.wait(TIMEOUT), "client did not finish reading"


def exercise_proxy(port, expected_reply):
    with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT) as stream:
        stream.sendall(bytes((5, 1, 0)))
        assert read_exact(stream, 2) == bytes((5, 0))
        host = TARGET[0].encode("ascii")
        request = bytes((5, 1, 0, 3, len(host))) + host + TARGET[1].to_bytes(2, "big")
        stream.sendall(request)
        version, reply, reserved, addr_type = read_exact(stream, 4)
        assert (version, reply, reserved) == (5, expected_reply, 0)
        read_exact(stream, {1: 4, 4: 16}[addr_type] + 2)
        if reply == 0:
            stream.sendall(b"tcp ping")
            stream.shutdown(socket.SHUT_WR)
            assert read_exact(stream, 8) == b"tcp pong"


def run_case(host_key, pinned_key, user_key, auth_config, attempts, stdout_dir):
    peer = Peer(user_key)
    forwarding = bool(attempts) and auth_config.get("password") != "wrong-password"
    with (
        socket.socket() as listener,
        ThreadPoolExecutor(max_workers=1) as worker,
    ):
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(TIMEOUT)
        config = {
            "proxies": [{
                "name": "ssh-test",
                "type": "ssh",
                "server": "127.0.0.1",
                "port": listener.getsockname()[1],
                "username": USERNAME,
                "host-key": [f"{pinned_key.get_name()} {pinned_key.get_base64()}"],
                **auth_config,
            }],
            "rules": ["MATCH,ssh-test"],
        }
        config_path = stdout_dir / "ssh.yaml"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        executable = os.environ["CLASHNEXT_TEST_CN"]
        with subprocess.Popen(
            [executable, "proxy", "serve", "--sandbox-loopback", "--listen", "127.0.0.1:0", "--profile", str(config_path)],
            stdout=subprocess.PIPE,
            text=True,
        ) as proxy:
            readiness = queue.Queue(maxsize=1)
            threading.Thread(target=lambda: readiness.put(proxy.stdout.readline()), daemon=True).start()
            try:
                address = json.loads(readiness.get(timeout=TIMEOUT))["listening"]
                host, port = address.rsplit(":", 1)
                assert host == "127.0.0.1"
                client_done = threading.Event()
                result = worker.submit(serve, listener, host_key, peer, forwarding, client_done)
                try:
                    exercise_proxy(int(port), 0 if forwarding else 2)
                finally:
                    client_done.set()
                result.result(timeout=TIMEOUT)
            finally:
                proxy.kill()
    assert bool(peer.attempts) == bool(attempts)
    assert set(peer.attempts) == set(attempts)
    assert peer.destinations == ([TARGET] if forwarding else [])


def main():
    host_key = paramiko.RSAKey.generate(2048)
    untrusted_key = paramiko.RSAKey.generate(2048)
    user_key = paramiko.RSAKey.generate(2048)
    pem = StringIO()
    user_key.write_private_key(pem)
    with tempfile.TemporaryDirectory(prefix="clashnext-ssh-") as temp:
        directory = Path(temp)
        scenarios = [
            ("password forwarding and half-close", host_key, {"password": PASSWORD}, ["password"]),
            ("private key forwarding", host_key, {"private-key": pem.getvalue()}, ["publickey"]),
            ("wrong password", host_key, {"password": "wrong-password"}, ["password"]),
            ("wrong host key before authentication", untrusted_key, {"password": PASSWORD}, []),
        ]
        for description, pin, auth, attempts in scenarios:
            run_case(host_key, pin, user_key, auth, attempts, directory)
            print(f"SSH {description}: ok", flush=True)


if __name__ == "__main__":
    main()
