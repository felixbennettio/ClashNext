# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise cn's desktop Snell bridge against a one-exchange IPv4 loopback peer.

The peer implements only the wire records needed for these fixture messages.
It never dials an address supplied by the client. Mihomo runs as an external
client process, using the verified release fetched by the SSR fixture helper.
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
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from nacl.pwhash import argon2id


ssr = runpy.run_path(str(Path(__file__).with_name("ssr_mihomo_peer.py")))
LOOPBACK = ssr["LOOPBACK"]
TIMEOUT = ssr["TIMEOUT"]
read_exact = ssr["read_exact"]
socks_request = ssr["socks_request"]
target = ssr["target"]
PSK = "snell-loopback-peer"
WRONG_PSK = "snell-wrong-credential"


class Records:
    """AEAD record state for a single direction on a fresh connection."""

    def __init__(self, version, psk, salt):
        # All versions derive 32 bytes. AES uses the first 16 of that result.
        key = argon2id.kdf(32, psk.encode("ascii"), salt, opslimit=3, memlimit=8 * 1024)
        self.cipher = ChaCha20Poly1305(key) if version == 1 else AESGCM(key[:16])
        self.sequence = 0

    def nonce(self):
        nonce = self.sequence.to_bytes(12, "little")
        self.sequence += 1
        return nonce

    def length(self, encrypted):
        value = int.from_bytes(self.cipher.decrypt(self.nonce(), encrypted, None), "big")
        assert 0 < value <= 0x3fff, "unexpected Snell record length"
        return value

    def body(self, stream, size):
        return self.cipher.decrypt(self.nonce(), read_exact(stream, size + 16), None)

    def read(self, stream):
        return self.body(stream, self.length(read_exact(stream, 18)))

    def encode(self, data):
        length = self.cipher.encrypt(self.nonce(), len(data).to_bytes(2, "big"), None)
        return length + self.cipher.encrypt(self.nonce(), data, None)


def serve(listener, target_port, version, udp, wrong_psk):
    host = LOOPBACK.encode("ascii")
    port = target_port.to_bytes(2, "big")
    command = 5 if version == 2 else 1
    header = (b"\x01\x06\x00" if udp else
              bytes((1, command, 0, len(host))) + host + port)
    stream, address = listener.accept()
    with stream:
        assert address[0] == LOOPBACK
        stream.settimeout(TIMEOUT)
        salt = read_exact(stream, 16)
        incoming = Records(version, PSK, salt)
        if wrong_psk:
            encrypted_length = read_exact(stream, 18)
            try:
                incoming.length(encrypted_length)
            except InvalidTag:
                # Distinguish use of the configured wrong PSK from corrupt or missing traffic.
                probe = Records(version, WRONG_PSK, salt)
                assert probe.body(stream, probe.length(encrypted_length)) == header
                return
            raise AssertionError("peer authenticated a client configured with the wrong PSK")

        assert incoming.read(stream) == header, "wrong Snell command or destination"
        if udp:
            endpoint = socket.inet_aton(LOOPBACK) + port
            request = incoming.read(stream)
            prefix = b"\x01\x00\x04" + endpoint
            assert request == prefix + b"udp ping", "wrong Snell UDP destination or payload"
            with socket.socket(type=socket.SOCK_DGRAM) as echo:
                echo.settimeout(TIMEOUT)
                echo.connect((LOOPBACK, target_port))
                echo.send(request[len(prefix):])
                response = echo.recv(512)
            assert response == b"udp pong"
            response = b"\x04" + endpoint + response
        else:
            # TCP payload can span more than one authenticated record.
            request = bytearray()
            while len(request) < len(b"tcp ping"):
                request.extend(incoming.read(stream))
            assert request == b"tcp ping"
            with socket.create_connection((LOOPBACK, target_port), timeout=TIMEOUT) as echo:
                echo.sendall(request)
                response = read_exact(echo, len(b"tcp pong"))
            assert response == b"tcp pong"

        salt = os.urandom(16)
        outgoing = Records(version, PSK, salt)
        stream.sendall(salt + outgoing.encode(b"\x00") + outgoing.encode(response))


@contextmanager
def run_cn(directory, binary, peer_port, target_port, version, udp, wrong_psk, *, psk=PSK, udp_mode=None):
    profile = directory / "snell.yaml"
    node = {"name": "edge", "type": "snell", "server": LOOPBACK, "port": peer_port,
            "version": version, "psk": WRONG_PSK if wrong_psk else psk, "udp": udp}
    if udp_mode is not None:
        node["udp-mode"] = udp_mode
    profile.write_text(json.dumps({
        "proxies": [node],
        "rules": [f"DST-PORT,{target_port},edge", "MATCH,REJECT"],
    }), encoding="utf-8")
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
               "--profile", str(profile)]
    if binary is None:
        with ssr["helpers"]["run"](command, ssr["cn_port"]) as port:
            yield port
        return
    command.extend(["--engine", "mihomo", "--engine-bin", str(binary)])
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8", creationflags=flags) as proxy:
        readiness = queue.Queue(maxsize=1)
        completed = False
        try:
            threading.Thread(target=lambda: readiness.put(proxy.stdout.readline()), daemon=True).start()
            line = readiness.get(timeout=TIMEOUT)
            port = ssr["cn_port"](line)
            assert port, f"cn did not report a loopback port: {line!r}"
            assert len(ssr["mihomo_pids"](binary, parent=proxy.pid)) == 1, "expected a Mihomo child"
            yield port
            completed = True
        finally:
            ssr["stop_cn"](proxy, binary, completed)


def blocked(port, echo, peer, udp):
    destination = target(echo.getsockname()[1])
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as control:
        if udp:
            reply, host, relay = socks_request(control, 3, b"\x01" + bytes(6))
            assert (reply, host) == (0, socket.inet_aton(LOOPBACK)) and relay > 0
            with socket.socket(type=socket.SOCK_DGRAM) as client:
                client.bind((LOOPBACK, 0))
                client.sendto(bytes(3) + destination + b"udp ping", (LOOPBACK, relay))
                peer.result(timeout=TIMEOUT)
                assert not select.select([echo, client], [], [], 1)[0], "wrong-PSK UDP leaked traffic"
        else:
            reply, _, _ = socks_request(control, 1, destination)
            if reply == 0:
                # The local SOCKS bridge can acknowledge before Snell authenticates.
                try:
                    control.sendall(b"tcp ping")
                    assert control.recv(1) == b"", "wrong-PSK TCP returned data"
                except ConnectionError:
                    pass
            peer.result(timeout=TIMEOUT)
            assert not select.select([echo], [], [], 1)[0], "wrong-PSK TCP reached target"


def run_case(directory, binary, version, udp, wrong_psk):
    transport = "UDP" if udp else "TCP"
    check = "wrong PSK / no fallback" if wrong_psk else "echo"
    engine_label = "rust-native" if binary is None else f"Mihomo {ssr['VERSION']}"
    print(f"Snell v{version} {transport} {check} through {engine_label}", flush=True)
    with (socket.socket() as listener,
          socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as echo,
          ThreadPoolExecutor(max_workers=1) as worker):
        peer_port = ssr["listen_tcp"](listener)
        echo.bind((LOOPBACK, 0))
        echo.settimeout(TIMEOUT)
        if not udp:
            echo.listen(1)
        target_port = echo.getsockname()[1]
        with run_cn(directory, binary, peer_port, target_port, version, udp, wrong_psk) as port:
            peer = worker.submit(serve, listener, target_port, version, udp, wrong_psk)
            if wrong_psk:
                blocked(port, echo, peer, udp)
            else:
                ssr["exercise_udp" if udp else "exercise_tcp"](port, echo)
                peer.result(timeout=TIMEOUT)


def main():
    with tempfile.TemporaryDirectory(prefix="clashnext-snell-") as temp:
        directory = Path(temp).resolve()
        for version, udp in ((1, False), (2, False), (3, False), (3, True)):
            for wrong_psk in (False, True):
                run_case(directory, None, version, udp, wrong_psk)
        binary = ssr["fetch_mihomo"](directory)
        run_case(directory, binary, 3, True, False)
    print("Snell loopback native and Mihomo engine cases passed", flush=True)


if __name__ == "__main__":
    main()
