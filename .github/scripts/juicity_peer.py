"""Exercise TCP and UDP forwarding against a pinned Juicity server process."""

import errno
import hashlib
import io
import json
import os
import runpy
import select
import socket
import stat
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

helpers = runpy.run_path(str(Path(__file__).with_name("vmess_singbox_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
SNI = helpers["SNI"]
USER = helpers["USER"]
TIMEOUT = helpers["TIMEOUT"]
issue_certificates = helpers["issue_certificates"]
run = helpers["run"]
cn_port = helpers["cn_port"]
exercise_tcp = helpers["exercise_tcp"]
exercise_udp = helpers["exercise_udp"]
socks_request = helpers["socks_request"]
read_exact = helpers["read_exact"]
target = helpers["target"]

VERSION = "0.5.0"
PASSWORD = "juicity-peer-fixture"
RELEASES = {
    "linux": (
        "juicity-linux-x86_64.zip", 12205602,
        "c0c11e8691e6a16b42de7c7a02d83a616fef79e574a88cc3765045c0b91b1e66",
    ),
    "win32": (
        "juicity-windows-x86_64.zip", 12379257,
        "d4b7b5c6cd18ef62fe31e899dd32cdc1b64be5492e867203658c85b7095359d2",
    ),
}


def fetch_juicity(directory):
    name, size, digest = RELEASES[sys.platform]
    url = f"https://github.com/juicity/juicity/releases/download/v{VERSION}/{name}"
    with urllib.request.urlopen(url, timeout=30) as response:
        archive = response.read(size + 1)
    if len(archive) != size or hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError(f"unexpected length or SHA-256 for {name}")

    windows = sys.platform == "win32"
    binary = directory / ("juicity-server.exe" if windows else "juicity-server")
    with zipfile.ZipFile(io.BytesIO(archive)) as package:
        matches = [entry for entry in package.infolist()
                   if PurePosixPath(entry.filename.replace("\\", "/")).name == binary.name]
        if len(matches) != 1:
            raise ValueError(f"expected exactly one {binary.name} in {name}")
        entry = matches[0]
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if ("\0" in entry.orig_filename or entry.filename.endswith(("/", "\\"))
                or (entry.external_attr & 0x10) or kind not in (0, stat.S_IFREG)):
            raise ValueError(f"{binary.name} is not a regular ZIP member")
        executable = package.read(entry)
    if not executable.startswith(b"MZ" if windows else b"\x7fELF"):
        raise ValueError(f"invalid executable header for {binary.name}")
    binary.write_bytes(executable)
    binary.chmod(0o700)
    return binary


@contextmanager
def bind_peer_udp(port):
    with socket.socket(type=socket.SOCK_DGRAM) as reservation:
        if sys.platform == "win32":
            reservation.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        reservation.bind((LOOPBACK, port))
        yield reservation.getsockname()[1]


def wait_for_peer(process, port):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"Juicity server exited at startup ({process.returncode})")
        # The UDP bind is a startup hint. Forwarding below verifies the actual peer.
        try:
            with bind_peer_udp(port):
                pass
        except OSError as error:
            # An exclusive Windows bind can report WSAEACCES or WSAEADDRINUSE.
            windows_conflict = sys.platform == "win32" and (
                getattr(error, "winerror", None) in (10013, 10048)
                or error.errno in (errno.EACCES, 10013, 10048)
            )
            if error.errno == errno.EADDRINUSE or windows_conflict:
                return
            raise
        time.sleep(0.05)
    raise TimeoutError(f"Juicity server did not bind UDP {LOOPBACK}:{port}")


@contextmanager
def run_peer(binary, directory, cert, key):
    config = directory / "juicity-server.json"
    with bind_peer_udp(0) as port:
        config.write_text(json.dumps({
            "listen": f"{LOOPBACK}:{port}",
            "users": {USER: PASSWORD},
            "certificate": str(cert),
            "private_key": str(key),
            "log_level": "info",
            "congestion_control": "bbr",
        }), encoding="utf-8")

    with (directory / "juicity-server.log").open("w+b") as log:
        process = subprocess.Popen([str(binary), "run", "-c", str(config)],
                                   stdout=log, stderr=subprocess.STDOUT)
        passed = False
        try:
            wait_for_peer(process, port)
            yield port
            if process.poll() is not None:
                raise RuntimeError(f"Juicity server exited during the test ({process.returncode})")
            passed = True
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=TIMEOUT)
            if not passed:
                log.seek(max(0, log.seek(0, os.SEEK_END) - 8192))
                print(log.read().decode("utf-8", errors="replace"), file=sys.stderr, flush=True)


@contextmanager
def run_cn(directory, port, password, ca=None, pin=None):
    profile = directory / "juicity-client.yaml"
    outbound = {
        "name": "edge", "type": "juicity", "server": LOOPBACK, "port": port,
        "uuid": USER, "password": password, "sni": SNI, "udp": True,
    }
    if pin is not None:
        outbound["pinned-certchain-sha256"] = pin
    # JSON syntax is accepted in Clash YAML profiles.
    profile.write_text(json.dumps({
        "proxies": [outbound],
        "rules": ["MATCH,edge"],
    }), encoding="utf-8")
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
               "--profile", str(profile)]
    if ca is not None:
        command.extend(("--tls-ca-cert", str(ca)))
    with run(command, cn_port) as listener:
        yield listener


def exercise_rejected_tcp(listener, echo, *, expect_socks_failure):
    with socket.create_connection((LOOPBACK, listener), timeout=TIMEOUT) as stream:
        reply, _, _ = socks_request(stream, 1, target(echo.getsockname()[1]))
        if expect_socks_failure:
            assert reply != 0, "SOCKS CONNECT succeeded after TLS verification should have failed"
        elif reply == 0:
            # A CONNECT success can precede the peer's credential check.
            try:
                stream.sendall(b"tcp ping")
            except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                pass
        assert not select.select([echo], [], [], 2)[0], "rejected case reached the TCP target"


def main():
    with (tempfile.TemporaryDirectory(prefix="clashnext-juicity-") as temp,
          socket.socket() as tcp_echo, socket.socket(type=socket.SOCK_DGRAM) as udp_echo):
        directory = Path(temp)
        binary = fetch_juicity(directory)
        ca, cert, key = issue_certificates(directory)
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii"))).hexdigest()
        for echo in (tcp_echo, udp_echo):
            echo.bind((LOOPBACK, 0))
            echo.settimeout(TIMEOUT)
        tcp_echo.listen(1)
        with run_peer(binary, directory, cert, key) as peer:
            with run_cn(directory, peer, PASSWORD, ca, pin=pin) as listener:
                exercise_tcp(listener, tcp_echo)
                exercise_udp(listener, udp_echo)
            print(f"Juicity v{VERSION} TCP and UDP forwarding: ok", flush=True)

            with run_cn(directory, peer, "wrong-fixture-password", ca) as listener:
                exercise_rejected_tcp(listener, tcp_echo, expect_socks_failure=False)
            print("Juicity wrong password does not reach the TCP target: ok", flush=True)

            with run_cn(directory, peer, PASSWORD) as listener:
                exercise_rejected_tcp(listener, tcp_echo, expect_socks_failure=True)
            print("Juicity untrusted TLS does not reach the TCP target: ok", flush=True)

            with run_cn(directory, peer, PASSWORD, ca, pin="00" * 32) as listener:
                exercise_rejected_tcp(listener, tcp_echo, expect_socks_failure=True)
            print("Juicity mismatched certificate chain pin rejects the connection: ok", flush=True)


if __name__ == "__main__":
    main()
