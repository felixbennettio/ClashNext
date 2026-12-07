"""Exercise cn's Mihomo SSR bridge with controlled loopback TCP and UDP peers."""

import gzip
import hashlib
import io
import json
import os
import queue
import runpy
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

import psutil
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:
    from cryptography.hazmat.primitives.ciphers.modes import CFB


helpers = runpy.run_path(str(Path(__file__).with_name("vmess_singbox_peer.py")))
LOOPBACK = helpers["LOOPBACK"]
TIMEOUT = helpers["TIMEOUT"]
cn_port = helpers["cn_port"]
exercise_tcp = helpers["exercise_tcp"]
exercise_udp = helpers["exercise_udp"]
read_exact = helpers["read_exact"]
socks_request = helpers["socks_request"]
target = helpers["target"]

VERSION = "v1.19.15"
RELEASES = {
    "linux": (
        f"mihomo-linux-amd64-compatible-{VERSION}.gz", 12404600,
        "07636e3d7dadb5b5a1a6eaff4d8980059f3013d1f74bd2b0112fce7817a93832",
    ),
    "win32": (
        f"mihomo-windows-amd64-compatible-{VERSION}.zip", 12023716,
        "e9251191e459816c1aca55d495eabd50d525e83aff0cd445608d69da7e0f470c",
    ),
}
PASSWORD = "ssr-peer-fixture"
IV_SIZE = 16
KEY_BYTES = {"aes-128-cfb": 16, "aes-192-cfb": 24, "aes-256-cfb": 32}
MAX_EXECUTABLE_SIZE = 64 * 1024 * 1024


class Variant(NamedTuple):
    cipher: str
    protocol: str = "origin"
    obfs: str = "plain"
    protocol_param: str = ""
    obfs_param: str = ""


def fetch_pinned(url, size, digest):
    with urllib.request.urlopen(url, timeout=30) as response:
        archive = response.read(size + 1)
    if len(archive) != size or hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError(f"unexpected length or SHA-256 for {url}")
    return archive


def fetch_mihomo(directory, *, version=VERSION, releases=RELEASES):
    name, size, digest = releases[sys.platform]
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{version}/{name}"
    archive = fetch_pinned(url, size, digest)

    windows = sys.platform == "win32"
    binary = directory / ("mihomo.exe" if windows else "mihomo")
    if windows:
        member_names = {
            binary.name,
            f"{name.removesuffix('.zip')}.exe",
            f"{name.removesuffix(f'-{version}.zip')}.exe",
        }
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            members = [entry for entry in package.infolist() if entry.orig_filename in member_names]
            if len(members) != 1:
                raise ValueError(f"expected one named Mihomo executable in {name}")
            entry = members[0]
            kind = stat.S_IFMT(entry.external_attr >> 16)
            if kind not in (0, stat.S_IFREG) or entry.external_attr & 0x10:
                raise ValueError(f"unexpected ZIP member type for {entry.filename}")
            with package.open(entry) as payload:
                executable = payload.read(MAX_EXECUTABLE_SIZE + 1)
    else:
        # The Linux asset is a gzip stream containing just the executable.
        with gzip.GzipFile(fileobj=io.BytesIO(archive)) as payload:
            executable = payload.read(MAX_EXECUTABLE_SIZE + 1)
    if len(executable) > MAX_EXECUTABLE_SIZE or not executable.startswith(
        b"MZ" if windows else b"\x7fELF"
    ):
        raise ValueError(f"invalid executable in {name}")
    binary.write_bytes(executable)
    binary.chmod(0o700)
    return binary


def cipher_key(cipher):
    # Legacy EVP_BytesToKey uses unsalted, chained MD5 blocks.
    password = PASSWORD.encode("ascii")
    first = hashlib.md5(password, usedforsecurity=False).digest()
    second = hashlib.md5(first + password, usedforsecurity=False).digest()
    return (first + second)[:KEY_BYTES[cipher]]


def serve_ssr(listener, target_port, variant):
    key = cipher_key(variant.cipher)
    # SSR origin/plain adds no framing to the classic Shadowsocks TCP stream.
    connection, _ = listener.accept()
    with connection:
        connection.settimeout(TIMEOUT)
        incoming_iv = read_exact(connection, IV_SIZE)
        decrypt = Cipher(algorithms.AES(key), CFB(incoming_iv)).decryptor()
        expected = target(target_port)
        address = decrypt.update(read_exact(connection, len(expected)))
        assert address == expected, "unexpected SSR destination"
        # Dial only the controlled target, even if the incoming header is malformed.
        with socket.create_connection((LOOPBACK, target_port), timeout=TIMEOUT) as destination:
            request = decrypt.update(read_exact(connection, len(b"tcp ping")))
            destination.sendall(request)
            response = read_exact(destination, len(b"tcp pong"))
        outgoing_iv = os.urandom(IV_SIZE)
        encrypt = Cipher(algorithms.AES(key), CFB(outgoing_iv)).encryptor()
        connection.sendall(outgoing_iv + encrypt.update(response) + encrypt.finalize())


def serve_ssr_udp(upstream, target_port, variant):
    key = cipher_key(variant.cipher)
    # Each origin/plain datagram has its own IV, encrypted address and payload.
    packet, sender = upstream.recvfrom(65535)
    address = target(target_port)
    assert sender[0] == LOOPBACK and len(packet) == IV_SIZE + len(address) + len(b"udp ping")
    decrypt = Cipher(algorithms.AES(key), CFB(packet[:IV_SIZE])).decryptor()
    message = decrypt.update(packet[IV_SIZE:]) + decrypt.finalize()
    assert message == address + b"udp ping", "wrong SSR UDP destination or payload"
    with socket.socket(type=socket.SOCK_DGRAM) as destination:
        destination.settimeout(TIMEOUT)
        destination.connect((LOOPBACK, target_port))
        destination.send(message[len(address):])
        response = destination.recv(65535)
        assert response == b"udp pong", "wrong UDP echo response"
    iv = os.urandom(IV_SIZE)
    encrypt = Cipher(algorithms.AES(key), CFB(iv)).encryptor()
    upstream.sendto(iv + encrypt.update(address + response) + encrypt.finalize(), sender)


def listen_tcp(stream):
    stream.bind((LOOPBACK, 0))
    stream.listen(1)
    stream.settimeout(TIMEOUT)
    return stream.getsockname()[1]


def mihomo_pids(binary, parent=None):
    """Identify fixture children by executable path, optionally restricted to cn's PID."""
    psutil.process_iter.cache_clear()
    pids = set()
    for process in psutil.process_iter(["name", "ppid"]):
        try:
            name = process.info["name"] or ""
            if name.lower() != binary.name.lower():
                continue
            if parent is not None and process.info["ppid"] != parent:
                continue
            if Path(process.exe()) == binary:
                pids.add(process.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return pids


def kill_bridge(binary, cn_pid):
    children = mihomo_pids(binary, parent=cn_pid)
    assert len(children) == 1, "expected one Mihomo child"
    os.kill(next(iter(children)), signal.SIGTERM if sys.platform == "win32" else signal.SIGKILL)
    deadline = time.monotonic() + TIMEOUT
    while mihomo_pids(binary, parent=cn_pid):
        assert time.monotonic() < deadline, "Mihomo did not exit"
        time.sleep(0.05)


def stop_cn(proxy, binary, verify_shutdown):
    was_running = proxy.poll() is None
    graceful = True
    try:
        if was_running:
            shutdown = signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGTERM
            proxy.send_signal(shutdown)
            proxy.wait(timeout=TIMEOUT)
    except OSError as error:
        if sys.platform != "win32" or getattr(error, "winerror", None) != 6:
            raise
        graceful = False
        print("Windows console unavailable for CTRL_BREAK_EVENT, forcing cleanup", file=sys.stderr)
    finally:
        if proxy.poll() is None:
            proxy.kill()
            proxy.wait(timeout=TIMEOUT)
        survivors = mihomo_pids(binary)
        for pid in survivors:
            try:
                os.kill(pid, signal.SIGTERM if sys.platform == "win32" else signal.SIGKILL)
            except ProcessLookupError:
                pass
    if verify_shutdown:
        assert was_running, "cn exited before shutdown was requested"
        if graceful:
            assert proxy.returncode == 0, f"cn did not shut down cleanly ({proxy.returncode})"
            assert not survivors, f"Mihomo survived cn shutdown: {sorted(survivors)}"


@contextmanager
def run_cn(directory, binary, upstream_port, ssr_port, variant, *, udp=False):
    profile = directory / "ssr.yaml"
    # The fixed peer validates the SSR target; only a numeric loopback IP can use DIRECT.
    profile.write_text(json.dumps({
        "proxies": [{
            "name": "edge", "type": "ssr", "server": LOOPBACK, "port": upstream_port,
            "cipher": variant.cipher, "password": PASSWORD, "protocol": variant.protocol,
            "obfs": variant.obfs, "udp": udp, "protocol-param": variant.protocol_param,
            "obfs-param": variant.obfs_param,
        }],
        "rules": [f"DST-PORT,{ssr_port},edge", f"IP-CIDR,{LOOPBACK}/32,DIRECT,no-resolve", "MATCH,REJECT"],
    }), encoding="utf-8")
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
               "--profile", str(profile), "--engine", "mihomo", "--engine-bin", str(binary)]
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8", creationflags=flags) as proxy:
        readiness = queue.Queue(maxsize=1)
        reader = threading.Thread(target=lambda: readiness.put(proxy.stdout.readline()), daemon=True)
        reader.start()
        completed = False
        try:
            try:
                line = readiness.get(timeout=TIMEOUT)
            except queue.Empty as error:
                raise AssertionError("cn did not report readiness") from error
            port = cn_port(line)
            assert port, f"cn did not report a loopback port: {line!r}"
            yield port, proxy.pid
            completed = True
        finally:
            stop_cn(proxy, binary, completed)


def check_udp_unavailable(port, echo, *, upstream=None):
    # A fresh association exercises the route again after a failure.
    with (socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client):
        reply, host, relay = socks_request(control, 3, b"\x01" + bytes(6))
        assert (reply, host) == (0, socket.inet_aton(LOOPBACK)) and relay > 0
        client.connect((LOOPBACK, relay))
        client.send(bytes(3) + target(echo.getsockname()[1]) + b"blocked UDP")
        watched = [client, echo] if upstream is None else [client, echo, upstream]
        assert not select.select(watched, [], [], 0.5)[0], "unavailable SSR UDP route leaked traffic"


def run_udp_case(directory, binary, variant, serve=serve_ssr_udp, reject=None):
    with (socket.socket(type=socket.SOCK_DGRAM) as upstream,
          socket.socket(type=socket.SOCK_DGRAM) as ssr_echo,
          socket.socket(type=socket.SOCK_DGRAM) as direct_echo,
          ThreadPoolExecutor(max_workers=1) as worker):
        for sock in (upstream, ssr_echo, direct_echo):
            sock.bind((LOOPBACK, 0))
            sock.settimeout(TIMEOUT)
        upstream_port = upstream.getsockname()[1]
        ssr_port = ssr_echo.getsockname()[1]
        with run_cn(directory, binary, upstream_port, ssr_port, variant, udp=True) as (port, cn_pid):
            peer = worker.submit(serve, upstream, ssr_port, variant)
            try:
                exercise_udp(port, ssr_echo)
            finally:
                peer.result(timeout=TIMEOUT)
            if reject is not None:
                peer = worker.submit(reject, upstream, ssr_port, variant)
                check_udp_unavailable(port, ssr_echo)
                peer.result(timeout=TIMEOUT)
            exercise_udp(port, direct_echo)
            kill_bridge(binary, cn_pid)
            check_udp_unavailable(port, ssr_echo, upstream=upstream)
            exercise_udp(port, direct_echo)
        # Restart with a live bridge and an unreachable SSR upstream.
        upstream.close()
        with run_cn(directory, binary, upstream_port, ssr_port, variant, udp=True) as (port, cn_pid):
            check_udp_unavailable(port, ssr_echo)
            exercise_udp(port, direct_echo)
            assert len(mihomo_pids(binary, parent=cn_pid)) == 1, "expected a live child before shutdown"
        print(f"SSR {variant.protocol}/{variant.obfs} {variant.cipher} UDP through Mihomo {VERSION}, "
              "upstream outage, bridge exit and unaffected DIRECT: ok", flush=True)


def run_tcp_case(directory, binary, variant, serve=serve_ssr):
    with (socket.socket() as upstream, socket.socket() as ssr_echo,
          socket.socket() as direct_echo, ThreadPoolExecutor(max_workers=1) as worker):
        upstream_port = listen_tcp(upstream)
        ssr_port = listen_tcp(ssr_echo)
        listen_tcp(direct_echo)
        with run_cn(directory, binary, upstream_port, ssr_port, variant) as (port, cn_pid):
            peer = worker.submit(serve, upstream, ssr_port, variant)
            try:
                exercise_tcp(port, ssr_echo)
            finally:
                peer.result(timeout=TIMEOUT)
            exercise_tcp(port, direct_echo)

            upstream.close()
            with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
                reply, _, _ = socks_request(stream, 1, target(ssr_port))
                if reply == 0:
                    # Mihomo can acknowledge CONNECT before its SSR dial finishes.
                    try:
                        stream.sendall(b"tcp ping")
                        assert stream.recv(1) == b"", "failed SSR route returned target data"
                    except ConnectionError:
                        pass
            assert not select.select([ssr_echo], [], [], 0.25)[0], "SSR route reached target on failure"
            exercise_tcp(port, direct_echo)
            kill_bridge(binary, cn_pid)
            with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
                reply, _, _ = socks_request(stream, 1, target(ssr_port))
                assert reply != 0, "SSR route stayed available after bridge exit"
            assert not select.select([ssr_echo], [], [], 0.25)[0], "SSR route fell back to target"
            exercise_tcp(port, direct_echo)
        with run_cn(directory, binary, upstream_port, ssr_port, variant) as (_, cn_pid):
            assert len(mihomo_pids(binary, parent=cn_pid)) == 1, "expected a live child before shutdown"
        print(f"SSR {variant.protocol}/{variant.obfs} {variant.cipher} TCP through Mihomo {VERSION}, "
              "upstream outage, bridge exit and unaffected DIRECT: ok", flush=True)


def main(extra_cases=None):
    with tempfile.TemporaryDirectory(prefix="clashnext-ssr-") as temp:
        directory = Path(temp).resolve()
        binary = fetch_mihomo(directory)
        for cipher in KEY_BYTES:
            run_tcp_case(directory, binary, Variant(cipher))
            run_udp_case(directory, binary, Variant(cipher))
        if extra_cases is not None:
            extra_cases(directory, binary)


if __name__ == "__main__":
    main()
