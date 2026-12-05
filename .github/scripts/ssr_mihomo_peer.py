"""Exercise cn's Mihomo bridge against a loopback SSR origin/plain TCP peer."""

import base64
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
MAX_EXECUTABLE_SIZE = 64 * 1024 * 1024


def fetch_mihomo(directory):
    name, size, digest = RELEASES[sys.platform]
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{VERSION}/{name}"
    with urllib.request.urlopen(url, timeout=30) as response:
        archive = response.read(size + 1)
    if len(archive) != size or hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError(f"unexpected length or SHA-256 for {name}")

    windows = sys.platform == "win32"
    binary = directory / ("mihomo.exe" if windows else "mihomo")
    if windows:
        member_names = {
            binary.name,
            f"{name.removesuffix('.zip')}.exe",
            f"{name.removesuffix(f'-{VERSION}.zip')}.exe",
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


def serve_ssr(listener, target_port):
    # For AES-128-CFB the legacy EVP_BytesToKey key is the first MD5 block.
    # SSR origin/plain adds no framing to the classic Shadowsocks TCP stream.
    key = hashlib.md5(PASSWORD.encode("ascii"), usedforsecurity=False).digest()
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


def listen_tcp(stream):
    stream.bind((LOOPBACK, 0))
    stream.listen(1)
    stream.settimeout(TIMEOUT)
    return stream.getsockname()[1]


def mihomo_pids(binary, parent=None):
    """Identify fixture children by executable path, optionally restricted to cn's PID."""
    if sys.platform == "win32":
        path = str(binary).replace("'", "''")
        condition = f"Name='{binary.name}'"
        if parent is not None:
            condition += f" AND ParentProcessId={parent}"
        command = (
            "$ErrorActionPreference = 'Stop'; "
            f'Get-CimInstance Win32_Process -Filter "{condition}" | '
            f"Where-Object {{ $_.ExecutablePath -eq '{path}' }} | "
            "ForEach-Object { $_.ProcessId }"
        )
        encoded = base64.b64encode(command.encode("utf-16-le")).decode("ascii")
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True, text=True, check=True, timeout=TIMEOUT,
        )
        return {int(pid) for pid in result.stdout.split()}

    pids = set()
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if parent is not None:
                state = (entry / "stat").read_bytes().rsplit(b")", 1)[1].split()
                if int(state[1]) != parent:
                    continue
            if (entry / "exe").readlink() == binary:
                pids.add(int(entry.name))
        except OSError:
            # Other processes may exit or be inaccessible during the snapshot.
            continue
    return pids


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
def run_cn(directory, binary, upstream_port, ssr_port, direct_port):
    profile = directory / "ssr.yaml"
    # JSON is a subset of YAML. Limit the rules to the two fixture ports.
    profile.write_text(json.dumps({
        "proxies": [{
            "name": "edge", "type": "ssr", "server": LOOPBACK, "port": upstream_port,
            "cipher": "aes-128-cfb", "password": PASSWORD, "protocol": "origin",
            "obfs": "plain", "udp": False,
        }],
        "rules": [f"DST-PORT,{ssr_port},edge", f"DST-PORT,{direct_port},DIRECT", "MATCH,REJECT"],
    }), encoding="utf-8")
    command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "--listen", f"{LOOPBACK}:0",
               "--profile", str(profile), "--bridge-mihomo", str(binary)]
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


def main():
    with (tempfile.TemporaryDirectory(prefix="clashnext-ssr-") as temp,
          socket.socket() as upstream, socket.socket() as ssr_echo,
          socket.socket() as direct_echo, ThreadPoolExecutor(max_workers=1) as worker):
        directory = Path(temp).resolve()
        binary = fetch_mihomo(directory)
        upstream_port = listen_tcp(upstream)
        ssr_port = listen_tcp(ssr_echo)
        direct_port = listen_tcp(direct_echo)
        with run_cn(directory, binary, upstream_port, ssr_port, direct_port) as (port, cn_pid):
            peer = worker.submit(serve_ssr, upstream, ssr_port)
            exercise_tcp(port, ssr_echo)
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
            children = mihomo_pids(binary, parent=cn_pid)
            assert len(children) == 1, "expected one Mihomo child"
            os.kill(next(iter(children)), signal.SIGTERM if sys.platform == "win32" else signal.SIGKILL)
            deadline = time.monotonic() + TIMEOUT
            while mihomo_pids(binary, parent=cn_pid):
                assert time.monotonic() < deadline, "Mihomo did not exit"
                time.sleep(0.05)
            with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
                reply, _, _ = socks_request(stream, 1, target(ssr_port))
                assert reply != 0, "SSR route stayed available after bridge exit"
            assert not select.select([ssr_echo], [], [], 0.25)[0], "SSR route fell back to target"
            exercise_tcp(port, direct_echo)
        with run_cn(directory, binary, upstream_port, ssr_port, direct_port) as (_, cn_pid):
            assert len(mihomo_pids(binary, parent=cn_pid)) == 1, "expected a live child before shutdown"
        print(f"SSR origin/plain AES-128-CFB TCP through Mihomo {VERSION}, "
              "upstream outage, bridge exit and unaffected DIRECT: ok", flush=True)


if __name__ == "__main__":
    main()
