"""Exercise VMess TLS, WSS and HTTPUpgrade against a pinned Sing-box peer."""

import datetime
import hashlib
import io
import json
import os
import queue
import re
import select
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile
from contextlib import contextmanager
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


LOOPBACK = "127.0.0.1"
SNI = "vmess.peer.test"
USER = "de305d54-75b4-431b-adb2-eb6b9e546014"
PATH = "/vmess-fixture"
TIMEOUT = 15
VERSION = "1.12.13"
RELEASES = {
    "linux": (
        "linux-amd64", ".tar.gz", 16494366,
        "42456d31a449e164225e16905b0c495ef18f7cd969d82edc2d2f69e6a2b06e86",
    ),
    "win32": (
        "windows-amd64", ".zip", 14035726,
        "e9952585ee6f1429614a8b486cbec4864bbcff0b90458153ad1e31399dc94007",
    ),
}


def fetch_singbox(directory):
    platform, extension, size, digest = RELEASES[sys.platform]
    name = f"sing-box-{VERSION}-{platform}"
    url = f"https://github.com/SagerNet/sing-box/releases/download/v{VERSION}/{name}{extension}"
    runner_directory = os.environ.get("RUNNER_TEMP")
    cache = Path(runner_directory or directory) / f"{name}{extension}"
    if cache.is_file():
        with cache.open("rb") as stream:
            archive = stream.read(size + 1)
    else:
        with urllib.request.urlopen(url, timeout=30) as response:
            archive = response.read(size + 1)
    if len(archive) != size or hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError(f"invalid pinned archive: {name}")
    if runner_directory and not cache.exists():
        cache.write_bytes(archive)
    binary = directory / ("sing-box.exe" if sys.platform == "win32" else "sing-box")
    member = f"{name}/{binary.name}"
    if extension == ".zip":
        with zipfile.ZipFile(io.BytesIO(archive)) as package:
            executable = package.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
            entry = package.getmember(member)
            assert entry.isfile()
            with package.extractfile(entry) as payload:
                executable = payload.read()
    binary.write_bytes(executable)
    binary.chmod(0o700)
    return binary


def issue_certificates(directory):
    now = datetime.datetime.now(datetime.timezone.utc)
    root_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VMess fixture CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SNI)])

    def certificate(subject, public_key):
        return (x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(root_name)
                .public_key(public_key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(hours=1)))

    root = (certificate(root_name, root_key.public_key())
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(root_key, hashes.SHA256()))
    leaf = (certificate(leaf_name, leaf_key.public_key())
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(SNI)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(root_key, hashes.SHA256()))
    ca, cert, key = (directory / name for name in ("ca.der", "leaf.pem", "leaf.key"))
    ca.write_bytes(root.public_bytes(serialization.Encoding.DER))
    cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return ca, cert, key


@contextmanager
def run(command, parse_port, *, observe=None):
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace") as process:
        output = queue.Queue()

        def collect_output():
            for line in process.stdout:
                if observe is not None:
                    observe(line)
                output.put(line.rstrip())
            output.put(None)

        reader = threading.Thread(target=collect_output, daemon=True)
        reader.start()
        transcript = []
        try:
            deadline = time.monotonic() + TIMEOUT
            while time.monotonic() < deadline:
                try:
                    line = output.get(timeout=max(0, deadline - time.monotonic()))
                except queue.Empty:
                    break
                if line is None:
                    break
                transcript.append(line)
                port = parse_port(line)
                if port is not None:
                    yield port
                    return
            raise AssertionError(f"{Path(command[0]).name} did not report a loopback port")
        except BaseException:
            transcript.extend(line for line in list_pending(output) if line is not None)
            print("\n".join(transcript[-20:]), file=sys.stderr, flush=True)
            raise
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=TIMEOUT)
            reader.join(timeout=TIMEOUT)


def list_pending(output):
    while True:
        try:
            yield output.get_nowait()
        except queue.Empty:
            return


@contextmanager
def fallback_tls(cert, key, *, tls_version=ssl.TLSVersion.TLSv1_3, disable_tickets=False):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = tls.maximum_version = tls_version
    if disable_tickets:
        tls.num_tickets = 0
    tls.set_alpn_protocols(["h2"])
    tls.load_cert_chain(cert, key)
    with socket.socket() as listener:
        listener.bind((LOOPBACK, 0))
        listener.listen(8)
        listener.settimeout(0.2)
        stopped = threading.Event()

        def serve():
            while not stopped.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    try:
                        conn.settimeout(2)
                        with tls.wrap_socket(conn, server_side=True) as secure:
                            secure.recv(1024)
                    except OSError:
                        # The proxy can close its TLS handshake connection after authentication.
                        pass

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            stopped.set()
            thread.join(timeout=5)
            assert not thread.is_alive(), "TLS fallback shutdown timed out"



def peer_port(line):
    match = re.search(r"tcp server started at 127\.0\.0\.1:(\d+)\s*$", line)
    return int(match[1]) if match else None


def cn_port(line):
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None
    if isinstance(event, dict) and "listening" in event:
        host, port = event["listening"].rsplit(":", 1)
        assert host == LOOPBACK
        return int(port)
    return None


def read_exact(stream, size):
    received = bytearray()
    while len(received) < size:
        data = stream.recv(size - len(received))
        assert data, "unexpected SOCKS5 EOF"
        received.extend(data)
    return bytes(received)


def target(port):
    return b"\x01" + socket.inet_aton(LOOPBACK) + port.to_bytes(2, "big")


def socks_request(stream, command, address):
    stream.sendall(b"\x05\x01\x00")
    assert read_exact(stream, 2) == b"\x05\x00"
    stream.sendall(bytes((5, command, 0)) + address)
    version, reply, reserved, kind = read_exact(stream, 4)
    assert (version, reserved) == (5, 0)
    host = read_exact(stream, {1: 4, 4: 16}[kind])
    port = int.from_bytes(read_exact(stream, 2), "big")
    return reply, host, port


def exercise_tcp(port, echo):
    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
        reply, _, _ = socks_request(stream, 1, target(echo.getsockname()[1]))
        assert reply == 0
        stream.sendall(b"tcp ping")
        upstream, _ = echo.accept()
        with upstream:
            upstream.settimeout(TIMEOUT)
            assert read_exact(upstream, 8) == b"tcp ping"
            upstream.sendall(b"tcp pong")
            assert read_exact(stream, 8) == b"tcp pong"


def exercise_udp(port, echo):
    with (socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as control,
          socket.socket(type=socket.SOCK_DGRAM) as client):
        reply, host, relay = socks_request(control, 3, b"\x01" + b"\0" * 6)
        assert (reply, host) == (0, socket.inet_aton(LOOPBACK)) and relay > 0
        client.settimeout(TIMEOUT)
        client.connect((LOOPBACK, relay))
        header = b"\0" * 3 + target(echo.getsockname()[1])
        client.sendall(header + b"udp ping")
        payload, source = echo.recvfrom(512)
        assert payload == b"udp ping" and source[0] == LOOPBACK
        echo.sendto(b"udp pong", source)
        assert client.recv(512) == header + b"udp pong"


def run_case(binary, directory, mode, certificates, security):
    ca, cert, key = certificates
    transport = {"type": mode, "path": PATH, "host": SNI} if mode == "httpupgrade" else {
        "type": "ws", "path": PATH,
    }
    transport_config = {"transport": transport} if mode != "tls" else {}
    with (socket.socket() as tcp_echo, socket.socket(type=socket.SOCK_DGRAM) as udp_echo):
        for echo in (tcp_echo, udp_echo):
            echo.bind((LOOPBACK, 0))
            echo.settimeout(TIMEOUT)
        tcp_echo.listen(1)
        peer = {
            "log": {"level": "info"},
            "inbounds": [{
                "type": "vmess", "tag": "peer-fixture", "listen": LOOPBACK, "listen_port": 0,
                "users": [{"name": "fixture", "uuid": USER, "alterId": 0}],
                "tls": {"enabled": True, "certificate_path": str(cert), "key_path": str(key)},
                **transport_config,
            }],
            "outbounds": [{"type": "direct", "tag": "loopback"}],
            "route": {"rules": [{
                "ip_cidr": ["127.0.0.1/32"],
                "port": [tcp_echo.getsockname()[1], udp_echo.getsockname()[1]],
                "action": "route", "outbound": "loopback",
            }, {"action": "reject"}]},
        }
        peer_path = directory / "peer.json"
        peer_path.write_text(json.dumps(peer), encoding="utf-8")
        with run([str(binary), "run", "-c", str(peer_path)], peer_port) as server_port:
            profile = {
                "outbounds": [{
                    "type": "vmess", "tag": "edge", "server": LOOPBACK, "server_port": server_port,
                    "uuid": USER, "security": security, "alter_id": 0,
                    "tls": {"enabled": True, "server_name": SNI}, **transport_config,
                }],
                "route": {"final": "edge"},
            }
            profile_path = directory / "cn.json"
            profile_path.write_text(json.dumps(profile), encoding="utf-8")
            command = [os.environ["CLASHNEXT_TEST_CN"], "proxy", "serve", "--sandbox-loopback", "--listen", f"{LOOPBACK}:0",
                       "--format", "singbox", "--profile", str(profile_path)]
            with run(command + ["--tls-ca-cert", str(ca)], cn_port) as port:
                exercise_tcp(port, tcp_echo)
                exercise_udp(port, udp_echo)
            print(f"VMess {mode} {security} TCP and UDP through Sing-box v{VERSION}: ok", flush=True)
            if mode == "tls" and security == "aes-128-gcm":
                with run(command, cn_port) as port:
                    with socket.create_connection((LOOPBACK, port), timeout=TIMEOUT) as stream:
                        reply, _, _ = socks_request(stream, 1, target(tcp_echo.getsockname()[1]))
                        assert reply != 0
                assert not select.select([tcp_echo], [], [], 0.25)[0]
                print("VMess untrusted TLS does not reach the target: ok", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="clashnext-vmess-") as temp:
        directory = Path(temp)
        binary = fetch_singbox(directory)
        certificates = issue_certificates(directory)
        for mode in ("tls", "ws", "httpupgrade"):
            for security in ("aes-128-gcm", "chacha20-poly1305", "none", "auto"):
                run_case(binary, directory, mode, certificates, security)


if __name__ == "__main__":
    main()
