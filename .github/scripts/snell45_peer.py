# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise ordinary bridged Snell and native v5 QUIC against loopback OpenSnell.

OpenSnell v1.0.4 serves v4 and v5 clients on the same listener. Use its
published executable for TCP and the v5 QUIC listener. For ordinary UDP the
release hard-codes :0 on its relay, so build the same tag with a loopback bind.
The release protocol, framing and authentication code are used in both cases.
"""

import io
import os
import re
import runpy
import secrets
import select
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from concurrent.futures import Future
from pathlib import Path

import psutil

snell = runpy.run_path(str(Path(__file__).with_name("snell_mihomo_peer.py")))
ssr = snell["ssr"]
LOOPBACK = ssr["LOOPBACK"]
TIMEOUT = ssr["TIMEOUT"]
MIHOMO = "v1.19.34"
OPENSNELL = "v1.0.4"
MIHOMO_ASSETS = {
    "linux": (f"mihomo-linux-amd64-compatible-{MIHOMO}.gz", 22766457,
              "2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06"),
    "win32": (f"mihomo-windows-amd64-compatible-{MIHOMO}.zip", 22417383,
              "cd6738d4648cc1a5f48049a1343b697ab510889d648f045c5c780fc1ab443a79"),
}
SERVER_ASSETS = {
    "linux": ("snell-server-linux-amd64", 4653240,
              "57e6867dd56b1a37cc362e6642b08d4aac97743ae6a86a9fd910813a6d24aee0"),
    "win32": ("snell-server-windows-amd64.exe", 4808192,
              "2899c30b9441eaba25dcf16ee8c16629b0f2f5f5d7ba76d9aa48b9dcb9846af9"),
}
# Release source archives corresponding to the server and its go.mod.
SOURCES = (
    ("missuo/opensnell", OPENSNELL, "github.com/missuo/opensnell", 78701,
     "6aefdcd08710500921c0568b1fb1ac9c97aaa278306e77dada9e1532f32f8e93"),
    ("golang/crypto", "v0.46.0", "golang.org/x/crypto", 2148802,
     "9dfbc96ebeb56e1bf71cd742c2a49494df9e68c4acf141bb6312e32b6c9e9ad1"),
    ("golang/sys", "v0.39.0", "golang.org/x/sys", 1535479,
     "2af1491dde3e8296440bf95f99f2e866b317d3842c8334aa49e1c55f397a3ae7"),
    ("go-ini/ini", "v1.67.2", "gopkg.in/ini.v1", 54629,
     "0cf3ebc458c4fe0bf495759c9e3aafe668d3b9febbd91db7d52c852ad4d3875e"),
)


def release_server(directory):
    name, size, digest = SERVER_ASSETS[sys.platform]
    url = f"https://github.com/missuo/opensnell/releases/download/{OPENSNELL}/{name}"
    binary = directory / name
    binary.write_bytes(ssr["fetch_pinned"](url, size, digest))
    binary.chmod(0o700)
    return binary


def udp_server(directory):
    gopath = directory / "gopath"
    for repo, tag, module, size, digest in SOURCES:
        url = f"https://codeload.github.com/{repo}/tar.gz/refs/tags/{tag}"
        archive = ssr["fetch_pinned"](url, size, digest)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
            # Verified GitHub archives contain only directories and regular files.
            assert all(m.isdir() or m.isfile() for m in package)
            package.extractall(directory, filter="data")
        root = directory / f"{repo.split('/')[-1]}-{tag.removeprefix('v')}"
        dest = gopath / "src" / module
        dest.parent.mkdir(parents=True, exist_ok=True)
        root.rename(dest)

    source = gopath / "src/github.com/missuo/opensnell/components/snell/server.go"
    old = b'lc.ListenPacket(ctx, s.outboundNetwork("udp"), ":0")'
    new = b'lc.ListenPacket(ctx, s.outboundNetwork("udp"), "127.0.0.1:0")'
    code = source.read_bytes()
    if code.count(old) != 1:
        raise ValueError("expected exactly one OpenSnell UDP relay bind")
    source.write_bytes(code.replace(old, new))
    binary = directory / ("loopback-server.exe" if sys.platform == "win32" else "loopback-server")
    env = dict(os.environ, GOPATH=str(gopath), GO111MODULE="off", GOPROXY="off", GOSUMDB="off",
               GOTOOLCHAIN="local", GOENV="off", GOFLAGS="", CGO_ENABLED="0", GOWORK="off")
    subprocess.run(["go", "build", "-trimpath", "-o", str(binary),
                    "github.com/missuo/opensnell/cmd/snell-server"],
                   cwd=directory, env=env, check=True, timeout=240)
    return binary


def server_port(line):
    match = re.search(r'msg="snell server listening" addr=127\.0\.0\.1:(\d+)$', line)
    return int(match[1]) if match else None


def run_case(directory, mihomo, server, version, udp, wrong_psk):
    transport = "regular UDP over TCP (loopback-bind source build)" if udp else "TCP (release binary)"
    check = "wrong PSK / no fallback" if wrong_psk else "echo"
    psk = secrets.token_hex(20)
    config = directory / "opensnell.conf"
    config.write_text(f"[snell-server]\nlisten = {LOOPBACK}:0\npsk = {psk}\nobfs = off\n"
                      f"udp = {str(udp).lower()}\nquic = false\nipv6 = false\n", encoding="ascii")
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as echo:
        echo.bind((LOOPBACK, 0))
        echo.settimeout(TIMEOUT)
        if not udp:
            echo.listen(1)
        target_port = echo.getsockname()[1]
        # Require a peer-side observation as well as the client/target outcome.
        # Fresh server per case prevents a prior request from satisfying this.
        if wrong_psk:
            fields = ('msg="snell request ended"', 'cipher: message authentication failed')
        else:
            fields = ('msg="snell udp forward"' if udp else 'msg="snell tcp"',
                      f'target={LOOPBACK}:{target_port} ')
        observed = Future()

        def observe(line):
            if not observed.done() and all(field in line for field in fields):
                observed.set_result(None)

        with (ssr["helpers"]["run"]([str(server), "-v", "-c", str(config)], server_port,
                                     observe=observe) as peer_port,
              snell["run_cn"](directory, mihomo, peer_port, target_port, version, udp,
                              wrong_psk, psk=psk) as port):
            if wrong_psk:
                snell["blocked"](port, echo, observed, udp)
            else:
                ssr["exercise_udp" if udp else "exercise_tcp"](port, echo)
                observed.result(timeout=TIMEOUT)
    print(f"Snell profile v{version} {transport} {check}: passed", flush=True)


def run_quic_server(directory, server, psk, observe):
    config = directory / "quic.conf"
    config.write_text(f"[snell-server]\nlisten = {LOOPBACK}:0\npsk = {psk}\nobfs = off\n"
                      "udp = false\nquic = true\nipv6 = false\n", encoding="ascii")

    def port(line):
        match = re.search(r'msg="snell quic listening" addr=127\.0\.0\.1:(\d+)$', line)
        return int(match[1]) if match else None

    return ssr["helpers"]["run"]([str(server), "-v", "-c", str(config)], port, observe=observe)


def quic_case(directory, mihomo, server, wrong_psk):
    psk = secrets.token_hex(20)
    observed = Future()
    initial = b"\xc3\x00\x00\x00\x01" + secrets.token_bytes(1195)
    followups = [b"\x40" + secrets.token_bytes(size) for size in (73, 257)]

    with socket.socket(type=socket.SOCK_DGRAM) as echo:
        echo.bind((LOOPBACK, 0))
        echo.settimeout(TIMEOUT)
        target_port = echo.getsockname()[1]

        def observe(line):
            if wrong_psk:
                match = re.search(r'msg="quic envelope decode failed" remote=127\.0\.0\.1:(\d+) ', line)
                if 'message authentication failed' not in line:
                    return
            else:
                match = re.search(r'msg="snell quic flow" client=127\.0\.0\.1:(\d+) '
                                  rf'target=127\.0\.0\.1:{target_port} inner_size={len(initial)}$', line.rstrip())
            if match and not observed.done():
                observed.set_result((LOOPBACK, int(match[1])))

        with (run_quic_server(directory, server, psk, observe) as peer_port,
              snell["run_cn"](directory, mihomo, peer_port, target_port, 5, True, wrong_psk,
                              psk=psk, udp_mode="quic") as cn_port,
              socket.create_connection((LOOPBACK, cn_port), timeout=TIMEOUT) as control,
              socket.socket(type=socket.SOCK_DGRAM) as client):
            code, host, relay = snell["socks_request"](control, 3, b"\x01" + bytes(6))
            assert (code, host) == (0, socket.inet_aton(LOOPBACK)) and relay > 0
            client.bind((LOOPBACK, 0))
            client.connect((LOOPBACK, relay))
            client.settimeout(TIMEOUT)
            header = bytes(3) + snell["target"](target_port)
            client.send(header + initial)
            cn_upstream = observed.result(timeout=TIMEOUT)
            if wrong_psk:
                client.send(header + followups[0])
                assert not select.select([client, echo], [], [], TIMEOUT)[0], "wrong PSK leaked UDP"
            else:
                received, peer_egress = echo.recvfrom(65535)
                assert received == initial and peer_egress[0] == LOOPBACK
                assert peer_egress != cn_upstream, "cn reached target directly"
                # Spoof both sides of the relay from a different loopback port.
                # The client and peer must ignore these even though the IP matches.
                with socket.socket(type=socket.SOCK_DGRAM) as other:
                    other.bind((LOOPBACK, 0))
                    other.sendto(b"wrong source to client", cn_upstream)
                    other.sendto(b"wrong source to peer", peer_egress)
                for packet in followups:
                    client.send(header + packet)
                    assert echo.recvfrom(65535) == (packet, peer_egress)
                # More replies than requests: delivery must not require a new upload.
                for i in range(4):
                    answer = b"\x40" + bytes([i]) + secrets.token_bytes(37)
                    echo.sendto(answer, peer_egress)
                    assert client.recv(65535) == header + answer
                assert not select.select([client, echo], [], [], 0.3)[0]
    check = "wrong PSK / no fallback" if wrong_psk else "bidirectional flow / source checks"
    print(f"Snell v5 QUIC relay {check}: passed", flush=True)


def forward_quinn(quinn, ca, nonce, relay, target_port):
    """Only frame/unframe SOCKS5 UDP. Quinn owns the handshake and stream data."""
    header = bytes(3) + snell["target"](target_port)
    with (socket.socket(type=socket.SOCK_DGRAM) as front,
          socket.socket(type=socket.SOCK_DGRAM) as socks):
        front.bind((LOOPBACK, 0))
        socks.bind((LOOPBACK, 0))
        socks.connect((LOOPBACK, relay))
        # The client's only destination is the framing adapter.
        command = [quinn, "client", ca, ssr["helpers"]["SNI"], str(front.getsockname()[1]), nonce]
        with subprocess.Popen(command) as client:
            try:
                first_size = None
                deadline = time.monotonic() + TIMEOUT
                while client.poll() is None:
                    assert time.monotonic() < deadline, "Quinn stream exchange timed out"
                    readable, _, _ = select.select([front, socks], [], [], 0.05)
                    if front in readable:
                        packet, source = front.recvfrom(65535)
                        if first_size is None:
                            assert source[0] == LOOPBACK and len(packet) >= 1200
                            front.connect(source)
                            first_size = len(packet)
                        socks.send(header + packet)
                    if socks in readable:
                        packet = socks.recv(65535)
                        assert first_size and packet.startswith(header), "wrong SOCKS reply target"
                        front.send(packet[len(header):])
                assert client.returncode == 0, f"Quinn client exited with {client.returncode}"
                return first_size
            finally:
                if client.poll() is None:
                    client.kill()


def quic_stream_case(directory, mihomo, server):
    helpers = ssr["helpers"]
    ca, cert, key = helpers["issue_certificates"](directory)
    cn = Path(os.environ["CLASHNEXT_TEST_CN"])
    quinn = cn.parent / "examples" / f"snell_quic_peer{cn.suffix}"
    nonce = secrets.token_hex(24)
    psk = secrets.token_hex(20)
    served, flow = Future(), Future()

    def listening(line):
        match = re.fullmatch(r"listening 127\.0\.0\.1:(\d+)", line)
        return int(match[1]) if match else None

    def observe_server(line):
        match = re.fullmatch(rf"served {nonce} from 127\.0\.0\.1:(\d+)", line.rstrip())
        if match and not served.done():
            served.set_result(int(match[1]))

    with helpers["run"]([quinn, "server", cert, key, nonce], listening,
                        observe=observe_server) as target_port:
        def observe_flow(line):
            match = re.search(r'msg="snell quic flow" client=127\.0\.0\.1:(\d+) '
                              rf'target=127\.0\.0\.1:{target_port} inner_size=(\d+)$', line.rstrip())
            if match and not flow.done():
                flow.set_result((int(match[1]), int(match[2])))

        with (run_quic_server(directory, server, psk, observe_flow) as peer_port,
              snell["run_cn"](directory, mihomo, peer_port, target_port, 5, True, False,
                              psk=psk, udp_mode="quic") as cn_port,
              socket.create_connection((LOOPBACK, cn_port), timeout=TIMEOUT) as control):
            code, host, relay = snell["socks_request"](control, 3, b"\x01" + bytes(6))
            assert (code, host) == (0, socket.inet_aton(LOOPBACK)) and relay > 0
            first = forward_quinn(quinn, ca, nonce, relay, target_port)
            upstream, inner_size = flow.result(timeout=TIMEOUT)
            egress = served.result(timeout=TIMEOUT)
            assert inner_size == first and egress != upstream
            # Verify the UDP source seen by the authenticated stream server belongs
            # to this exact OpenSnell child (Windows does not expose UDP remotes).
            peer, = (p for p in psutil.Process().children() if Path(p.exe()) == server)
            assert any(c.laddr.port == egress and c.laddr.ip in (LOOPBACK, "0.0.0.0")
                       for c in peer.net_connections(kind="udp4")), "missing OpenSnell egress socket"
            print(f"Quinn TLS 1.3 stream passed via SOCKS UDP and OpenSnell {OPENSNELL}: "
                  f"client={LOOPBACK}:{upstream} target={LOOPBACK}:{target_port} "
                  f"inner_size={inner_size} server_saw={LOOPBACK}:{egress}", flush=True)


def main():
    print(f"rust-native + Mihomo {MIHOMO} -> OpenSnell {OPENSNELL}", flush=True)
    with tempfile.TemporaryDirectory(prefix="clashnext-snell45-") as temp:
        directory = Path(temp).resolve()
        release = release_server(directory)
        for udp in (False, True):
            server = udp_server(directory) if udp else release
            for version in (4, 5):
                for wrong_psk in (False, True):
                    run_case(directory, None, server, version, udp, wrong_psk)
        for wrong_psk in (False, True):
            quic_case(directory, None, release, wrong_psk)
        quic_stream_case(directory, None, release)
        mihomo = ssr["fetch_mihomo"](directory, version=MIHOMO, releases=MIHOMO_ASSETS)
        run_case(directory, mihomo, release, 5, False, False)

if __name__ == "__main__":
    main()
