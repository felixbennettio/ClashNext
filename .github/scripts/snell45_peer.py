# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exercise cn -> external Mihomo -> OpenSnell -> numeric loopback echo.

OpenSnell v1.0.4 serves v4 and v5 clients on the same listener. Use its
published executable for TCP. For UDP the upstream release hard-codes :0 on
its datagram relay, so build the same tag with a loopback-only bind for CI.
The release protocol, framing and authentication code are used in both cases.
"""

import io
import os
import re
import runpy
import secrets
import socket
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import Future
from pathlib import Path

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


def main():
    print(f"Mihomo {MIHOMO} -> OpenSnell {OPENSNELL}", flush=True)
    with tempfile.TemporaryDirectory(prefix="clashnext-snell45-") as temp:
        directory = Path(temp).resolve()
        mihomo = ssr["fetch_mihomo"](directory, version=MIHOMO, releases=MIHOMO_ASSETS)
        for udp in (False, True):
            server = udp_server(directory) if udp else release_server(directory)
            for version in (4, 5):
                for wrong_psk in (False, True):
                    run_case(directory, mihomo, server, version, udp, wrong_psk)
    # adapter/outbound/snell.go at v1.19.34 rewrites Version5 to Version4 and
    # ListenPacketContext always opens TCP. Only regular UDP can reach this peer.
    print(f"v5 QUIC relay unavailable in Mihomo {MIHOMO}; v5 profile used v4 wire compatibility",
          flush=True)


if __name__ == "__main__":
    main()
