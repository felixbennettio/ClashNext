"""Verify Standard vs LoopbackSandbox DIRECT routing on a non-loopback unicast IP in an isolated netns."""

import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

TARGET_IP = "192.0.2.1"


def start_proxy(binary: str, profile: Path, extra: list[str]):
    proc = subprocess.Popen(
        [binary, "proxy", "serve", "--profile", str(profile), "--listen", "127.0.0.1:0", *extra],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    line = proc.stdout.readline()
    assert line, f"cn exited early: {proc.stderr.read()}"
    host, port = json.loads(line)["listening"].rsplit(":", 1)
    return proc, (host, int(port))


def socks5_tcp_connect(proxy_addr, target_ip: str, target_port: int):
    sock = socket.create_connection(proxy_addr, timeout=5)
    sock.settimeout(5)
    sock.sendall(b"\x05\x01\x00")
    assert sock.recv(2) == b"\x05\x00"
    req = b"\x05\x01\x00\x01" + socket.inet_aton(target_ip) + struct.pack("!H", target_port)
    sock.sendall(req)
    reply = sock.recv(10)
    assert len(reply) >= 4 and reply[0] == 5
    return sock, reply[1]


def main() -> None:
    binary = sys.argv[1]
    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.bind((TARGET_IP, 0))
    tcp_srv.listen(4)
    tcp_port = tcp_srv.getsockname()[1]

    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind((TARGET_IP, 0))
    udp_port = udp_srv.getsockname()[1]

    def serve_tcp():
        conn, _ = tcp_srv.accept()
        with conn:
            data = conn.recv(64)
            conn.sendall(b"STD-TCP:" + data)

    def serve_udp():
        data, peer = udp_srv.recvfrom(256)
        udp_srv.sendto(b"STD-UDP:" + data, peer)

    with tempfile.TemporaryDirectory() as tmp:
        profile = Path(tmp) / "direct.yaml"
        profile.write_text("rules:\n  - MATCH,DIRECT\n", encoding="utf-8")

        # 1. Default Standard scope forwards TCP and UDP DIRECT to non-loopback 192.0.2.1.
        t_tcp = threading.Thread(target=serve_tcp, daemon=True)
        t_udp = threading.Thread(target=serve_udp, daemon=True)
        t_tcp.start()
        t_udp.start()

        proc, proxy_addr = start_proxy(binary, profile, [])
        try:
            with socks5_tcp_connect(proxy_addr, TARGET_IP, tcp_port)[0] as client:
                client.sendall(b"unicast")
                client.shutdown(socket.SHUT_WR)
                assert client.recv(64) == b"STD-TCP:unicast"
            t_tcp.join(timeout=5)

            ctrl = socket.create_connection(proxy_addr, timeout=5)
            ctrl.settimeout(5)
            with ctrl:
                ctrl.sendall(b"\x05\x01\x00")
                assert ctrl.recv(2) == b"\x05\x00"
                ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                assoc = ctrl.recv(10)
                assert assoc[:4] == b"\x05\x00\x00\x01"
                relay_ip = socket.inet_ntoa(assoc[4:8])
                relay_port = struct.unpack("!H", assoc[8:10])[0]
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_cli:
                    udp_cli.settimeout(5)
                    hdr = b"\x00\x00\x00\x01" + socket.inet_aton(TARGET_IP) + struct.pack("!H", udp_port)
                    udp_cli.sendto(hdr + b"dgram", (relay_ip, relay_port))
                    pkt, _ = udp_cli.recvfrom(256)
                    assert pkt == hdr + b"STD-UDP:dgram"
            t_udp.join(timeout=5)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        # 2. Explicit --sandbox-loopback blocks non-loopback 192.0.2.1 with NotAllowed (2).
        proc_sb, sb_addr = start_proxy(binary, profile, ["--sandbox-loopback"])
        try:
            sock, rep = socks5_tcp_connect(sb_addr, TARGET_IP, tcp_port)
            sock.close()
            assert rep == 2, f"expected NotAllowed (2), got {rep}"
            tcp_srv.settimeout(0.15)
            try:
                unexpected, _ = tcp_srv.accept()
                unexpected.close()
                raise AssertionError("sandbox leaked TCP connection to non-loopback target")
            except TimeoutError:
                pass
        finally:
            proc_sb.terminate()
            proc_sb.wait(timeout=5)

    tcp_srv.close()
    udp_srv.close()
    print("Standard DIRECT routed non-loopback TCP/UDP and LoopbackSandbox blocked non-loopback egress", flush=True)


if __name__ == "__main__":
    main()
