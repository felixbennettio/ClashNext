#!/usr/bin/env python3
"""P4.4g: real desktop CLI and Linux WireGuard, with a controlled control stream."""
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))  # python -I, import only the checked-in SOCKS helpers.
from wg_proxy import endpoint, read_exact, reply, socks_stream

LOCAL = "100.64.0.1"  # smoltcp client, return route via wg0
PEER = "100.64.0.2"   # Kernel echo sockets, /32 bound on namespace lo
LO = "127.0.0.1"
NAME = "peer.controlled.ts.net"
TIMEOUT = 8


def bound(stack, host, kind):
    sock = stack.enter_context(socket.socket(type=kind))
    sock.bind((host, 0))
    sock.settimeout(TIMEOUT)
    if kind == socket.SOCK_STREAM:
        sock.listen()
    return sock


def port(sock):
    return sock.getsockname()[1]


def profile(path, upstream_port, udp):
    upstream = f"{LO}:{upstream_port}"
    mesh = {"name": "mesh", "type": "tailscale", "control-url": "https://127.0.0.1",
            "auth-key": "controlled-fixture"}
    if udp:
        mesh["udp"] = True
    path.write_text(json.dumps({
        "proxies": [mesh],
        "proxy-groups": [{"name": "guarded", "type": "fallback", "proxies": ["mesh", "DIRECT"]}],
        # Only a literal 127.0.0.1 request can enter the explicit DIRECT group.
        "rules": ["IP-CIDR,127.0.0.1/32,guarded,no-resolve", "MATCH,mesh"],
        "dns": {"enable": True, "listen": f"{LO}:0", "enhanced-mode": "redir-host",
                "nameserver": [upstream], "direct-nameserver": [upstream],
                "x-clashnext-magic-nameserver": upstream},
    }))


def netmap(node, peer, tcp, udp):
    def record(i, name, key, ip):
        return {"ID": i, "StableID": f"fixture-{i}", "Name": name + ".",
                "MachineAuthorized": True, "Key": "nodekey:" + key.hex(), "Addresses": [ip + "/32"]}

    def grant(proto, allow):
        return {"SrcIPs": [LOCAL], "IPProto": [proto],
                "DstPorts": [{"IP": PEER, "Ports": {"First": allow, "Last": allow}}]}

    return {"Node": record(1, "client.controlled.ts.net", node, LOCAL),
            "Peers": [{**record(2, NAME, peer, PEER), "Endpoints": ["192.0.2.1:51820"]}],
            "DNSConfig": {"Proxied": True}, "PacketFilter": [grant(6, tcp), grant(17, udp)]}


def publish(control, frame):
    control.sendall(json.dumps(frame).encode())
    assert control.recv(32) == b"published", "controlled helper did not flush the map"


def wait_dns(addr, present):
    labels = b"".join(bytes([len(s)]) + s.encode() for s in NAME.split("."))
    deadline = time.monotonic() + TIMEOUT
    with socket.socket(type=socket.SOCK_DGRAM) as dns:
        dns.connect(addr)
        dns.settimeout(2)
        while time.monotonic() < deadline:
            ident = os.urandom(2)
            dns.send(ident + bytes.fromhex("01000001000000000000") + labels + b"\0\0\1\0\1")
            msg = dns.recv(512)
            assert msg[:2] == ident and msg[2] & 0x80
            state = (msg[3] & 15, int.from_bytes(msg[6:8], "big"))
            if present and state == (0, 1):
                assert msg[-4:] == socket.inet_aton(PEER)
                return
            if not present and state == (3, 0):
                return
            time.sleep(0.02)
    raise AssertionError("MagicDNS did not observe the expected map generation")


def domain(port_number):
    return bytes([3, len(NAME)]) + NAME.encode() + struct.pack("!H", port_number)


def connect(client, destination):
    client.sendall(b"\x05\x01\x00" + destination)
    return reply(client)[0]


def denied(proxy, destination, expected):
    with socks_stream(proxy) as client:
        assert connect(client, destination) == expected, "unexpected SOCKS authorization result"


def wg(*args, data=None):
    # Key-bearing data stays out of argv, diagnostics and CI logs.
    return subprocess.run(["sudo", "-n", "wg", *args], input=data, capture_output=True,
                          check=True, timeout=TIMEOUT).stdout


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def exercise(binary, mode):
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        tcp = bound(stack, PEER, socket.SOCK_STREAM)
        udp = bound(stack, PEER, socket.SOCK_DGRAM)
        forbidden = bound(stack, PEER, socket.SOCK_STREAM)
        direct = bound(stack, LO, socket.SOCK_STREAM)
        dns_trap = bound(stack, LO, socket.SOCK_DGRAM)
        profile(work / "proxy.json", port(dns_trap), mode != "udp-default")
        listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
        listener.bind(str(work / "control.sock"))
        listener.listen(1)
        listener.settimeout(TIMEOUT)
        cli = subprocess.Popen([binary, "proxy", "--profile", "proxy.json", "--listen", f"{LO}:0",
                                "--enable-dns", "--tail-control", SCRIPTS / "controlled_tail_helper.py"],
                               cwd=work, stdout=subprocess.PIPE)
        stack.callback(stop, cli)
        assert select.select([cli.stdout], [], [], TIMEOUT)[0], "CLI readiness timeout"
        ready = json.loads(cli.stdout.readline())

        def address(field):
            host, number = ready[field].rsplit(":", 1)
            assert host == LO
            return host, int(number)

        proxy, dns_addr = address("listening"), address("dns_listening")
        control = stack.enter_context(listener.accept()[0])
        control.settimeout(TIMEOUT)
        node = control.recv(64)
        assert len(node) == 32
        peer = base64.b64decode(wg("show", "wg0", "public-key").strip(), validate=True)
        node_b64 = base64.b64encode(node)
        wg("addconf", "wg0", "/dev/stdin", data=b"[Peer]\nPublicKey=" + node_b64 +
           b"\nAllowedIPs=" + LOCAL.encode() + b"/32\n")
        publish(control, netmap(node, peer, port(tcp), port(udp)))
        wait_dns(dns_addr, True)

        client = stack.enter_context(socks_stream(proxy))
        assert connect(client, domain(port(tcp))) == 0
        server, source = tcp.accept()
        stack.enter_context(server)
        server.settimeout(TIMEOUT)
        assert source[0] == LOCAL
        nonce = os.urandom(32)
        client.sendall(nonce)
        assert read_exact(server, len(nonce)) == nonce
        server.sendall(nonce[::-1])
        assert read_exact(client, len(nonce)) == nonce[::-1]
        handshakes = dict(row.split() for row in wg("show", "wg0", "latest-handshakes").splitlines())
        assert int(handshakes.get(node_b64, b"0")) > 0, "no handshake for the CLI's node"
        denied(proxy, domain(port(forbidden)), 2)
        denied(proxy, endpoint(LO, port(direct)), 2)
        assert not select.select([forbidden, direct, dns_trap], [], [], 0)[0]
        print(f"{mode}: MagicDNS A, fresh TCP kernel echo, kernel handshake and port ACL passed", flush=True)

        assoc = stack.enter_context(socks_stream(proxy))
        assoc.sendall(b"\x05\x03\x00" + endpoint("0.0.0.0", 0))
        status, relay = reply(assoc)
        assert status == 0 and relay[0] == LO
        datagrams = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        datagrams.connect(relay)
        datagrams.settimeout(TIMEOUT)
        header = bytes(3) + endpoint(PEER, port(udp))
        nonce = os.urandom(32)
        datagrams.send(header + nonce)
        if mode == "udp-default":
            assert not select.select([udp, datagrams, dns_trap], [], [], 1)[0]
            assert cli.poll() is None
            print("udp-default: UDP withheld with profile opt-in omitted", flush=True)
            return
        packet, source = udp.recvfrom(64)
        assert packet == nonce and source[0] == LOCAL
        udp.sendto(nonce[::-1], source)
        assert datagrams.recv(128) == header + nonce[::-1]
        print(f"{mode}: fresh opt-in UDP kernel echo passed", flush=True)

        # SOCKS opens one tunnel exchange per datagram. Hold this one's reply at
        # the kernel target across the transition, on the original association.
        held = os.urandom(32)
        started = time.monotonic()
        datagrams.send(header + held)
        packet, source = udp.recvfrom(64)
        assert packet == held and source[0] == LOCAL
        assert not select.select([client], [], [], 0)[0], "TCP closed before revocation"
        if mode == "withdraw":
            publish(control, {"PeersRemoved": [2]})
        else:
            control.shutdown(socket.SHUT_WR)  # Helper exits, cn sees stdout EOF.
            assert control.recv(1) == b""
        wait_dns(dns_addr, False)
        client.settimeout(2)
        assert client.recv(1) == b"", "the established SOCKS TCP stream stayed open"
        udp.sendto(held[::-1], source)
        assert time.monotonic() - started < 4, "held reply missed the CLI's 5-second UDP deadline"
        datagrams.send(header + os.urandom(32))
        denied(proxy, domain(port(tcp)), 4)  # withdrawn MagicDNS name
        denied(proxy, endpoint(PEER, port(tcp)), 2)
        denied(proxy, endpoint(LO, port(direct)), 2)
        assert not select.select([datagrams, udp, tcp, forbidden, direct, dns_trap], [], [], 1)[0], \
            "unexpected late UDP reply, target traffic or DNS fallback"
        if mode == "withdraw":
            publish(control, {"KeepAlive": True})  # Withdrawal left the helper link alive.
        assert cli.poll() is None
        print(f"{mode}: established TCP closed, in-flight UDP reply dropped, fresh dials denied, "
              "MagicDNS NXDOMAIN, DIRECT/DNS sentinels quiet", flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    for scenario in ("udp-default", "withdraw", "control-eof"):
        exercise(sys.argv[1], scenario)
