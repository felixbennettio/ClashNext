"""Use the pinned shadowsocksrr server codecs behind a single fixed loopback destination."""

import collections.abc
import hashlib
import os
import runpy
import socket
import sys
from functools import partial
from pathlib import Path
from types import SimpleNamespace

from Crypto.Cipher import ARC4, ChaCha20
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

bridge = runpy.run_path(str(Path(__file__).with_name("ssr_mihomo_peer.py")))
Variant = bridge["Variant"]
LOOPBACK = bridge["LOOPBACK"]
TIMEOUT = bridge["TIMEOUT"]
PASSWORD = bridge["PASSWORD"].encode()
PROTOCOLS = ("origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b")
OBFS = ("plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth")
USER_ID = (42).to_bytes(4, "little")
USER_KEY = b"fixture-user-key"
HOST_HEADER = "ssr-fixture.invalid"  # Header value only. The fixture never resolves it.

# The workflow checks out the exact upstream revision. Import codecs only, never its relay or DNS code.
sys.path.insert(0, str(Path(os.environ["SSR_REFERENCE_ROOT"]).resolve(strict=True)))
collections.MutableMapping = collections.abc.MutableMapping  # Python 3.12 compatibility for lru_cache
from shadowsocks import encrypt, obfs


def primitive(name, key, iv, op):
    # Replace the legacy platform-specific ctypes loaders at the block/stream primitive boundary.
    # The independent library still performs key derivation, IV handling and all SSR framing/auth.
    if name.startswith("aes-"):
        mode = {"cfb": bridge["CFB"], "ctr": modes.CTR, "cbc": modes.CBC}[name.split("-")[-1]]
        cipher = Cipher(algorithms.AES(key), mode(iv))
        return cipher.encryptor() if op else cipher.decryptor()
    if name == "rc4-md5":
        key = hashlib.md5(key + iv, usedforsecurity=False).digest()
    cipher = ARC4.new(key) if name.startswith("rc4") else ChaCha20.new(key=key, nonce=iv)
    return SimpleNamespace(update=cipher.encrypt if op else cipher.decrypt)


for method, (key_len, iv_len) in {
    "aes-128-cbc": (16, 16), "rc4": (16, 0),  # Inner auth_aes128 / auth_chain primitives
    "aes-128-cfb": (16, 16), "aes-192-cfb": (24, 16), "aes-256-cfb": (32, 16),
    "aes-128-ctr": (16, 16), "aes-192-ctr": (24, 16), "aes-256-ctr": (32, 16),
    "rc4-md5": (16, 16), "chacha20": (32, 8), "chacha20-ietf": (32, 12), "xchacha20": (32, 24),
}.items():
    encrypt.method_supported[method] = (key_len, iv_len, primitive)


def codecs(variant, port, sender, user_key=USER_KEY):
    method = "none" if variant.cipher == "dummy" else variant.cipher
    stream = encrypt.Encryptor(PASSWORD, method)
    protocol, outer = obfs.obfs(variant.protocol), obfs.obfs(variant.obfs)
    overhead = protocol.get_overhead(False) + outer.get_overhead(False)
    for codec in (protocol, outer):
        info = SimpleNamespace(data=codec.init_data(), host=LOOPBACK, port=port,
                               client=sender[0], client_port=sender[1], tcp_mss=1460,
                               buffer_size=32768 - overhead, overhead=overhead, head_len=30,
                               key_str=PASSWORD, key=stream.cipher_key, iv=stream.cipher_iv, recv_iv=b"",
                               users={USER_ID: user_key}, update_user_func=lambda uid: None,
                               protocol_param="", obfs_param=variant.obfs_param)
        codec.set_server_info(info)
    return stream, protocol, outer


def first_wire(connection, variant):
    # The HTTP reference decoder accepts both verbs. Distinguish them on the wire.
    if variant.obfs in ("http_simple", "http_post"):
        wire = bytearray()
        while b"\r\n\r\n" not in wire:
            chunk = connection.recv(65535)
            assert chunk and len(wire) + len(chunk) <= 131072, "invalid SSR HTTP header"
            wire.extend(chunk)
        verb = b"GET" if variant.obfs == "http_simple" else b"POST"
        assert wire.startswith(verb + b" /")
        assert b"\r\nHost: " + HOST_HEADER.encode() + b":" in wire
        return bytes(wire)
    if variant.obfs.startswith("tls1.2_"):
        header = bridge["read_exact"](connection, 5)
        assert header[:3] == b"\x16\x03\x01"
        hello = bridge["read_exact"](connection, int.from_bytes(header[3:5], "big"))
        assert HOST_HEADER.encode() in hello, "missing configured ticket SNI"
        return header + hello
    return connection.recv(65535)


def serve_tcp(listener, target_port, variant):
    connection, sender = listener.accept()
    with connection:
        assert sender[0] == LOOPBACK
        connection.settimeout(TIMEOUT)
        stream, protocol, outer = codecs(variant, listener.getsockname()[1], sender)
        info = protocol.get_server_info()
        expected = bridge["target"](target_port) + b"tcp ping"
        request = b""
        wire = first_wire(connection, variant)
        while len(request) < len(expected):
            assert wire, "EOF before complete SSR request"
            data, encrypted, reply = outer.server_decode(wire)
            if reply:
                connection.sendall(outer.server_encode(b""))
            if encrypted:
                info.recv_iv += data[:len(info.iv) - len(info.recv_iv)]
                data = stream.decrypt(data)
            payload, reply = protocol.server_post_decrypt(data)
            if reply:
                connection.sendall(outer.server_encode(stream.encrypt(protocol.server_pre_encrypt(b""))))
            request += payload
            assert expected.startswith(request), "SSR request has wrong address or payload"
            if len(request) < len(expected):
                wire = connection.recv(65535)
        with socket.create_connection((LOOPBACK, target_port), timeout=TIMEOUT) as echo:
            echo.sendall(request[-8:])
            response = bridge["read_exact"](echo, 8)
        connection.sendall(outer.server_encode(stream.encrypt(protocol.server_pre_encrypt(response))))


def serve_udp(upstream, target_port, variant, *, wrong_user=False):
    packet, sender = upstream.recvfrom(65535)
    assert sender[0] == LOOPBACK
    stream, protocol, _ = codecs(variant, upstream.getsockname()[1], sender,
                                 user_key=b"wrong-user-key" if wrong_user else USER_KEY)
    protocol.get_server_info().recv_iv = packet[:stream.iv_len()]
    payload, uid = protocol.server_udp_post_decrypt(stream.decrypt(packet))
    if wrong_user:
        assert (payload, uid) == (b"", None), "server accepted incorrect user key"
        return
    if variant.protocol_param:
        assert uid == USER_ID, "server did not authenticate configured UID"
    address = bridge["target"](target_port)
    assert payload == address + b"udp ping", "SSR UDP destination or payload mismatch"
    with socket.socket(type=socket.SOCK_DGRAM) as echo:
        echo.settimeout(TIMEOUT)
        echo.connect((LOOPBACK, target_port))
        echo.send(payload[len(address):])
        response = echo.recv(512)
    upstream.sendto(stream.encrypt(protocol.server_udp_pre_encrypt(address + response, uid)), sender)


def run_cases(directory, binary):
    for protocol in PROTOCOLS:
        auth = "42:" + USER_KEY.decode() if protocol.startswith(("auth_aes128", "auth_chain")) else ""
        for outer in OBFS:
            host = HOST_HEADER if outer.startswith(("http_", "tls1.2_")) else ""
            variant = Variant("aes-128-cfb", protocol, outer, auth, host)
            print(f"Reference peer TCP {variant.protocol}/{variant.obfs}", flush=True)
            bridge["run_tcp_case"](directory, binary, variant, serve_tcp)
        # Mihomo's packet adapter applies the protocol and stream cipher, bypassing obfs.
        variant = Variant("aes-128-cfb", protocol, "plain", auth)
        reject = partial(serve_udp, wrong_user=True) if protocol.startswith("auth_aes128") else None
        bridge["run_udp_case"](directory, binary, variant, serve_udp, reject)
    for method in ("aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "rc4-md5", "chacha20",
                   "chacha20-ietf", "xchacha20", "none", "dummy"):
        variant = Variant(method)
        bridge["run_tcp_case"](directory, binary, variant, serve_tcp)
        bridge["run_udp_case"](directory, binary, variant, serve_udp)


if __name__ == "__main__":
    bridge["main"](run_cases)
