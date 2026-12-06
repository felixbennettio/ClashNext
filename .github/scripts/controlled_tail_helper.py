#!/usr/bin/python3 -I
"""CI-only controlled map source for cn's helper protocol. No TS2021 login."""
import json
import re
import socket
import struct
import sys


# cn closes stdin after its registration config. Retain only the node public key.
node = json.load(sys.stdin)["node_public"]
assert re.fullmatch(r"nodekey:[0-9a-f]{64}", node)
with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as control:
    control.connect("control.sock")  # Private fixture working directory.
    control.sendall(bytes.fromhex(node[8:]))
    while data := control.recv(65536):
        sys.stdout.buffer.write(struct.pack("<I", len(data)) + data)
        sys.stdout.buffer.flush()
        control.sendall(b"published")
