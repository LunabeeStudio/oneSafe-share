"""Minimal STUN Binding client (RFC 5389), UDP only — checks that a coturn answers."""

from __future__ import annotations

import secrets
import socket
import struct

_MAGIC = 0x2112A442
_BINDING_REQUEST = 0x0001
_BINDING_SUCCESS = 0x0101
_XOR_MAPPED_ADDRESS = 0x0020


def binding(host: str, port: int = 3478, *, timeout: float = 2.0, tries: int = 3) -> str:
    """Send a Binding request; return the reflexive `ip:port` the server saw.

    Raises TimeoutError when nothing answers, ValueError on a malformed or error response.
    """
    txid = secrets.token_bytes(12)
    request = struct.pack("!HHI", _BINDING_REQUEST, 0, _MAGIC) + txid
    data = b""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        for _ in range(tries):
            s.sendto(request, (host, port))
            try:
                data, _addr = s.recvfrom(2048)
            except TimeoutError:
                continue
            if len(data) >= 20 and data[8:20] == txid:
                break
        else:
            raise TimeoutError(f"no STUN answer from {host}:{port} (udp)")
    msg_type, length, cookie = struct.unpack("!HHI", data[:8])
    if cookie != _MAGIC or msg_type != _BINDING_SUCCESS:
        raise ValueError(f"unexpected STUN message type 0x{msg_type:04x}")
    pos, end = 20, min(len(data), 20 + length)
    while pos + 4 <= end:
        attr, alen = struct.unpack("!HH", data[pos : pos + 4])
        value = data[pos + 4 : pos + 4 + alen]
        if attr == _XOR_MAPPED_ADDRESS and len(value) >= 8 and value[1] == 0x01:  # IPv4
            xport = struct.unpack("!H", value[2:4])[0] ^ (_MAGIC >> 16)
            xip = bytes(b ^ m for b, m in zip(value[4:8], struct.pack("!I", _MAGIC), strict=True))
            return f"{socket.inet_ntoa(xip)}:{xport}"
        pos += 4 + alen + (-alen % 4)
    return "binding ok"
