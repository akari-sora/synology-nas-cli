"""A small DNS client (standard library only) for `nas mail dns`: A, MX, TXT and PTR lookups over UDP with EDNS0,
falling back to TCP when the answer is truncated. It asks one recursive resolver (default 1.1.1.1) and returns the
answer records; NXDOMAIN and "no such record" are an empty list, anything else raises DnsError."""

from __future__ import annotations

import ipaddress
import random
import socket
import struct

A, PTR, MX, TXT = 1, 12, 15, 16
TYPES = {"A": A, "PTR": PTR, "MX": MX, "TXT": TXT}


class DnsError(Exception):
    pass


def _qname(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if label else b""
        if not raw or len(raw) > 63:
            raise DnsError(f"{name!r} is not a DNS name")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def _name(msg: bytes, off: int) -> tuple:
    """(dotted name, offset after it), following compression pointers."""
    labels, end, jumps = [], None, 0
    while True:
        if off >= len(msg):
            raise DnsError("truncated name")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg) or jumps > 20:
                raise DnsError("bad name pointer")
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            jumps += 1
            continue
        if n == 0:
            return ".".join(labels), (end if end is not None else off + 1)
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n


def parse(msg: bytes, tid: int, qtype: int) -> tuple:
    """(records, truncated) from a DNS answer."""
    if len(msg) < 12:
        raise DnsError("short answer")
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    if rid != tid:
        raise DnsError("answer for another query")
    rcode = flags & 0xF
    if rcode == 3:  # NXDOMAIN
        return [], False
    if rcode:
        raise DnsError(f"resolver answered rcode {rcode}")
    off = 12
    for _ in range(qd):
        _, off = _name(msg, off)
        off += 4
    out = []
    for _ in range(an):
        _, off = _name(msg, off)
        if off + 10 > len(msg):
            raise DnsError("truncated record")
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        if rtype == qtype == A and rdlen == 4:
            out.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == qtype == MX:
            out.append({"preference": struct.unpack(">H", rdata[:2])[0], "exchange": _name(msg, off + 2)[0].lower()})
        elif rtype == qtype == TXT:
            parts, i = [], 0
            while i < len(rdata):
                n = rdata[i]
                parts.append(rdata[i + 1:i + 1 + n].decode("utf-8", "replace"))
                i += 1 + n
            out.append("".join(parts))
        elif rtype == qtype == PTR:
            out.append(_name(msg, off)[0].lower())
        off += rdlen
    return out, bool(flags & 0x0200)


def query(name: str, qtype, server: str = "1.1.1.1", timeout: float = 3.0, port: int = 53) -> list:
    """Answer records of `name`: A -> ['192.0.2.1'], MX -> [{preference, exchange}], TXT -> ['v=spf1 ...'],
    PTR -> ['host.example.com']."""
    qtype = TYPES.get(qtype, qtype)
    tid = random.randint(0, 0xFFFF)
    q = (struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 1) + _qname(name) + struct.pack(">HH", qtype, 1)
         + b"\0" + struct.pack(">HHIH", 41, 4096, 0, 0))  # EDNS0: 4096-byte UDP answers
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(timeout)
            u.sendto(q, (server, port))
            records, truncated = parse(u.recvfrom(8192)[0], tid, qtype)
        if not truncated:
            return records
        with socket.create_connection((server, port), timeout=timeout) as t:
            t.sendall(struct.pack(">H", len(q)) + q)
            buf = b""
            while len(buf) < 2 or len(buf) < 2 + struct.unpack(">H", buf[:2])[0]:
                chunk = t.recv(65535)
                if not chunk:
                    raise DnsError("TCP answer cut off")
                buf += chunk
        return parse(buf[2:2 + struct.unpack(">H", buf[:2])[0]], tid, qtype)[0]
    except (OSError, socket.timeout) as e:
        raise DnsError(f"{server}: {e}")


def reverse_name(ip: str) -> str:
    return ".".join(reversed(str(ipaddress.IPv4Address(ip)).split("."))) + ".in-addr.arpa"
