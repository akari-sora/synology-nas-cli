"""A small DNS client (standard library only) for `nas mail dns`: A, MX, TXT and PTR lookups over UDP with EDNS0,
falling back to TCP when the answer is truncated. It asks one recursive resolver (default 1.1.1.1) and returns the
answer records; NXDOMAIN and "no such record" are an empty list, anything else raises DnsError."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time

A, PTR, MX, TXT, AAAA = 1, 12, 15, 16, 28
TYPES = {"A": A, "PTR": PTR, "MX": MX, "TXT": TXT}


class DnsError(Exception):
    pass


class _Mismatch(DnsError):
    """A datagram that is not the answer to this query (another id or question): keep waiting."""


def _qname(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        try:
            raw = label.encode("idna") if label else b""
        except UnicodeError:
            raise DnsError(f"{name!r} is not a DNS name")
        if not raw or len(raw) > 63:
            raise DnsError(f"{name!r} is not a DNS name")
        out += bytes([len(raw)]) + raw
    if len(out) > 254:
        raise DnsError(f"{name!r} is not a DNS name (too long)")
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
        if n & 0xC0:
            raise DnsError("bad label")
        if n == 0:
            return ".".join(labels), (end if end is not None else off + 1)
        if off + 1 + n > len(msg):
            raise DnsError("truncated name")
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n


def parse(msg: bytes, tid: int, qtype: int, qname: str | None = None) -> tuple:
    """(records, truncated) from a DNS answer; anything malformed is a DnsError."""
    try:
        return _parse(msg, tid, qtype, qname)
    except DnsError:
        raise
    except (struct.error, IndexError, ValueError, UnicodeError) as e:
        raise DnsError(f"malformed answer ({type(e).__name__})")


def _parse(msg: bytes, tid: int, qtype: int, qname: str | None) -> tuple:
    if len(msg) < 12:
        raise DnsError("short answer")
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    if rid != tid:
        raise _Mismatch("answer for another query")
    if not flags & 0x8000:
        raise _Mismatch("not an answer (QR not set)")
    off = 12
    rcode = flags & 0xF
    if qd == 0 and rcode:  # REFUSED, FORMERR, SERVFAIL ... may come without the question: still this query's answer
        if rcode == 3:
            return [], False
        raise DnsError(f"resolver answered rcode {rcode}")
    if qd != 1:
        raise _Mismatch("answer without the question")
    name, off = _name(msg, off)
    if off + 4 > len(msg):
        raise DnsError("truncated question")
    rtype_q, rclass_q = struct.unpack(">HH", msg[off:off + 4])
    off += 4
    if (rtype_q, rclass_q) != (qtype, 1) or (qname is not None and name.lower() != qname.rstrip(".").lower()):
        raise _Mismatch("answer for another question")
    if rcode == 3:  # NXDOMAIN
        return [], False
    if rcode:
        raise DnsError(f"resolver answered rcode {rcode}")
    out = []
    for _ in range(an):
        _, off = _name(msg, off)
        if off + 10 > len(msg):
            raise DnsError("truncated record")
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        if off + rdlen > len(msg):
            raise DnsError("truncated record data")
        rdata = msg[off:off + rdlen]
        if rtype == A and rdlen != 4 or rtype == AAAA and rdlen != 16 or rtype == MX and rdlen < 3:
            raise DnsError(f"record of type {rtype} with {rdlen} bytes of data")
        if rtype == qtype == A:
            out.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == qtype == MX:
            out.append({"preference": struct.unpack(">H", rdata[:2])[0], "exchange": _name(msg, off + 2)[0].lower()})
        elif rtype == qtype == TXT:
            parts, i = [], 0
            while i < len(rdata):
                n = rdata[i]
                if i + 1 + n > len(rdata):
                    raise DnsError("truncated TXT string")
                parts.append(rdata[i + 1:i + 1 + n].decode("utf-8", "replace"))
                i += 1 + n
            out.append("".join(parts))
        elif rtype == qtype == PTR:
            out.append(_name(msg, off)[0].lower())
        off += rdlen
    return out, bool(flags & 0x0200)


def query(name: str, qtype, server: str = "1.1.1.1", timeout: float = 3.0, port: int = 53) -> list:
    """Answer records of `name`: A -> ['192.0.2.1'], MX -> [{preference, exchange}], TXT -> ['v=spf1 ...'],
    PTR -> ['host.example.com']. `timeout` bounds the whole lookup (UDP, then TCP when truncated)."""
    qtype = TYPES.get(qtype, qtype)
    deadline = time.monotonic() + timeout
    tid = secrets.randbelow(0x10000)
    q = (struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 1) + _qname(name) + struct.pack(">HH", qtype, 1)
         + b"\0" + struct.pack(">HHIH", 41, 4096, 0, 0))  # EDNS0: 4096-byte UDP answers
    asked = _name(q, 12)[0]  # the name as sent (IDNA), which the answer must repeat

    def left() -> float:
        r = deadline - time.monotonic()
        if r <= 0:
            raise DnsError(f"{server}: timed out")
        return r

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.connect((server, port))  # answers from any other address are dropped by the kernel
            u.send(q)
            while True:
                u.settimeout(left())
                try:
                    records, truncated = parse(u.recv(8192), tid, qtype, asked)
                    break
                except _Mismatch:
                    continue
        if not truncated:
            return records
        with socket.create_connection((server, port), timeout=left()) as t:
            t.sendall(struct.pack(">H", len(q)) + q)
            buf = b""
            while len(buf) < 2 or len(buf) < 2 + struct.unpack(">H", buf[:2])[0]:
                t.settimeout(left())
                chunk = t.recv(65535)
                if not chunk:
                    raise DnsError("TCP answer cut off")
                buf += chunk
        return parse(buf[2:2 + struct.unpack(">H", buf[:2])[0]], tid, qtype, asked)[0]
    except (OSError, socket.timeout) as e:
        raise DnsError(f"{server}: {e}")


def reverse_name(ip: str) -> str:
    try:
        return ".".join(reversed(str(ipaddress.IPv4Address(ip)).split("."))) + ".in-addr.arpa"
    except ValueError:
        raise DnsError(f"{ip!r} is not an IPv4 address")
