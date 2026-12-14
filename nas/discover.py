"""`discover`: find Synology boxes on the LAN and tell a running DSM from Synology Web Assistant (DSM not
installed or not booted) from anything else that answers on port 5000/5001.

Candidates come from the ARP table (Synology MAC prefixes) plus `--host` addresses, and with `--subnet` from a
TCP probe of ports 5000/5001 on every address (bounded concurrency, short timeouts). Each candidate is
classified by what it answers, not by the open port (AirPlay receivers listen on 5000 too, `Server: AirTunes`):

- web_assistant: GET /webman/get_state.cgi returns JSON with data.dsinfo (model, status, disk_sysinfo, ...);
- dsm: GET /webapi/query.cgi?api=SYNO.API.Info returns {"success": true, ...}; the login page <title> is shown;
- other: anything else.

No credentials are sent. These requests go through `_get()`: a plain HTTP/1.0 GET on a socket (no proxies, no
redirects followed), no certificate check or trust-on-first-use pin, because nothing secret is sent and a pin for
a box that may be a different device (or Web Assistant) must not be recorded; each request ends within its timeout
however slowly the peer sends, and reads at most MAX_BODY bytes. Text the devices send (titles, hostnames,
Server headers) is data: in --json / MCP results it is capped at DEVICE_TEXT_MAX characters with control and
bidi-override characters removed (`_text`), and passed through `clean()` before it is printed.
"""

from __future__ import annotations

import html
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time
import urllib.parse

from .errors import NasError
from .ioc import clean

SYNOLOGY_OUIS = ("00:11:32", "90:09:d0")
WEB_ASSISTANT_PORT = 5000
ENDPOINTS = [("http", 5000), ("https", 5001)]  # (scheme, port) tried on every candidate
MAX_SUBNET = 4096
HTTP_TIMEOUT = 4.0  # seconds for one whole request: connect, TLS, send, last byte
MAX_BODY = 65536  # the pages read here (get_state.cgi, SYNO.API.Info, the login page head) are small

# Web Assistant statuses seen on real boxes; any other value is reported as it is.
STATUS_TEXT = {
    "sys_migrat": "disks from another model or DSM version: Web Assistant offers Migrate",
    "sys_crash": "DSM has been reset (e.g. RESET button Mode 2) and has to be reinstalled",
}


DEVICE_TEXT_MAX = 160
# C0 / C1 controls and the bidi embedding / override / isolate marks (they can reorder what a terminal shows)
_UNSAFE_CHARS = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _text(v, limit: int = DEVICE_TEXT_MAX) -> str | None:
    """A value a device sent, as data: text (lists / objects as JSON), unsafe characters removed, capped."""
    if v is None:
        return None
    if not isinstance(v, str):
        v = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
    return _UNSAFE_CHARS.sub("", v)[:limit]


def _flag(v):
    return v if isinstance(v, bool) else None


def _num(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def norm_mac(mac) -> str | None:
    """'0:11:32:a:b:4f' (macOS arp drops leading zeros) or '00-11-32-0A-0B-4F' -> '00:11:32:0a:0b:4f'."""
    parts = re.split(r"[:-]", str(mac or "").strip())
    if len(parts) != 6 or not all(1 <= len(p) <= 2 for p in parts):
        return None
    try:
        return ":".join("%02x" % int(p, 16) for p in parts)
    except ValueError:
        return None


def is_synology(mac: str | None) -> bool:
    return bool(mac) and mac[:8] in SYNOLOGY_OUIS


_ARP_BSD = re.compile(r"\((\d{1,3}(?:\.\d{1,3}){3})\) at ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})")
_ARP_WIN = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s", re.M)
_ARP_PROC = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s", re.M)


def parse_arp(text: str) -> dict:
    """{ip: mac} from `arp -an` (macOS, BSD, Linux net-tools), Windows `arp -a` or /proc/net/arp."""
    out = {}
    for rx in (_ARP_BSD, _ARP_WIN, _ARP_PROC):
        for ip, mac in rx.findall(text or ""):
            m = norm_mac(mac)
            if m and m != "00:00:00:00:00:00":
                out.setdefault(ip, m)
    return out


def read_arp() -> str:
    """The ARP table as text ('' when it cannot be read)."""
    try:
        with open("/proc/net/arp", encoding="utf-8") as f:
            return f.read()
    except OSError:
        pass
    try:
        p = subprocess.run(["arp", "-a"] if os.name == "nt" else ["arp", "-an"], capture_output=True, text=True,
                           timeout=10)
        return p.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _ssl_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # discovery sends nothing secret; see the module docstring
    return ctx


def _get(url: str, timeout: float, op=None) -> tuple:
    """GET url: (HTTP status, headers with lower-case names, body text of at most MAX_BODY bytes), or
    (None, {}, error text). The whole request ends within `timeout`, also when the peer sends one byte at a time
    (every recv waits only for the time left, and a timer shuts the socket at the deadline as a backstop for the TLS
    handshake). `op` is not used (kept for callers of the urllib version)."""
    u = urllib.parse.urlsplit(url)
    host, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    deadline = time.monotonic() + timeout
    socks, fired = [], []

    def cut():
        fired.append(True)
        for sk in socks:
            try:
                sk.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    timer = threading.Timer(timeout, cut)
    timer.daemon = True
    timer.start()
    data, head_len, length = b"", None, None
    try:
        sk = socket.create_connection((host, port), timeout=timeout)
        socks.append(sk)
        try:
            if u.scheme == "https":
                sk = _ssl_context().wrap_socket(sk, server_hostname=host)
                socks.append(sk)
            name = (f"[{host}]" if ":" in host else host) + (f":{u.port}" if u.port else "")
            sk.sendall(f"GET {path} HTTP/1.0\r\nHost: {name}\r\nUser-Agent: synology-nas-cli\r\nAccept: */*\r\n"
                       "Connection: close\r\n\r\n".encode("ascii", "replace"))
            while head_len is None or len(data) - head_len < min(MAX_BODY, length if length is not None else MAX_BODY):
                left = deadline - time.monotonic()
                if left <= 0:
                    raise socket.timeout(f"no complete answer within {timeout:g} s")
                sk.settimeout(left)
                chunk = sk.recv(16384)
                if fired:
                    raise socket.timeout(f"no complete answer within {timeout:g} s")
                if not chunk:
                    break
                data += chunk
                if head_len is None and b"\r\n\r\n" in data:
                    head_len = data.index(b"\r\n\r\n") + 4
                    m = re.search(rb"\r\ncontent-length:\s*(\d+)", data[:head_len], re.I)
                    length = int(m.group(1)) if m else None
                if head_len is None and len(data) > 65536:
                    raise ValueError("headers too long")
        finally:
            sk.close()
    except socket.timeout as e:  # the deadline, or one recv; Python 3.10+ calls this class TimeoutError
        return None, {}, f"timeout: {e}"
    except Exception as e:  # refused, TLS on a plain port ...
        return None, {}, f"{type(e).__name__}: {e}"
    finally:
        timer.cancel()
    if head_len is None:
        return None, {}, "not an HTTP answer"
    lines = data[:head_len].decode("iso-8859-1").split("\r\n")
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
    if not m:
        return None, {}, "not an HTTP answer"
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        if k.strip():
            headers.setdefault(k.strip().lower(), v.strip())
    return int(m.group(1)), headers, data[head_len:head_len + MAX_BODY].decode("utf-8", "replace")


def _json(body: str):
    try:
        return json.loads(body)
    except ValueError:
        return None


def _url(scheme: str, host: str, port: int) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"{scheme}://{h}:{port}"


def get_state(base: str, timeout: float = HTTP_TIMEOUT, op=None) -> dict | None:
    """Web Assistant's get_state.cgi data ({has_disk, dsinfo: {...}}), or None (DSM answers with an HTML page)."""
    st, _, body = _get(base + "/webman/get_state.cgi", timeout, op)
    d = _json(body) if st == 200 else None
    if isinstance(d, dict) and d.get("success") and isinstance(d.get("data"), dict) and \
            isinstance(d["data"].get("dsinfo"), dict):
        return d["data"]
    return None


def web_assistant_info(host: str, base: str, data: dict) -> dict:
    """The fields of get_state.cgi worth showing, a one-line detail and the next step (base: where it answered)."""
    ds = data.get("dsinfo") or {}
    disk = ds.get("disk_sysinfo") if isinstance(ds.get("disk_sysinfo"), dict) else {}
    status = _text(ds.get("status"), 40)  # not a string (list, object): shown as text, an unknown status
    url = base
    build = disk.get("build_num")
    info = {"status": status, "status_text": STATUS_TEXT.get(status) if status else None, "model": _text(ds.get("model")),
            "hostname": _text(ds.get("hostname")), "build_ver": _text(ds.get("build_ver")),
            "mac": norm_mac(ds.get("mac_addr")), "disk_count": _num(ds.get("disk_count")),
            "has_disk": _flag(data.get("has_disk")), "is_installing": _flag(ds.get("is_installing")),
            "internet_install_version": _text(ds.get("internet_install_version")),
            "disk_model": _text(disk.get("model")), "disk_version": _text(disk.get("version")),
            "disk_build": build if _num(build) is not None else _text(build, 40), "url": url}
    detail = f"DSM is not running on {host}: Web Assistant status {clean(status, 40)}"
    if info["disk_model"] or info["disk_version"]:
        detail += f" — disks from {clean(info['disk_model'] or '?', 40)} DSM {clean(info['disk_version'] or '?', 20)}"
    elif info["status_text"]:
        detail += f" — {info['status_text']}"
    if info["is_installing"]:
        step = f"DSM is being installed; wait, then open {url}"
    elif info["has_disk"] is False:
        step = f"no disk found: insert the disks, then open {url}"
    elif status == "sys_migrat":
        step = f"open {url} to migrate"
    elif status == "sys_crash":
        step = f"open {url} to reinstall DSM"
    else:
        step = f"open {url} (Synology Web Assistant)"
    info.update(detail=detail, next_step=step)
    return info


def web_assistant_at(origins: list, include_default_port: bool = True, include_origin: bool = True,
                     timeout: float = HTTP_TIMEOUT) -> dict | None:
    """First origin whose host answers as Web Assistant: on the origin itself (include_origin) and on
    http://HOST:5000 (include_default_port). {"origin", "ip", ...web_assistant_info} or None.

    Only plain-HTTP answers count: an https origin is pinned, and an answer read here without checking its
    certificate must not stand in for DSM (a man in the middle could otherwise turn a pin mismatch into "DSM is
    not running"). An https origin is left to the pinned sign-in, and its host's http://HOST:5000 is asked."""
    for origin in origins:
        u = urllib.parse.urlsplit(origin)
        if not u.hostname:
            continue
        bases = [origin.rstrip("/")] if include_origin and u.scheme == "http" else []
        if include_default_port:
            bases.append(_url("http", u.hostname, WEB_ASSISTANT_PORT))
        for base in dict.fromkeys(bases):
            data = get_state(base, timeout)
            if data is not None:
                return dict(web_assistant_info(u.hostname, base, data), origin=origin, ip=u.hostname)
    return None


def _title(body: str) -> str | None:
    # only the head of the page: a lazy match over a large page with many "<title" and no "</title>" is quadratic
    m = re.search(r"<title[^>]*>(.*?)</title>", (body or "")[:16384], re.I | re.S)
    # DSM titles use &nbsp; between words; any Unicode space becomes one plain space
    return (_text(re.sub(r"\s+", " ", html.unescape(m.group(1))).strip(), 120) or None) if m else None


def classify(host: str, endpoints=None, timeout: float = HTTP_TIMEOUT, op=None) -> dict:
    """{ip, kind: dsm | web_assistant | other | no_answer, url, ...} from what host answers on the endpoints."""
    seen = []
    for scheme, port in endpoints or ENDPOINTS:
        base = _url(scheme, host, port)
        data = get_state(base, timeout, op)
        if data is not None:
            return dict(web_assistant_info(host, base, data), ip=host, kind="web_assistant")
        st, hdr, body = _get(base + "/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth",
                             timeout, op)
        d = _json(body) if st == 200 else None
        if isinstance(d, dict) and d.get("success") is True:
            st2, _, page = _get(base + "/", timeout, op)
            return {"ip": host, "kind": "dsm", "url": base, "title": _title(page) if st2 == 200 else None}
        if st is not None:
            seen.append({"url": base, "http_status": st, "server": _text(hdr.get("server"), 80) or None,
                         "redirect": _text(hdr.get("location"), 120) or None})
    if seen:
        return dict(seen[0], ip=host, kind="other")
    return {"ip": host, "kind": "no_answer", "url": None}


_HOSTNAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                       r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?")


def valid_host(h: str) -> bool:
    """An IP address or a DNS host name: nothing that adds a scheme, port, path or query to the URLs built from it."""
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return bool(_HOSTNAME.fullmatch(h or ""))


def _classify_safe(ip: str, timeout: float) -> dict:
    try:
        return classify(ip, timeout=timeout)
    except Exception as e:  # one device that answers something odd does not end the run
        return {"ip": ip, "kind": "other", "url": None, "error": clean(f"{type(e).__name__}: {e}", 200)}


def _subnet_hosts(cidr: str) -> list:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        raise NasError(f"--subnet {cidr!r}: {e}")
    if net.num_addresses > MAX_SUBNET:
        raise NasError(f"--subnet {cidr} has {net.num_addresses} addresses; at most {MAX_SUBNET} (a /20) per run")
    return [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]


def _summary(h: dict) -> str:
    if h["kind"] == "web_assistant":
        return f"{clean(h.get('model') or '?', 30)}  {h['detail']}"
    if h["kind"] == "dsm":
        return f"DSM at {h['url']}" + (f"  title \"{clean(h['title'], 120)}\"" if h.get("title") else "")
    if h["kind"] == "other" and h.get("error"):
        return f"could not classify: {h['error']}"
    if h["kind"] == "other":
        return (f"HTTP {h['http_status']} at {h['url']}" + (f"  Server: {clean(h['server'], 80)}" if h.get("server") else "")
                + (f"  redirect to {clean(h['redirect'], 120)}" if h.get("redirect") else ""))
    return "no answer on " + ", ".join(f"{p}" for _, p in ENDPOINTS)


def discover(args):
    from .commands import probe_ports
    for h in getattr(args, "host", None) or []:
        if not valid_host(h):
            raise NasError(f"--host {clean(h, 80)!r}: an IP address or a host name (no scheme, port or path)")
    arp = parse_arp(read_arp())
    candidates = {ip: "arp" for ip, mac in arp.items() if is_synology(mac)}
    for h in getattr(args, "host", None) or []:
        candidates.setdefault(h, "host")
    scanned = []
    for cidr in getattr(args, "subnet", None) or []:
        hosts = _subnet_hosts(cidr)
        scanned.append(cidr)
        ports = {p: "" for _, p in ENDPOINTS}
        res = probe_ports([(h, h) for h in hosts], ports, args.probe_timeout)
        for h in hosts:
            if any(res[(h, p)] == "OPEN" for p in ports):
                candidates.setdefault(h, "subnet")
        arp.update(parse_arp(read_arp()))  # the probe filled the ARP table
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=16) as ex:
        found = list(ex.map(lambda ip: _classify_safe(ip, args.timeout), sorted(candidates, key=_ip_key)))
    for h in found:
        h["source"] = candidates[h["ip"]]
        h["mac"] = arp.get(h["ip"]) or h.get("mac")  # Web Assistant may report one port's MAC on both addresses
    # one device per MAC prefix: a NAS with two LAN ports has two addresses whose MACs differ in the last byte
    groups = {}
    for h in found:
        key = h["mac"][:14] if h.get("mac") and (is_synology(h["mac"]) or h["kind"] != "other") else h["ip"]
        groups.setdefault(key, []).append(h)
    devices = [{"key": k, "ips": [h["ip"] for h in hs], "macs": sorted({h["mac"] for h in hs if h.get("mac")}),
                "kind": next((h["kind"] for h in hs if h["kind"] in ("web_assistant", "dsm")), hs[0]["kind"])}
               for k, hs in groups.items()]
    lines = []
    if not found:
        lines.append("No Synology device found" + ("" if scanned else " in the ARP table") + ". "
                     + ("Try --subnet 192.168.1.0/24 (your LAN) or --host IP." if not scanned else ""))
    for dev in devices:
        hs = groups[dev["key"]]
        macs = "/".join([dev["macs"][0]] + [m[15:] for m in dev["macs"][1:]]) if dev["macs"] else "-"
        lines.append(f"{', '.join(dev['ips'])}  [{macs}]  {dev['kind']}")
        for h in hs:
            lines.append(f"    {h['ip']}: {_summary(h)}")
            if h.get("next_step"):
                lines.append(f"    -> {h['next_step']}")
    data = {"hosts": found, "devices": devices, "sources": {"arp_synology": sum(1 for v in candidates.values() if v == "arp"),
                                                            "subnets": scanned, "hosts": list(getattr(args, "host", None) or [])}}
    return lines, data


def _ip_key(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a), "")
    except ValueError:
        return (9, 0, ip)
