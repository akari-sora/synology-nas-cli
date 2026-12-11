"""Offline checks of `nas discover` and of Web Assistant awareness in `nas setup` / `nas doctor`: ARP parsing
(macOS drops leading zeros), classification by response against HTTP servers on 127.0.0.1 (Web Assistant, DSM,
DSM redirecting to HTTPS, an AirPlay-like receiver), grouping by MAC prefix, and that nothing secret is sent."""
import json
import os
import socket
import sys
import tempfile
import threading
import types
from http.server import BaseHTTPRequestHandler, HTTPServer

import _env

from nas import cli, discover, onboard
from nas.errors import NasError

T = tempfile.mkdtemp(prefix="discover-", dir=_env.TMP)

# --- ARP tables -----------------------------------------------------------------------------------------------
MAC_ARP = """? (192.0.2.1) at 0:1:2:3:4:5 on en0 ifscope [ethernet]
? (192.0.2.20) at 0:11:32:a:b:4f on en0 ifscope [ethernet]
? (192.0.2.21) at 0:11:32:a:b:50 on en0 ifscope [ethernet]
? (192.0.2.30) at 90:9:d0:1:2:3 on en0 ifscope [ethernet]
? (192.0.2.99) at (incomplete) on en0 ifscope [ethernet]
"""
LINUX_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.0.2.20       0x1         0x2         00:11:32:0a:0b:4f     *        eth0
192.0.2.7        0x1         0x0         00:00:00:00:00:00     *        eth0
"""
WIN_ARP = """Interface: 192.0.2.5 --- 0x4
  Internet Address      Physical Address      Type
  192.0.2.21            00-11-32-0a-0b-50     dynamic
"""
arp = discover.parse_arp(MAC_ARP)
assert arp == {"192.0.2.1": "00:01:02:03:04:05", "192.0.2.20": "00:11:32:0a:0b:4f", "192.0.2.21": "00:11:32:0a:0b:50",
               "192.0.2.30": "90:09:d0:01:02:03"}, arp
assert [ip for ip, m in arp.items() if discover.is_synology(m)] == ["192.0.2.20", "192.0.2.21", "192.0.2.30"]
assert discover.parse_arp(LINUX_ARP) == {"192.0.2.20": "00:11:32:0a:0b:4f"}
assert discover.parse_arp(WIN_ARP) == {"192.0.2.21": "00:11:32:0a:0b:50"}
assert discover.norm_mac("00:11:32:0a:0b:4f0") is None and discover.norm_mac("zz:11:32:0a:0b:4f") is None

# --- fake devices on 127.0.0.1 ---------------------------------------------------------------------------------
STATE = {"success": True, "data": {"has_disk": True, "dsinfo": {
    "model": "DS920+", "status": "sys_migrat", "build_ver": "6.2.4-25556", "ip_addr": "127.0.0.1",
    "mac_addr": "00:11:32:0a:0b:4f", "disk_count": 4, "is_installing": False,
    "internet_install_version": "DSM 7.4.1-90080", "hostname": "SynologyNAS",
    "disk_sysinfo": {"model": "DS918+", "version": "6.2.3", "build_num": 25426, "admin_port": 5000}}}}
SEEN = []


def server(kind, tls=None):
    class H(BaseHTTPRequestHandler):
        def _reply(self, code, body, ctype="text/html", extra=None):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            SEEN.append((kind, "GET", self.path, dict(self.headers)))
            if kind == "wa":
                if self.path == "/webman/get_state.cgi":
                    return self._reply(200, json.dumps(STATE), "application/json")
                return self._reply(404, "<html>Web Assistant</html>")
            if kind == "dsm":
                if self.path.startswith("/webapi/query.cgi"):
                    return self._reply(200, json.dumps({"success": True, "data": {"SYNO.API.Auth": {
                        "path": "entry.cgi", "minVersion": 1, "maxVersion": 7}}}), "application/json")
                if self.path == "/":
                    return self._reply(200, "<html><head><title>nas-office&nbsp;&amp;\xa0co\x1b[31m</title></head></html>")
                return self._reply(404, "<html><title>Error</title></html>")
            if kind == "redirect":
                return self._reply(301, "", extra={"Location": "https://127.0.0.1:5001/"})
            return self._reply(403, "")

        def version_string(self):  # the Server header
            return "AirTunes/770.8.1" if kind == "air" else "nginx"

        def do_POST(self):
            SEEN.append((kind, "POST", self.path, dict(self.headers)))
            self._reply(200, json.dumps({"success": False, "error": {"code": 400}}), "application/json")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    if tls:
        srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        srv.handle_error = lambda request, client_address: None  # the client drops a certificate it does not trust
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_port


(wa_srv, WA), (dsm_srv, DSM), (rd_srv, RD), (air_srv, AIR) = (server(k) for k in ("wa", "dsm", "redirect", "air"))
dead = socket.socket()
dead.bind(("127.0.0.1", 0))
DEAD = dead.getsockname()[1]
dead.close()

# a peer that drips bytes cannot hold a request past its timeout (headers or body); bodies are capped
import socketserver  # noqa: E402
import time  # noqa: E402


class Drip(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(4096)
        mode = self.server.mode
        try:
            if mode == "big":
                body = b"x" * 200000
                self.request.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                return
            self.request.sendall(b"HTTP/1.0 200 OK\r\n" + (b"\r\n" if mode == "body" else b""))
            for _ in range(200):
                time.sleep(0.05)
                self.request.sendall(b"x" if mode == "body" else b"X-A: b\r\n")
        except OSError:
            pass


drips = {}
for mode in ("body", "headers", "big"):
    srv_ = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Drip)
    srv_.daemon_threads, srv_.mode = True, mode
    threading.Thread(target=srv_.serve_forever, daemon=True).start()
    drips[mode] = srv_
for mode in ("body", "headers"):
    t0 = time.monotonic()
    st, _, err = discover._get(f"http://127.0.0.1:{drips[mode].server_address[1]}/webman/get_state.cgi", 0.5)
    assert st is None and "timeout" in err and time.monotonic() - t0 < 1.5, (mode, st, err, time.monotonic() - t0)
st, hdr, body = discover._get(f"http://127.0.0.1:{drips['big'].server_address[1]}/", 2)
assert st == 200 and len(body) == discover.MAX_BODY and hdr["content-length"] == "200000", (st, len(body))
t0 = time.monotonic()
assert discover.web_assistant_at([f"http://127.0.0.1:{drips['body'].server_address[1]}"], include_default_port=False,
                                 timeout=0.5) is None and time.monotonic() - t0 < 1.5
for srv_ in drips.values():
    srv_.shutdown()

c = discover.classify("127.0.0.1", [("http", WA)])
assert c["kind"] == "web_assistant" and c["status"] == "sys_migrat" and c["model"] == "DS920+", c
assert (c["disk_model"], c["disk_version"], c["mac"]) == ("DS918+", "6.2.3", "00:11:32:0a:0b:4f"), c
assert c["detail"] == "DSM is not running on 127.0.0.1: Web Assistant status sys_migrat — disks from DS918+ DSM 6.2.3"
assert c["next_step"] == f"open http://127.0.0.1:{WA} to migrate", c
c = discover.classify("127.0.0.1", [("http", DSM)])
assert c == {"ip": "127.0.0.1", "kind": "dsm", "url": f"http://127.0.0.1:{DSM}", "title": "nas-office & co[31m"}, c
# the title is looked for in the first 16 KB only (a pathological page stays fast)
t0 = time.monotonic()
assert discover._title("<title>" * 60000) is None and time.monotonic() - t0 < 1.0, time.monotonic() - t0
assert discover._title("x" * 17000 + "<title>late</title>") is None and discover._title("<title>a</title>") == "a"
c = discover.classify("127.0.0.1", [("http", AIR)])  # open port 5000, not a Synology: classified by the answer
assert c["kind"] == "other" and c["server"] == "AirTunes/770.8.1" and c["http_status"] == 403, c
c = discover.classify("127.0.0.1", [("http", RD), ("http", DSM)])  # DSM's HTTP port redirects to HTTPS
assert c["kind"] == "dsm" and c["url"].endswith(str(DSM)), c
c = discover.classify("127.0.0.1", [("http", RD)])
assert c["kind"] == "other" and c["redirect"] == "https://127.0.0.1:5001/", c
assert discover.classify("127.0.0.1", [("http", DEAD)])["kind"] == "no_answer"
# device strings in the data: capped, control and bidi-override characters removed; odd types coerced
STATE["data"]["dsinfo"].update(hostname="evil\u202e\x1b[2Jname" + "h" * 500, model="DS\x00920+\u2066", disk_count="4",
                               is_installing="yes")
c = discover.classify("127.0.0.1", [("http", WA)])
assert c["hostname"] == "evil[2Jname" + "h" * (discover.DEVICE_TEXT_MAX - 11) and c["model"] == "DS920+", c
assert c["disk_count"] is None and c["is_installing"] is None, c
assert not any(ch in json.dumps(c, ensure_ascii=False) for ch in ("\u202e", "\x1b", "\x00", "\u2066")), c
STATE["data"]["dsinfo"].update(hostname="SynologyNAS", model="DS920+", disk_count=4, is_installing=False)
# a status that is not a string (list, object, number) is an unknown status, not a crash
for odd in (["sys_migrat"], {"a": 1}, 7):
    STATE["data"]["dsinfo"]["status"] = odd
    c = discover.classify("127.0.0.1", [("http", WA)])
    assert c["kind"] == "web_assistant" and isinstance(c["status"], str) and c["status_text"] is None, (odd, c)
    assert c["next_step"] == f"open http://127.0.0.1:{WA} (Synology Web Assistant)", c
STATE["data"]["dsinfo"]["status"] = "sys_migrat"
# other Web Assistant states: reset (Mode 2), installing, no disk, unknown
for st, extra, want in (("sys_crash", {}, "to reinstall DSM"), ("x_new", {"is_installing": True}, "being installed"),
                        ("x_new", {}, "(Synology Web Assistant)")):
    info = discover.web_assistant_info("192.0.2.9", "http://192.0.2.9:5000",
                                       {"dsinfo": dict(STATE["data"]["dsinfo"], status=st, disk_sysinfo=None, **extra)})
    assert want in info["next_step"], (st, info)
assert "reset" in discover.web_assistant_info("h", "http://h:5000", {"dsinfo": {"status": "sys_crash"}})["detail"]
assert discover.web_assistant_info("h", "http://h:5000", {"has_disk": False, "dsinfo": {}})["next_step"].startswith(
    "no disk found")

# --- nas discover: ARP + --host + --subnet; grouping by MAC prefix ---------------------------------------------
discover.ENDPOINTS = [("http", WA)]
discover.read_arp = lambda: "? (127.0.0.1) at 0:11:32:a:b:4f on lo0 [ethernet]\n"
args = cli.parse_args(["discover", "--subnet", "127.0.0.1/32", "--probe-timeout", "1"])
lines, data = discover.discover(args)
h = data["hosts"]
assert len(h) == 1 and h[0]["kind"] == "web_assistant" and h[0]["source"] == "arp", data
assert data["devices"] == [{"key": "00:11:32:0a:0b", "ips": ["127.0.0.1"], "macs": ["00:11:32:0a:0b:4f"],
                            "kind": "web_assistant"}], data["devices"]
assert any(f"-> open http://127.0.0.1:{WA} to migrate" in line for line in lines), lines
discover.read_arp = lambda: ""
lines, data = discover.discover(cli.parse_args(["discover", "--subnet", "127.0.0.1/32"]))
assert data["hosts"][0]["source"] == "subnet" and data["sources"]["subnets"] == ["127.0.0.1/32"]
discover.ENDPOINTS = [("http", DEAD)]
lines, data = discover.discover(cli.parse_args(["discover"]))
assert data["hosts"] == [] and "--subnet" in lines[0], lines
# --host takes an IP address or a host name only (no scheme, port, path or query to slip into the URLs)
for good in ("192.0.2.1", "::1", "nas-office.local", "NAS1", "nas.example.com."):
    assert discover.valid_host(good), good
for bad in ("evil.example/admin?x=", "http://192.0.2.1", "192.0.2.1:5000", "a b", "", "-x", "x" * 300, "x_y.local"):
    assert not discover.valid_host(bad), bad
    try:
        a = cli.parse_args(["discover"])
        a.host = [bad]
        discover.discover(a)
        raise AssertionError(f"--host {bad!r} accepted")
    except NasError as e:
        assert "IP address or a host name" in str(e), e
try:
    discover.discover(cli.parse_args(["discover", "--subnet", "10.0.0.0/16"]))
    raise AssertionError("a /16 accepted")
except NasError as e:
    assert "at most 4096" in str(e)
# two LAN ports of one NAS (MACs ...:4f and ...:50) are one device; an AirPlay box stays separate
real_classify = discover.classify
canned = {"192.0.2.20": {"kind": "web_assistant", "detail": "x", "next_step": "open http://192.0.2.20:5000 to migrate",
                         "model": "DS920+"},
          "192.0.2.21": {"kind": "web_assistant", "detail": "x", "next_step": "open http://192.0.2.21:5000 to migrate",
                         "model": "DS920+"},
          "192.0.2.30": {"kind": "dsm", "url": "https://192.0.2.30:5001", "title": "backup-nas"},
          "192.0.2.40": {"kind": "other", "url": "http://192.0.2.40:5000", "http_status": 403, "server": "AirTunes"}}
def canned_classify(ip, endpoints=None, timeout=4, op=None):
    if ip == "192.0.2.30":
        raise TypeError("unhashable type: 'list'")  # one odd device: the run goes on
    return dict(canned[ip], ip=ip)


discover.classify = canned_classify
discover.read_arp = lambda: MAC_ARP + "? (192.0.2.40) at 3c:22:fb:1:2:3 on en0 ifscope [ethernet]\n"
lines, data = discover.discover(cli.parse_args(["discover", "--host", "192.0.2.40"]))
grouped = data
discover.classify = real_classify
devs = {d["key"]: d for d in data["devices"]}
assert devs["00:11:32:0a:0b"]["ips"] == ["192.0.2.20", "192.0.2.21"], devs  # 192.0.2.30 (90:09:d0) is its own
assert devs["90:09:d0:01:02"]["kind"] == "other" and devs["192.0.2.40"]["kind"] == "other", devs
odd = next(h for h in data["hosts"] if h["ip"] == "192.0.2.30")
assert "TypeError" in odd["error"] and any("192.0.2.30: could not classify: TypeError" in line for line in lines), odd
assert lines[0].startswith("192.0.2.20, 192.0.2.21  [00:11:32:0a:0b:4f/50]  web_assistant"), lines

# --- Web Assistant at the configured origin: setup and doctor say so and do not sign in ------------------------
discover.WEB_ASSISTANT_PORT = WA  # stands in for port 5000 of the NAS
cfgfile = os.path.join(T, "config.json")
os.environ["NAS_PASSWORD"] = "pw"


PINS = os.path.join(T, "known-certs.json")


def doctor_checks(origins):
    _env.use_config({"origins": origins, "credentials": {"username": "ops", "source": "env"}, "connect_timeout": 2,
                     "tls": {"known_certs_file": PINS},
                     "session": {"cache_file": os.path.join(T, "s.json"), "device_token_file": os.path.join(T, "d.json")}})
    lines, data, rc = onboard.doctor(cli.parse_args(["doctor"]))
    return rc, {c["name"]: c for c in data["checks"]}, lines


del SEEN[:]
for origin in (f"http://127.0.0.1:{WA}", f"https://127.0.0.1:{DEAD}"):  # the origin itself / 5001 closed, 5000 answers
    rc, ch, lines = doctor_checks([origin])
    assert rc == 1 and ch["origin"]["status"] == "fail", ch
    assert ch["origin"]["detail"].startswith("DSM is not running on 127.0.0.1: Web Assistant status sys_migrat — disks "
                                             "from DS918+ DSM 6.2.3"), ch["origin"]
    assert ch["origin"]["next_step"] == f"open http://127.0.0.1:{WA} to migrate", ch["origin"]
    assert ch["login"]["status"] == "skip" and "Web Assistant" in ch["login"]["detail"] and ch["tls"]["status"] == "skip"
    assert ch["beep"]["status"] == "skip" and ch["dsm_version"]["status"] == "skip"
# a running DSM: doctor's extra look at get_state.cgi finds nothing and the login goes ahead as before
rc, ch, _ = doctor_checks([f"http://127.0.0.1:{DSM}"])
assert ch["origin"]["status"] == "ok" and ch["login"]["status"] == "fail" and "code 400" in ch["login"]["detail"], ch

# Web Assistant JSON from the pinned HTTPS origin is not trusted (no certificate check there): the pinned sign-in
# runs and a certificate that differs from the pin is a FAIL, not "DSM is not running"
import shutil as _sh  # noqa: E402
import ssl as _ssl  # noqa: E402
import subprocess as _sp  # noqa: E402
if _sh.which("openssl"):
    crt, key = os.path.join(T, "c.crt"), os.path.join(T, "c.key")
    _sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=wa-test",
             "-keyout", key, "-out", crt], check=True, capture_output=True)
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    tls_srv, TLS_WA = server("wa", ctx)
    json.dump({f"https://127.0.0.1:{TLS_WA}": {"sha256": "0" * 64, "first_seen": "2026-12-01 00:00:00"}}, open(PINS, "w"))
    discover.WEB_ASSISTANT_PORT = DEAD  # nothing on the "port 5000" of this host
    rc, ch, lines = doctor_checks([f"https://127.0.0.1:{TLS_WA}"])
    assert ch["origin"]["status"] == "ok" and "Web Assistant" not in ch["origin"]["detail"], ch["origin"]
    assert ch["login"]["status"] == "fail" and "certificate" in ch["login"]["detail"], ch["login"]
    a = cli.parse_args(["setup", "--origin", f"https://127.0.0.1:{TLS_WA}", "--user", "ops", "--password-source", "env",
                        "--config", cfgfile])
    a.origin = a.setup_origin
    json.dump({"tls": {"known_certs_file": PINS}}, open(cfgfile, "w"))  # the pins of this test, not ~/.config
    lines, data, rc = onboard.setup(a)
    assert rc == 7 and "web_assistant" not in data, (rc, data)
    tls_srv.shutdown()
    discover.WEB_ASSISTANT_PORT = WA

for origin in (f"http://127.0.0.1:{WA}", f"https://127.0.0.1:{DEAD}"):
    a = cli.parse_args(["setup", "--origin", origin, "--user", "ops", "--password-source", "env", "--config", cfgfile])
    a.origin = a.setup_origin
    lines, data, rc = onboard.setup(a)
    assert rc == 6 and data["web_assistant"]["status"] == "sys_migrat" and data["login"].startswith("not attempted"), data
    assert f"open http://127.0.0.1:{WA} to migrate" in "\n".join(lines) and data["written"], lines
# a dead origin and no Web Assistant: the old "Login not possible" answer
discover.WEB_ASSISTANT_PORT = DEAD
a = cli.parse_args(["setup", "--origin", f"https://127.0.0.1:{DEAD}", "--user", "ops", "--password-source", "env",
                    "--config", cfgfile])
a.origin = a.setup_origin
lines, data, rc = onboard.setup(a)
assert rc == 6 and "web_assistant" not in data and "Login not possible" in lines[1], (lines, data)

# nothing secret went to any device but the running DSM: no POST (logins are POSTs), no cookie or authorization
assert [x[0] for x in SEEN if x[1] == "POST"] == ["dsm"], [x[:3] for x in SEEN if x[1] == "POST"]
for _, _, path, hdr in SEEN:
    assert "pw" not in path.split("?")[-1].split("&") and "passwd" not in path, path
    assert not {k.lower() for k in hdr} & {"cookie", "authorization", "x-syno-token"}, hdr
assert any(p.startswith("/webapi/query.cgi") for k, _, p, _ in SEEN if k == "dsm")  # the DSM login went to DSM only
# --json matches schemas/discover.schema.json (a real classification, and the grouped canned one)
from jsonschema_min import validate  # noqa: E402
schema = json.load(open(os.path.join(_env.ROOT, "schemas", "discover.schema.json")))
discover.ENDPOINTS, discover.read_arp = [("http", WA)], lambda: "? (127.0.0.1) at 0:11:32:a:b:4f on lo0 [ethernet]\n"
for d in (discover.discover(cli.parse_args(["discover"]))[1], grouped):
    d = json.loads(json.dumps(d))
    assert not validate(d, schema, schema), validate(d, schema, schema)[:5]
    assert validate({"hosts": d["hosts"], "devices": d["devices"]}, schema, schema), "validator accepted a broken one"
# through cli.main: discover needs no session and prints the JSON
import contextlib  # noqa: E402
import io  # noqa: E402
discover.ENDPOINTS, discover.read_arp = [("http", DEAD)], lambda: ""
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    rc = cli.main(["--json", "discover", "--host", "127.0.0.1"])
assert rc == 0 and json.loads(buf.getvalue())["hosts"][0]["kind"] == "no_answer", buf.getvalue()
for srv in (wa_srv, dsm_srv, rd_srv, air_srv):
    srv.shutdown()
print(f"discover checks ok (python {sys.version.split()[0]})")
