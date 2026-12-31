"""Offline check of `nas mcp`: drive the server over pipes (JSON-RPC 2.0, one message per line) with a fake
DSM session; results must be the same JSON as `--json`, write tools only plan without confirm."""
import io
import json
import os
import sys
import threading
import types

import _env

from nas import incident, mcp
SETUP_FLAG_TEXT = mcp.SETUP_FLAGS
from nas.commands import is_read_method
from nas.errors import AuthFailed

incident.client_address = lambda origin: ("192.0.2.50", "192.0.2.10")
incident.get_proxies = lambda: {}
incident.fresh_login_error = lambda s: None
incident.time.sleep = lambda s: None


class FakeSession:
    backend_name = "password"

    def __init__(self):
        self.backend = types.SimpleNamespace(origin="https://192.0.2.10:5001", account="ops",
                                             describe=lambda: {"backend": "password"})
        self.sent, self.smb_min, self.closed = [], 0, False

    def describe(self):
        return {"backend": "password", "origin": self.backend.origin, "source": "env", "session": "login"}

    def call(self, api, method, params=None, version=None, timeout=None):
        self.sent.append((api, method))
        p = params or {}
        if (api, method) == ("SYNO.Core.System", "info"):
            return {"ok": True, "data": {"model": "DS000", "firmware_ver": "DSM 7.4.1-90080 Update 1",
                                         "time": "2026-10-30 12:00:00", "up_time": "1:00:00"}}
        if (api, method) == ("SYNO.Core.Desktop.Initdata", "get"):
            return {"ok": True, "data": {"Session": {"user": "ops", "is_admin": True, "hostname": "nas-test"}}}
        if (api, method) == ("SYNO.Core.FileServ.SMB", "get"):
            return {"ok": True, "data": {"enable_samba": True, "smb_min_protocol": self.smb_min, "smb_max_protocol": 3}}
        if (api, method) == ("SYNO.Core.FileServ.SMB", "set"):
            self.smb_min = p["smb_min_protocol"]
            return {"ok": True, "data": None}
        if (api, method) == ("SYNO.Core.SyslogClient.Log", "list"):
            return {"ok": True, "data": {"items": [], "total": 0}}
        return {"ok": False, "error": {"code": 102}}

    def call_many(self, calls):
        return [self.call(c["api"], c["method"], c.get("params"), c.get("version")) for c in calls]

    def close(self):
        self.closed = True


sessions = []


def factory():
    s = FakeSession()
    sessions.append(s)
    return s


r_in, w_in = os.pipe()
r_out, w_out = os.pipe()
server_in, client_out = os.fdopen(r_in, "r", encoding="utf-8"), os.fdopen(w_in, "w", encoding="utf-8")
client_in, server_out = os.fdopen(r_out, "r", encoding="utf-8"), os.fdopen(w_out, "w", encoding="utf-8")
t = threading.Thread(target=lambda: (mcp.serve(server_in, server_out, factory), server_out.close()), daemon=True)
t.start()
seq = [0]


def send(obj):
    client_out.write((obj if isinstance(obj, str) else json.dumps(obj)) + "\n")
    client_out.flush()


def rpc(method, params=None, notify=False):
    msg = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    if notify:
        send(msg)
        return None
    seq[0] += 1
    msg["id"] = seq[0]
    send(msg)
    reply = json.loads(client_in.readline())
    assert reply["id"] == seq[0] and reply["jsonrpc"] == "2.0", reply
    return reply


def call(name, **args):
    r = rpc("tools/call", {"name": name, "arguments": args})
    return r["result"]


r = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}})
assert r["result"]["protocolVersion"] == "2025-06-18" and r["result"]["capabilities"] == {"tools": {"listChanged": False}}
assert r["result"]["serverInfo"]["name"] == "synology-nas-cli" and "AutoBlock" in r["result"]["instructions"]
assert rpc("initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"] == mcp.PROTOCOL_VERSIONS[0]
rpc("notifications/initialized", notify=True)  # no reply expected
assert rpc("ping")["result"] == {}

tools = {x["name"]: x for x in rpc("tools/list")["result"]["tools"]}
assert set(tools) == {"setup", "doctor", "discover", "whoami", "status", "health", "storage", "beep_status", "net",
                      "services",
                      "logs", "alert", "incident_audit", "incident_fix", "pkg_list", "volume_list", "tailscale_status",
                      "time", "task_list", "docker_ps", "docker_images", "docker_projects", "docker_project", "docker_logs", "fs_ls", "download_list", "download_add",
                      "mail_status", "mail_queue", "mail_queue_flush", "mail_queue_delete", "mail_log", "mail_quarantine",
                      "mail_quarantine_release", "mail_quarantine_delete", "mail_reported", "mail_domains", "mail_users",
                      "mail_aliases", "mail_license", "mail_diagnose", "mail_security", "mail_antispam_update",
                      "mail_setup", "mail_domain_add", "mail_domain_primary", "mail_domain_delete", "mail_hostname",
                      "mail_dkim", "mail_dkim_set", "mail_dns", "mail_antispam_set", "mail_antivirus_set",
                      "mail_postscreen_set", "mail_license_activate", "mail_license_deactivate",
                      "mail_blacklist_check", "mail_send_test", "docker_project_update", "fs_get", "api_read_batch",
                      "mail_verify", "mail_verify_set", "fs_put", "share_list", "share_create",
                      "cert_list", "cert_import", "cert_assign", "cert_delete", "firewall_list", "security_show",
                      "api_read"}, set(tools)
assert len(tools) == 73
MAIL_WRITES = {"mail_queue_flush", "mail_queue_delete", "mail_quarantine_release", "mail_quarantine_delete",
               "mail_antispam_update", "mail_setup", "mail_domain_add", "mail_domain_primary", "mail_domain_delete",
               "mail_hostname", "mail_dkim_set", "mail_antispam_set", "mail_antivirus_set", "mail_postscreen_set",
               "mail_license_activate", "mail_license_deactivate", "mail_send_test", "mail_verify_set"}
for n, x in tools.items():  # every mail tool says whether it writes; writes take confirm
    if n.startswith("mail_"):
        want = mcp.WRITE if n in MAIL_WRITES else mcp.LAN if n == "mail_dns" else mcp.READ
        assert x["annotations"] == want, n
        assert ("confirm" in x["inputSchema"]["properties"]) == (n in MAIL_WRITES), n
assert tools["docker_project_update"]["annotations"] == mcp.WRITE and "confirm" in tools["docker_project_update"][
    "inputSchema"]["properties"]
assert tools["fs_get"]["annotations"] == mcp.WRITE and "confirm" in tools["fs_get"]["inputSchema"]["properties"]
assert tools["api_read_batch"]["annotations"] == mcp.READ
for n in ("fs_put", "share_create", "cert_import", "cert_assign", "cert_delete"):
    assert tools[n]["annotations"] == mcp.WRITE and "confirm" in tools[n]["inputSchema"]["properties"], n
assert all(tools[n]["annotations"] == mcp.READ for n in ("share_list", "cert_list", "firewall_list", "security_show"))
for x in tools.values():
    low = x["description"].lower()
    assert not any(w in low for w in ("refused", "must not", "never ", "only the user", "be careful", "caution")), x["description"]
for x in tools.values():
    assert x["inputSchema"]["type"] == "object" and x["description"] and "readOnlyHint" in x["annotations"]
assert tools["incident_fix"]["annotations"]["destructiveHint"] is True and tools["status"]["annotations"]["readOnlyHint"]

# results are the --json data of the same command
res = call("status")
assert not res["isError"] and res["_meta"]["exit_code"] == 0
st = json.loads(res["content"][0]["text"])
assert st["firmware_ver"] == "DSM 7.4.1-90080 Update 1" and st["sa_26_13"]["status"] == "patched"
assert st["sa_26_19"]["status"] == "patched" and st["dsm_patch"]["status"] == "vulnerable"
assert st["sa_26_20"]["status"] == "vulnerable" and st["sa_26_21"]["status"] == "vulnerable"
who = json.loads(call("whoami")["content"][0]["text"])
assert who["account"] == "ops" and who["hostname"] == "nas-test"
logs = json.loads(call("logs", since="2026-10-30 00:00", limit=100)["content"][0]["text"])
assert logs["since"] == "2026/10/30 00:00" and logs["fetched"] == 0 and "user" not in logs
# --user reaches the command (the entries themselves are checked in ioc_check against a fake NAS with a log)
u = json.loads(call("logs", limit=100, user="OPS")["content"][0]["text"])["user"]
assert u == {"name": "OPS", "matched": [], "entries": [], "by_ip": [], "ok": 0, "failed": 0}, u
assert "error" in rpc("tools/call", {"name": "logs", "arguments": {"user": "-x"}})
assert "error" in rpc("tools/call", {"name": "logs", "arguments": {"user": ""}})
al = call("alert")
assert isinstance(json.loads(al["content"][0]["text"]), list) and al["_meta"]["exit_code"] in (0, 1)
assert mcp.TOOLS["beep_status"][3]({"x": "off"}) == ["beep", "status"], "the tool cannot reach `beep off`"
bp = call("beep_status")
assert bp["isError"] and "SYNO.Core.Hardware.BeepControl" in bp["content"][0]["text"], bp
assert not any(m == "stop_beep" for s_ in sessions for _, m in s_.sent)
# discover runs without a DSM session (fake ARP table, nothing listening on the probed port)
from nas import discover as _disc  # noqa: E402
import socket as _socket  # noqa: E402
_d = _socket.socket()
_d.bind(("127.0.0.1", 0))
_disc.ENDPOINTS, _disc.read_arp = [("http", _d.getsockname()[1])], lambda: ""
_d.close()
n_sessions = len(sessions)
dis = call("discover", host="127.0.0.1")
got = json.loads(dis["content"][0]["text"])
assert not dis["isError"] and got["hosts"][0]["kind"] == "no_answer" and len(sessions) == n_sessions, dis
bad = call("discover", host="evil.example/admin?x=")
assert bad["isError"] and bad["_meta"]["exit_code"] == 1 and "IP address or a host name" in bad["content"][0]["text"]
assert tools["discover"]["annotations"]["openWorldHint"] and tools["discover"]["annotations"]["readOnlyHint"]
sto = call("storage")  # the fake has no load_info: an error result with the CLI exit code
assert sto["isError"] and sto["_meta"]["exit_code"] == 1 and "SYNO.Storage.CGI.Storage" in sto["content"][0]["text"]
aud = call("incident_audit")
assert "summary" in json.loads(aud["content"][0]["text"])

# incident_fix: plan only without confirm, applied with confirm
before = len(sessions[0].sent)
plan = json.loads(call("incident_fix", only="smb_min_protocol")["content"][0]["text"])
assert [c["fix"] for c in plan["plan"]] == ["smb_min_protocol"] and "results" not in plan
assert all(is_read_method(m) for _, m in sessions[0].sent[before:]), sessions[0].sent[before:]
done = call("incident_fix", only=["smb_min_protocol"], confirm=True)
applied = json.loads(done["content"][0]["text"])
assert applied["results"][0] == {"fix": "smb_min_protocol", "target": "SMB", "ok": True,
                                 "now": "min 1 max 3"}, applied["results"]
assert sessions[0].smb_min == 1 and len(sessions) == 1, "one session reused across calls"

# api_read: reads go through, writes are refused before anything is sent
rd = call("api_read", api="SYNO.Core.System", method="info", version=1)
assert json.loads(rd["content"][0]["text"])["model"] == "DS000"
before = len(sessions[0].sent)
wr = call("api_read", api="SYNO.Core.FileServ.SMB", method="set", params={"smb_min_protocol": 0})
assert wr["isError"] and "is a write method" in wr["content"][0]["text"] and len(sessions[0].sent) == before

# argument and protocol errors
assert rpc("tools/call", {"name": "status", "arguments": {"x": 1}})["error"]["code"] == -32602
assert rpc("tools/call", {"name": "logs", "arguments": {"limit": "ten"}})["error"]["code"] == -32602
assert rpc("tools/call", {"name": "api_read", "arguments": {"api": "SYNO.Core.System"}})["error"]["code"] == -32602
assert rpc("tools/call", {"name": "nope"})["error"]["code"] == -32602
assert rpc("tools/call", {"name": "docker_project", "arguments": {}})["error"]["code"] == -32602
r = call("docker_ps")  # Container Manager not answering (code 102) is a tool error, not a crash
assert r["isError"] and r["_meta"]["exit_code"] == 1 and "SYNO.Docker.Container" in r["content"][0]["text"], r
assert rpc("resources/list")["error"]["code"] == -32601
send("{not json")
assert json.loads(client_in.readline())["error"]["code"] == -32700

# mail tools: the same JSON as the CLI; writes plan without confirm, apply with confirm: true
from fakenas import MailSession  # noqa: E402
from nas import mail as _mail  # noqa: E402
_mail.time.sleep = lambda s: None
ms = MailSession()
msrv = mcp.Server(lambda: ms)
st = msrv.call_tool("mail_status", {})
assert not st["isError"] and st["_meta"]["exit_code"] == 0 and json.loads(st["content"][0]["text"])["queue_total"] == 2
assert len({a for a, _, _, _ in ms.sent}) >= 13, "mail_status reads everything in one call"
lg = json.loads(msrv.call_tool("mail_log", {"limit": 2, "since": "2026-01-01"})["content"][0]["text"])
assert [e["log_id"] for e in lg["entries"]] == [5, 4], lg
q = json.loads(msrv.call_tool("mail_quarantine", {"kind": "virus"})["content"][0]["text"])
assert q["lists"][0]["items"][0]["mail_uid"] == 41
writes = lambda: [(a, m) for a, m, _, _ in ms.sent if m in ("flush", "delete", "flush_all", "delete_all", "release",
                                                             "update_anti_spam")]
plan = msrv.call_tool("mail_queue_delete", {"ids": ["7D3E5A11C"]})
body = json.loads(plan["content"][0]["text"])
assert not plan["isError"] and body["dry_run"] and not body["applied"] and writes() == [], body
os.environ["NAS_YES"] = "1"  # NAS_YES does not turn confirm: false into a write
body = json.loads(msrv.call_tool("mail_quarantine_release", {"kind": "virus", "uids": ["41"], "confirm": False})
                  ["content"][0]["text"])
assert body["dry_run"] and writes() == [], body
body = json.loads(msrv.call_tool("mail_queue_delete", {"all": True})["content"][0]["text"])
assert body["dry_run"] and writes() == [], body
del os.environ["NAS_YES"]
done = msrv.call_tool("mail_queue_delete", {"ids": ["7D3E5A11C"], "confirm": True})
assert json.loads(done["content"][0]["text"])["applied"] and writes() == [("SYNO.MailPlusServer.Queue", "delete")]
# --auto-confirm: no confirm applies, except flush/delete with all: true and releasing virus mail, which need
# confirm: true in the call
asrv = mcp.Server(lambda: ms, auto_confirm=True)
n_writes = len(writes())
body = json.loads(asrv.call_tool("mail_queue_delete", {"all": True})["content"][0]["text"])
assert body["dry_run"] and ms.queue, body
body = json.loads(asrv.call_tool("mail_queue_flush", {"all": True})["content"][0]["text"])
assert body["dry_run"] and not body["applied"] and len(writes()) == n_writes, body
body = json.loads(asrv.call_tool("mail_quarantine_release", {"kind": "virus", "uids": ["41"]})["content"][0]["text"])
assert body["dry_run"] and not body["applied"] and len(writes()) == n_writes, body
body = json.loads(asrv.call_tool("mail_queue_flush", {"ids": [ms.queue[0]["id"]]})["content"][0]["text"])
assert body["applied"] and writes()[-1] == ("SYNO.MailPlusServer.Queue", "flush"), body  # by id: auto-confirm
body = json.loads(asrv.call_tool("mail_queue_flush", {"all": True, "confirm": True})["content"][0]["text"])
assert body["applied"] and writes()[-1] == ("SYNO.MailPlusServer.Queue", "flush_all"), body
body = json.loads(asrv.call_tool("mail_quarantine_release", {"kind": "virus", "uids": ["41"], "confirm": True})
                  ["content"][0]["text"])
assert body["applied"] and writes()[-1] == ("SYNO.MailPlusServer.Security.VirusQuarantine", "release"), body
body = json.loads(asrv.call_tool("mail_queue_delete", {"all": True, "confirm": True})["content"][0]["text"])
assert body["applied"] and ms.queue == [] and writes()[-1] == ("SYNO.MailPlusServer.Queue", "delete_all"), body
bad = msrv.call_tool("mail_queue_flush", {"ids": ["NOPE"], "confirm": True})
assert bad["isError"] and bad["_meta"]["exit_code"] == 1 and "not in the mail queue" in bad["content"][0]["text"]
# arguments: enum, range, and ids that would read as options
assert rpc("tools/call", {"name": "mail_quarantine", "arguments": {"kind": "spam"}})["error"]["code"] == -32602
assert rpc("tools/call", {"name": "mail_antispam_update", "arguments": {"timeout": 600}})["error"]["code"] == -32602
assert rpc("tools/call", {"name": "mail_queue", "arguments": {"limit": 0}})["error"]["code"] == -32602
r = rpc("tools/call", {"name": "mail_queue_delete", "arguments": {"ids": ["--all"], "confirm": True}})
assert r["error"]["code"] == -32602 and "does not start with" in r["error"]["message"], r
assert rpc("tools/call", {"name": "mail_quarantine_delete", "arguments": {"kind": "virus"}})["error"]["code"] == -32602
assert rpc("tools/call", {"name": "mail_queue", "arguments": {"limit": mcp.MAX_LIMIT + 1}})["error"]["code"] == -32602
assert rpc("tools/call", {"name": "mail_log", "arguments": {"limit": mcp.MAX_LIMIT + 1}})["error"]["code"] == -32602
# an integer enum outside its values is -32602 and the server keeps answering; so is an unexpected check failure
r = rpc("tools/call", {"name": "mail_dkim_set", "arguments": {"domain": "example.com", "bits": 3072}})
assert r["error"]["code"] == -32602 and "1024, 2048, 4096" in r["error"]["message"], r
_real_check = mcp._check_args
mcp._check_args = lambda *a: 1 / 0
_err = sys.stderr
sys.stderr = io.StringIO()
try:
    assert rpc("tools/call", {"name": "status", "arguments": {}})["error"]["code"] == -32602
finally:
    sys.stderr = _err
    mcp._check_args = _real_check
assert rpc("ping")["result"] == {}, "the server is still up"
# parameter names that are the request's own fields are refused before anything is sent
before = len(sessions[0].sent)
for a in ({"api": "SYNO.Core.System", "method": "info", "params": {"api": "SYNO.Core.FileServ.SMB"}},
          {"api": "SYNO.Core.System", "method": "info", "params": {"method": "set"}},
          {"api": "SYNO.Core.System", "method": "info", "params": {"Version": 1}},
          {"api": "SYNO.Core.System", "method": "info", "params": {"_sid": "x"}},
          {"api": "SYNO.Core.System", "method": "info", "params": {"SynoToken": "x"}}):
    r = rpc("tools/call", {"name": "api_read", "arguments": a})
    assert r["error"]["code"] == -32602 and "request's own fields" in r["error"]["message"], (a, r)
r = rpc("tools/call", {"name": "api_read_batch", "arguments": {"calls": [
    {"api": "SYNO.Core.System", "method": "info", "params": {"method": "set"}}]}})
assert r["error"]["code"] == -32602 and "request's own fields" in r["error"]["message"], r
r = rpc("tools/call", {"name": "api_read_batch", "arguments": {"calls": [{"api": "SYNO.Core.System", "method": "info",
                                                                           "extra": 1}]}})
assert r["error"]["code"] == -32602, r
assert len(sessions[0].sent) == before, "nothing was sent"
# a string that becomes a positional CLI argument may not start with '-' (it would read as an option)
for tool, a in (("fs_ls", {"path": "--help"}), ("docker_logs", {"container": "-h"}),
                ("docker_project", {"project": "--yes"}), ("api_read", {"api": "SYNO.Core.System", "method": "-h"}),
                ("api_read", {"api": "-x", "method": "info"}),
                ("api_read", {"api": "SYNO.Core.System", "method": "info", "params": {"--allow-write": 1}}),
                ("mail_quarantine_release", {"kind": "virus", "uids": ["-1"]}), ("mail_domain_add", {"name": "-x"}),
                ("mail_domain_delete", {"domain": "--yes"}), ("mail_license_activate", {"users": ["bob", "--yes"]}),
                ("mail_send_test", {"to": "-oQ/tmp"}), ("mail_send_test", {"to": "bob@example.com", "from": "-f"}),
                ("mail_dns", {"domain": "example.com", "public_ip": "-1"}), ("mail_dkim_set", {"domain": "-h"}),
                ("fs_get", {"path": "-h", "local": "x"}), ("fs_get", {"path": "/docker/a", "local": "--force"}),
                ("docker_project_update", {"project": "--x", "compose": "c.yaml"}),
                ("fs_put", {"local": "-r", "dest": "/docker"}), ("fs_put", {"local": "/tmp/x", "dest": "--yes"}),
                ("share_create", {"name": "--yes"}), ("share_create", {"name": "a", "desc": "-x"}),
                ("share_create", {"name": "a", "vol": "--dry-run"})):
    r = rpc("tools/call", {"name": tool, "arguments": a})
    assert r["error"]["code"] == -32602 and "start with '-'" in r["error"]["message"], (tool, r)
# argparse output (usage, --help) never reaches the protocol's stdout, even when an argv gets past the checks
import contextlib as _cl  # noqa: E402
_out = io.StringIO()
with _cl.redirect_stdout(_out):
    for tool, a in (("fs_ls", {"path": "--help"}), ("docker_logs", {"container": "-h"})):
        r = mcp.Server(factory).call_tool(tool, a)
        assert r["isError"] and r["_meta"]["exit_code"] == 2, (tool, r)
assert _out.getvalue() == "", _out.getvalue()
# api_read decides on the parsed method and refuses --allow-write, whatever the argv builder produced
_builder = mcp.TOOLS["api_read"]
mcp.TOOLS["api_read"] = _builder[:3] + (lambda a: ["api", a["api"], a["method"], "--allow-write"],)
r = mcp.Server(factory).call_tool("api_read", {"api": "SYNO.Core.System", "method": "info"})
assert r["isError"] and "write method" in r["content"][0]["text"], r
mcp.TOOLS["api_read"] = _builder[:3] + (lambda a: ["api", a["api"], "set"],)
r = mcp.Server(factory).call_tool("api_read", {"api": "SYNO.Core.FileServ.SMB", "method": "get"})
assert r["isError"] and "'set' is a write method" in r["content"][0]["text"], r
mcp.TOOLS["api_read"] = _builder

# api_read_batch: read methods only (checked before anything is sent), one result per call, the temp file removed
import tempfile  # noqa: E402
made, _mkstemp = [], tempfile.mkstemp
tempfile.mkstemp = lambda *a, **k: (lambda r: made.append(r[1]) or r)(_mkstemp(*a, **k))
before = len(sessions[0].sent)
rb = call("api_read_batch", calls=[{"api": "SYNO.Core.System", "method": "info", "version": 1},
                                   {"api": "SYNO.Core.FileServ.SMB", "method": "get"}, {"api": "SYNO.Nope", "method": "list"}])
body = json.loads(rb["content"][0]["text"])
assert not rb["isError"] and rb["_meta"]["exit_code"] == 1 and body["failed"] == 1, rb
assert [x["ok"] for x in body["results"]] == [True, True, False] and body["results"][0]["data"]["model"] == "DS000"
assert sessions[0].sent[before:] == [("SYNO.Core.System", "info"), ("SYNO.Core.FileServ.SMB", "get"), ("SYNO.Nope", "list")]
before = len(sessions[0].sent)
wr = call("api_read_batch", calls=[{"api": "SYNO.Core.System", "method": "info"},
                                   {"api": "SYNO.Core.FileServ.SMB", "method": "set", "params": {"smb_min_protocol": 0}}])
assert wr["isError"] and "not read methods" in wr["content"][0]["text"] and len(sessions[0].sent) == before, wr
for calls in (["x"], [{"api": "SYNO.Core.System"}], [{"api": "SYNO.Core.System", "method": 3}]):
    assert rpc("tools/call", {"name": "api_read_batch", "arguments": {"calls": calls}})["error"]["code"] == -32602
assert len(sessions[0].sent) == before
tempfile.mkstemp = _mkstemp
assert made and not any(os.path.exists(f) for f in made), made

# the configuration tools: plans without confirm; setup, domain delete and turning a filter off need confirm: true in
# the call, also on an --auto-confirm server; the same parameters as the CLI reach DSM
from nas import config as _cfg, dnsq as _dnsq  # noqa: E402
J = lambda r: json.loads(r["content"][0]["text"])  # noqa: E731
ms = MailSession()
msrv, asrv = mcp.Server(lambda: ms), mcp.Server(lambda: ms, auto_confirm=True)
sent_params = lambda m: [p for _, x, _, p in ms.sent if x == m]  # noqa: E731
CFG_WRITES = {"create", "create_primary", "set_primary", "delete", "set", "set_spam", "set_antivirus", "setup",
              "generate_dkim_key", "set_security", "edit_activate_member"}
cfg_writes = lambda: [m for _, m, _, _ in ms.sent if m in CFG_WRITES]  # noqa: E731
body = J(msrv.call_tool("mail_domain_add", {"name": "example.net", "desc": "second"}))
assert body["dry_run"] and not body["applied"] and cfg_writes() == [], body
assert body["calls"][0]["params"] == {"name": "example.net", "desc": "second", "default_alias_pattern": "<a>",
                                      "is_automatically_adding_users": True}, body
body = J(asrv.call_tool("mail_domain_add", {"name": "example.net"}))
assert body["applied"] and body["domain_id"] == 2, body
body = J(asrv.call_tool("mail_domain_primary", {"domain": "example.net"}))
assert body["applied"] and sent_params("set_primary") == [{"domain_id": 2}], body
body = J(asrv.call_tool("mail_domain_delete", {"domain": "example.com"}))
assert body["dry_run"] and len(ms.domains) == 2 and "delete" not in cfg_writes(), body
body = J(asrv.call_tool("mail_domain_delete", {"domain": "example.com", "confirm": True}))
assert body["applied"] and sent_params("delete") == [{"domain_ids": [1]}], body
body = J(asrv.call_tool("mail_hostname", {"hostname": "mx.example.com"}))
assert body["applied"] and ms.general["hostname"] == "mx.example.com", body
ms = MailSession()
ms.initialized = False
msrv, asrv = mcp.Server(lambda: ms), mcp.Server(lambda: ms, auto_confirm=True)
body = J(asrv.call_tool("mail_setup", {"domain": "example.org"}))
assert body["dry_run"] and not ms.initialized and cfg_writes() == [], body
body = J(asrv.call_tool("mail_setup", {"domain": "example.org", "hostname": "mx.example.org", "volume": "/volume1",
                                       "confirm": True}))
assert body["applied"] and ms.initialized and body["primary_domain"] == "example.org", body
assert ms.setup_params["storage_info"] == [{"server": "192.0.2.10", "volume": "volume1"}], ms.setup_params
r = asrv.call_tool("mail_setup", {"domain": "example.org", "confirm": True})
assert r["isError"] and "set up already" in r["content"][0]["text"], r
ms = MailSession()
msrv, asrv = mcp.Server(lambda: ms), mcp.Server(lambda: ms, auto_confirm=True)
r = msrv.call_tool("mail_dkim", {"domain": "example.com"})
assert not r["isError"] and J(r)["enabled"] is False and J(r)["record"] is None, r
body = J(msrv.call_tool("mail_dkim_set", {"domain": "example.com", "generate": True, "enabled": True, "selector": "s1",
                                          "bits": 1024}))
assert body["dry_run"] and cfg_writes() == [], body
body = J(asrv.call_tool("mail_dkim_set", {"domain": "example.com", "generate": True, "enabled": True, "selector": "s1",
                                          "bits": 1024}))
assert body["applied"] and body["after"]["record"]["name"] == "s1._domainkey.example.com", body
assert sent_params("generate_dkim_key") == [{"domain_id": 1, "dkim_sign_key_length": 1024}]
body = J(msrv.call_tool("mail_dkim_set", {"domain": "example.com", "enabled": False, "confirm": True}))
assert body["applied"] and sent_params("set_security")[-1] == {"domain_id": 1, "enable_dkim_sign": False,
                                                                "dkim_selector": "s1"}, sent_params("set_security")
for tool, state in (("mail_antispam_set", lambda: ms.spam["enable"]), ("mail_antivirus_set", lambda: ms.av["enable"]),
                    ("mail_postscreen_set", lambda: ms.spam["enable_postscreen"])):
    body = J(msrv.call_tool(tool, {"enabled": True}))
    assert body["dry_run"] and not state(), (tool, body)
    body = J(asrv.call_tool(tool, {"enabled": True}))
    assert body["applied"] and state(), (tool, body)
    body = J(asrv.call_tool(tool, {"enabled": False}))  # off: confirm: true in the call
    assert body["dry_run"] and state(), (tool, body)
    body = J(asrv.call_tool(tool, {"enabled": False, "confirm": True}))
    assert body["applied"] and not state(), (tool, body)
body = J(asrv.call_tool("mail_license_activate", {"users": ["bob"]}))
assert body["applied"] and body["users"] == ["bob"], body
body = J(msrv.call_tool("mail_license_deactivate", {"users": ["alice", "bob"]}))
assert body["dry_run"] and len(sent_params("edit_activate_member")) == 1, body
r = msrv.call_tool("mail_blacklist_check", {})
assert not r["isError"] and J(r)["cached"] is False, r
_real_query = _dnsq.query
_dnsq.query = lambda n, t, server="1.1.1.1", timeout=3.0, port=53: []
r = msrv.call_tool("mail_dns", {"domain": "example.com", "public_ip": "192.0.2.7", "dns_server": "192.0.2.53"})
assert not r["isError"] and r["_meta"]["exit_code"] == 1 and {x["status"] for x in J(r)["records"]} == {"missing"}, r
_dnsq.query = _real_query
r = msrv.call_tool("mail_send_test", {"to": "bob@example.com"})
assert r["isError"] and "staging folder" in r["content"][0]["text"], r
_stage = _cfg.get()["deploy"]["stage_dir"]
_cfg.get()["deploy"]["stage_dir"] = "/docker/.stage"
body = J(asrv.call_tool("mail_send_test", {"to": "bob@example.com", "from": "alice@example.com", "confirm": False}))
assert body["dry_run"] and body["from"] == "alice@example.com" and body["to"] == "bob@example.com", body
_cfg.get()["deploy"]["stage_dir"] = _stage
writes_before = len(cfg_writes())
r = asrv.call_tool("mail_license_activate", {"users": ["mallory"]})
assert r["isError"] and "no mail user mallory" in r["content"][0]["text"] and len(cfg_writes()) == writes_before, r
# docker_project_update: plan (diff) without confirm, replaces the compose file with confirm: true
from fakenas import GITLAB_ID, DockerSession, FileStationSession  # noqa: E402
ds = DockerSession(tempfile.mkdtemp(dir=_env.TMP))
dsrv = mcp.Server(lambda: ds)
newc = os.path.join(tempfile.mkdtemp(dir=_env.TMP), "compose.yaml")
with open(newc, "w") as f:
    f.write("services:\n  gitlab:\n    image: gitlab/gitlab-ce:19.7\n    environment:\n      - GITLAB_ROOT_PASSWORD=hunter2\n")
body = J(dsrv.call_tool("docker_project_update", {"project": "gitlab", "compose": newc}))
assert body["dry_run"] and body["changed"] and ds.projects[GITLAB_ID]["content"] != open(newc).read(), body
# MCP gets counts and image: lines only, never other lines of the local file (the CLI prints the redacted diff)
assert "diff" not in body and body["image_lines"] == ["-    image: gitlab/gitlab-ce", "+    image: gitlab/gitlab-ce:19.7"]
assert (body["hunks"], body["added"], body["removed"]) == (1, 3, 1) and "hunter2" not in json.dumps(body), body
assert "GITLAB_ROOT_PASSWORD" not in json.dumps(body), body
key = os.path.join(tempfile.mkdtemp(dir=_env.TMP), "id_ed25519")
with open(key, "w") as f:
    f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA-secret-body\n-----END OPENSSH PRIVATE KEY-----\n")
for local in (key, "/etc/hosts" if os.path.exists("/etc/hosts") else key):
    r = dsrv.call_tool("docker_project_update", {"project": "gitlab", "compose": local})
    assert r["isError"] and "not a compose file" in r["content"][0]["text"], r
    assert "secret-body" not in r["content"][0]["text"] and "localhost" not in r["content"][0]["text"], r
body = J(dsrv.call_tool("docker_project_update", {"project": "gitlab", "compose": newc, "confirm": True}))
assert body["applied"] and ds.projects[GITLAB_ID]["content"] == open(newc).read(), body
# fs_get: only into mcp.download_dir (made, or kept, at mode 700), a plain file name, mode 600, never into the result;
# an existing regular file only with force and confirm: true; never through a folder or a link
fss = FileStationSession(tempfile.mkdtemp(dir=_env.TMP), shares=("docker",))
os.makedirs(fss.real("/docker/app"))
with open(fss.real("/docker/app/.env"), "w") as f:
    f.write("TOKEN=not-in-the-result\n")
from nas import config as _c2  # noqa: E402
dl = os.path.join(tempfile.mkdtemp(dir=_env.TMP), "downloads")
_c2.get()["mcp"]["download_dir"] = dl + "//"  # normalized
fsrv = mcp.Server(lambda: fss)
r = fsrv.call_tool("fs_get", {"path": "/docker/app/.env", "local": "app.env"})
dest = os.path.join(dl, "app.env")
assert not r["isError"] and "not-in-the-result" not in r["content"][0]["text"] and J(r)["output"] == dest, r
assert open(dest).read() == "TOKEN=not-in-the-result\n" and oct(os.stat(dest).st_mode & 0o777) == "0o600"
assert J(r)["mode"] == "600" and oct(os.stat(dl).st_mode & 0o777) == "0o700", "made with mode 700, files 600"
for a in ({}, {"force": True}, {"force": True, "confirm": False}, {"confirm": True}):
    r = fsrv.call_tool("fs_get", dict({"path": "/docker/app/.env", "local": "app.env"}, **a))
    assert r["isError"] and "force: true with confirm: true" in r["content"][0]["text"], (a, r)
os.chmod(dest, 0o644)
r = mcp.Server(lambda: fss, auto_confirm=True).call_tool("fs_get", {"path": "/docker/app/.env", "local": "app.env",
                                                                       "force": True})
assert r["isError"], "--auto-confirm does not replace a file: confirm: true in the call"
os.chmod(dl, 0o755)  # an existing download folder of this user is set back to 700
r = fsrv.call_tool("fs_get", {"path": "/docker/app/.env", "local": "app.env", "force": True, "confirm": True})
assert not r["isError"] and J(r)["mode"] == "600" and oct(os.stat(dest).st_mode & 0o777) == "0o600", r
assert oct(os.stat(dl).st_mode & 0o777) == "0o700"
assert J(fsrv.call_tool("fs_get", {"path": "/docker/app/.env"}))["output"] == os.path.join(dl, ".env")
for bad in ("../escape", "sub/file", "..", "/etc/passwd", "a\\b"):
    r = fsrv.call_tool("fs_get", {"path": "/docker/app/.env", "local": bad})
    assert r["isError"] and "a file name in the download folder" in r["content"][0]["text"], (bad, r)
assert not os.path.exists(os.path.join(os.path.dirname(dl), "escape"))
# a link or folder at the name is never written through, also with force and confirm: true
outside = tempfile.mkdtemp(dir=_env.TMP)
os.symlink(outside, os.path.join(dl, "evil"))
os.symlink(os.path.join(outside, "f"), os.path.join(dl, "evil-file"))
os.mkdir(os.path.join(dl, "sub"))
for name in ("evil", "evil-file", "sub"):
    r = fsrv.call_tool("fs_get", {"path": "/docker/app/.env", "local": name, "force": True, "confirm": True})
    assert r["isError"] and "is not a regular file" in r["content"][0]["text"], (name, r)
assert os.listdir(outside) == [] and os.listdir(os.path.join(dl, "sub")) == []
# the download folder itself: a link, a file or a dangling link is refused as an error, not a crash
base = tempfile.mkdtemp(dir=_env.TMP)
for kind in ("link", "file", "dangling"):
    p_ = os.path.join(base, kind)
    if kind == "link":
        os.symlink(outside, p_)
    elif kind == "file":
        open(p_, "w").close()
    else:
        os.symlink(os.path.join(base, "nowhere"), p_)
    _c2.get()["mcp"]["download_dir"] = p_
    r = fsrv.call_tool("fs_get", {"path": "/docker/app/.env", "local": "x"})
    assert r["isError"] and "mcp.download_dir" in r["content"][0]["text"], (kind, r)
assert os.listdir(outside) == []
for bad_dir in ("", "relative/dir"):
    _c2.get()["mcp"]["download_dir"] = bad_dir
    r = fsrv.call_tool("fs_get", {"path": "/docker/app/.env"})
    assert r["isError"] and "must be an absolute path" in r["content"][0]["text"], r
_c2.get()["mcp"]["download_dir"] = dl
assert rpc("tools/call", {"name": "fs_get", "arguments": {"path": "/docker/app/.env", "local": ""}})["error"][
    "code"] == -32602, "an empty local is refused (it would mean standard output)"
assert rpc("tools/call", {"name": "fs_get", "arguments": {"path": "/docker/app/.env", "secret": True}})["error"][
    "code"] == -32602, "every MCP download is mode 600: no secret argument"
# fs_put: the plan without confirm (nothing written), confirm: true sends; force needs confirm: true in the call,
# also on an --auto-confirm server; local is an absolute path
src = os.path.join(tempfile.mkdtemp(dir=_env.TMP), "tree")
os.makedirs(os.path.join(src, "sub"))
with open(os.path.join(src, "sub", "a.bin"), "wb") as f:
    f.write(b"x" * 1000)
from nas import fs as _fs  # noqa: E402
_fs.MD5_POLL = 0
pfs = FileStationSession(tempfile.mkdtemp(dir=_env.TMP), shares=("archive",), account="ops")
psrv = mcp.Server(lambda: pfs)
body = J(psrv.call_tool("fs_put", {"local": src, "dest": "/archive/b", "recursive": True}))
assert body["dry_run"] and not os.path.exists(pfs.real("/archive/b")), body
assert not [x for x in pfs.sent if x[0] in ("SYNO.FileStation.CreateFolder", "SYNO.FileStation.Upload")], pfs.sent
r = psrv.call_tool("fs_put", {"local": src, "dest": "/archive/b", "recursive": True, "jobs": 1, "confirm": True})
body = J(r)
assert r["_meta"]["exit_code"] == 0 and body["summary"]["sent"] == 1 and body["summary"]["md5_checked"] == 1, body
assert open(pfs.real("/archive/b/tree/sub/a.bin"), "rb").read() == b"x" * 1000
body = J(mcp.Server(lambda: pfs, auto_confirm=True).call_tool("fs_put", {"local": src, "dest": "/archive/b",
                                                                         "recursive": True, "force": True}))
assert body["dry_run"] and body["force"] and body["files"][0]["action"] == "resend", "force: only with confirm: true"
body = J(psrv.call_tool("fs_put", {"local": src, "dest": "/archive/b", "recursive": True, "force": True,
                                   "confirm": True}))
assert body["summary"]["sent"] == 1 and not body["dry_run"], body
body = J(psrv.call_tool("fs_put", {"local": src, "dest": "/archive/b", "recursive": True,
                                   "check_skipped": True}))
assert body["dry_run"] and body["check_skipped"] and body["skipped_md5_checked"] == 1, body
with open(os.path.join(src, "sub", "a.bin"), "wb") as f:
    f.write(b"y" * 1000)
pfs.sent.clear()
r = psrv.call_tool("fs_put", {"local": src, "dest": "/archive/b", "recursive": True,
                               "check_skipped": True, "confirm": True})
assert r["isError"] and "same size but MD5 differs" in r["content"][0]["text"], r
assert not [x for x in pfs.sent if x[0] in ("SYNO.FileStation.CreateFolder", "SYNO.FileStation.Upload")], pfs.sent
r = psrv.call_tool("fs_put", {"local": "tree", "dest": "/archive/b", "recursive": True, "confirm": True})
assert r["isError"] and "an absolute path" in r["content"][0]["text"], r
# share_list reads; share_create returns the plan, confirm: true creates it and reads it back
pfs.extra = lambda a, m, p: {"ok": True, "data": {"volumes": [{"vol_path": "/volume1", "status": "normal",
                                                               "is_writable": True, "size": {"total": "9", "used": "1"}}]}} \
    if m == "load_info" else None
assert [x["name"] for x in J(psrv.call_tool("share_list", {}))["shares"]] == ["archive"]
body = J(psrv.call_tool("share_create", {"name": "copies", "desc": "d", "recycle_bin": True}))
assert body["dry_run"] and not body["applied"] and "copies" not in pfs.shares, body
r = psrv.call_tool("share_create", {"name": "copies", "desc": "d", "recycle_bin": True, "confirm": True})
assert r["_meta"]["exit_code"] == 0 and J(r)["applied"] and J(r)["access"] == "RW", r
assert pfs.shares["copies"]["enable_recycle_bin"] is True and pfs.shares["copies"]["desc"] == "d"
# firewall_list / security_show read
from fakenas import FakeNas as _FN, FakeSession as _FS  # noqa: E402
_fsrv = mcp.Server(lambda: _FS(_FN()))
assert J(_fsrv.call_tool("firewall_list", {}))["profile"] == "default"
assert J(_fsrv.call_tool("security_show", {}))["autoblock"]["attempts"] == 10
# mail_verify reads; mail_verify_set: on applies on --auto-confirm, off needs confirm: true in the call
ms = MailSession()
asrv = mcp.Server(lambda: ms, auto_confirm=True)
body = J(mcp.Server(lambda: ms).call_tool("mail_verify", {}))
assert (body["spf"], body["dkim"], body["dmarc"]) == (True, False, False), body
assert J(mcp.Server(lambda: ms).call_tool("mail_verify", {"check": "dkim"}))["dkim"] is False
body = J(asrv.call_tool("mail_verify_set", {"check": "dkim", "enabled": True}))
assert body["applied"] and ms.auth["enable_dkim"], body
body = J(asrv.call_tool("mail_verify_set", {"check": "spf", "enabled": False}))
assert body["dry_run"] and not body["applied"] and ms.auth["enable_spf"], body
body = J(asrv.call_tool("mail_verify_set", {"check": "spf", "enabled": False, "confirm": True}))
assert body["applied"] and not ms.auth["enable_spf"], body
r = asrv.call_tool("mail_verify_set", {"check": "dmarc", "enabled": True})
assert r["isError"] and "need SPF and DKIM" in r["content"][0]["text"], r
assert rpc("tools/call", {"name": "mail_verify_set", "arguments": {"check": "arc", "enabled": True}})["error"][
    "code"] == -32602
# mail_setup resume: true is --resume, with the same strict confirm
assert mcp.TOOLS["mail_setup"][3]({"domain": "example.org", "resume": True, "_auto": True}) == [
    "mail", "setup", "--domain", "example.org", "--resume", "--dry-run"]
assert mcp.TOOLS["mail_setup"][3]({"domain": "example.org", "resume": True, "confirm": True})[-2:] == ["--resume", "--yes"]
ms = MailSession()
ms.domains = []
body = J(mcp.Server(lambda: ms, auto_confirm=True).call_tool("mail_setup", {"domain": "example.org", "resume": True}))
assert body["resume"] and body["dry_run"] and not body["applied"], body
body = J(mcp.Server(lambda: ms).call_tool("mail_setup", {"domain": "example.org", "resume": True, "confirm": True}))
assert body["applied"] and body["primary_domain"] == "example.org", body

# --auto-confirm: incident_fix applies without confirm; confirm: false stays a dry run (also with NAS_YES=1)
auto = mcp.Server(factory, auto_confirm=True)
res = json.loads(auto.call_tool("incident_fix", {"only": "smb_min_protocol"})["content"][0]["text"])
assert res.get("results") and res["results"][0]["ok"], res
os.environ["NAS_YES"] = "1"
before = len(sessions[0].sent)
res = json.loads(auto.call_tool("incident_fix", {"only": "smb_min_protocol", "confirm": False})["content"][0]["text"])
assert "results" not in res and all(is_read_method(m) for _, m in sessions[0].sent[before:]), res
# NAS_YES does not turn on auto-confirm for `nas mcp`; --auto-confirm does
from nas import cli
seen = []
real_serve = mcp.serve
mcp.serve = lambda i, o, f, auto_confirm=False, lan_origins=None: seen.append(auto_confirm) or 0
cli.main(["mcp"])
cli.main(["mcp", "--auto-confirm"])
mcp.serve = real_serve
del os.environ["NAS_YES"]
assert seen == [False, True], seen
# setup: command: credential sources are a command-line option of `nas setup`
for k in ("password_source", "otp_source"):
    r = mcp.Server(factory).call_tool("setup", {k: "command:touch /tmp/x"})
    assert r["isError"] and r["_meta"]["exit_code"] == 2 and "nas setup --" in r["content"][0]["text"], r
assert "cmdline" in mcp.INSTRUCTIONS and "descr" in mcp.INSTRUCTIONS and "(user)" in mcp.INSTRUCTIONS
# setup without anything configured: the missing-fields JSON, exit_code 3, no prompt
import tempfile
os.environ["NAS_CONFIG"] = os.path.join(tempfile.mkdtemp(dir=_env.TMP), "c.json")
st = mcp.Server(factory).call_tool("setup", {})
body = json.loads(st["content"][0]["text"])
assert st["_meta"]["exit_code"] == 3 and not st["isError"] and {m["field"] for m in body["missing"]} >= {
    "origin", "password_source"}, body
assert all(m["ask_user"].endswith("?") or m["ask_user"].endswith(".") for m in body["missing"])
# setup fills what the config lacks; a different value for a field the file has is answered with exit 2
cfgfile = os.environ["NAS_CONFIG"]
os.environ.pop("NAS_PASSWORD", None)
json.dump({"origins": ["https://192.0.2.10:5001/"], "allowed_networks": ["192.0.2.0/24"], "tls": {"verify": False},
           "credentials": {"username": "ops", "source": "env"}}, open(cfgfile, "w"))
same = mcp.Server(factory).call_tool("setup", {"origin": "https://192.0.2.10:5001", "allowed_network": ["192.0.2.7/24"],
                                               "tls": "pin", "password_source": "env", "user": "ops"})
body = json.loads(same["content"][0]["text"])  # the same values pass; what is still missing is asked for
assert not same["isError"] and same["_meta"]["exit_code"] == 3 and [m["field"] for m in body["missing"]] == ["password"]
for arg, val in (("origin", "https://192.0.2.99:5001"), ("allowed_network", ["0.0.0.0/0"]), ("tls", "verify"),
                 ("user", "someone"), ("password_source", "keychain"), ("password_source", "op:op://V/J/password")):
    before = open(cfgfile).read()
    r = mcp.Server(factory).call_tool("setup", {arg: val})
    assert r["isError"] and r["_meta"]["exit_code"] == 2, (arg, r)
    assert arg in r["content"][0]["text"] and "nas setup" in r["content"][0]["text"], r
    assert open(cfgfile).read() == before, "nothing written"
for cred, arg, val in (({"op_username": "op://V/I/username", "op_password": "op://V/I/password"}, "user", "ops"),
                       ({"op_password": "op://V/I/password"}, "password_source", "env"),
                       ({"op_otp": True}, "otp_source", "none")):
    json.dump({"credentials": cred}, open(cfgfile, "w"))
    r = mcp.Server(factory).call_tool("setup", {arg: val})
    assert r["isError"] and r["_meta"]["exit_code"] == 2 and arg in r["content"][0]["text"], (cred, r)
# the configuration in effect counts too: environment / in-memory values and the server's --lan-origin
from nas import config as nas_config
json.dump({}, open(cfgfile, "w"))
eff = nas_config.get()
saved = (list(eff["origins"]), dict(eff["deploy"]), dict(eff["webhook"]), dict(eff["tls"]), dict(eff["credentials"]))
eff["origins"] = ["https://192.0.2.20:5001"]
eff["deploy"]["stage_dir"] = "/files/.nas-cli-deploy"
eff["webhook"]["file"] = "~/webhook.json"
# built-in defaults (tls pin, otp from op) are not "set": a first MCP setup may choose verify / none
for arg, val in (("tls", "verify"), ("otp_source", "none")):
    r = mcp.Server(factory).call_tool("setup", {arg: val})
    assert not r["isError"] and r["_meta"]["exit_code"] == 3, (arg, r)
# public allowed networks are a command-line option; private ones are filled through MCP
r = mcp.Server(factory).call_tool("setup", {"allowed_network": ["192.168.7.0/24", "46.8.78.0/24"]})
assert r["isError"] and r["_meta"]["exit_code"] == 2 and "46.8.78.0/24" in r["content"][0]["text"], r
assert "192.168.7.0/24" not in r["content"][0]["text"] and "nas setup --allowed-network" in r["content"][0]["text"], r
r = mcp.Server(factory).call_tool("setup", {"allowed_network": ["192.168.7.0/24", "100.64.0.0/10"]})
assert not r["isError"] and r["_meta"]["exit_code"] == 3, r
eff["tls"]["verify"] = True
for arg, val in (("origin", "https://192.0.2.21:5001"), ("stage_dir", "/other/.stage"),
                 ("webhook_file", "/tmp/other.json"), ("tls", "pin")):
    r = mcp.Server(factory).call_tool("setup", {arg: val})
    assert r["isError"] and r["_meta"]["exit_code"] == 2 and arg in r["content"][0]["text"], (arg, r)
    assert SETUP_FLAG_TEXT[arg] in r["content"][0]["text"], r
same = mcp.Server(factory).call_tool("setup", {"origin": "https://192.0.2.20:5001/", "stage_dir": "/files/.nas-cli-deploy/",
                                               "webhook_file": os.path.expanduser("~/webhook.json"), "tls": "verify"})
assert not same["isError"] and same["_meta"]["exit_code"] == 3, same  # same values pass; missing fields asked for
eff["origins"] = []
r = mcp.Server(factory, lan_origins=["https://192.0.2.30:5001"]).call_tool("setup", {"origin": "https://192.0.2.31:5001"})
assert r["isError"] and "origin" in r["content"][0]["text"], r
eff["origins"], eff["deploy"], eff["webhook"], eff["tls"], eff["credentials"] = saved
nas_config.get()["credentials"]["store"] = ""  # no lookups in this computer's keychain (security, launchctl)
dr = mcp.Server(factory).call_tool("doctor", {})
assert dr["_meta"]["exit_code"] == 1 and "checks" in json.loads(dr["content"][0]["text"])
_env.use_config({})

# a login failure becomes an error result with the CLI exit code, and the next call opens a new session
def bad_factory():
    s = FakeSession()

    def boom(*a, **k):
        raise AuthFailed("DSM login failed: code 400: no such account or incorrect password")
    s.call = boom
    sessions.append(s)
    return s


srv = mcp.Server(bad_factory)
out = srv.call_tool("status", {})
assert out["isError"] and out["_meta"]["exit_code"] == 4 and srv.session is None

client_out.close()
t.join(5)
assert not t.is_alive() and sessions[0].closed, "EOF ends the server and closes the session"
print(f"mcp checks ok (python {sys.version.split()[0]})")
