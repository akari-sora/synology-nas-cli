"""The JSON Schemas in schemas/ describe the real `--json` output: build outputs from fake DSM sessions and
validate them with a minimal stdlib validator (type, properties, required, additionalProperties, items, enum,
minimum, oneOf/anyOf, local $ref)."""
import io
import json
import os
import sys
import types

import _env

from nas import alert, cli, commands, incident
from fakenas import LOAD_INFO_FIELD, FakeNas, FakeSession, args, ok

SCHEMAS = os.path.join(_env.ROOT, "schemas")
from jsonschema_min import validate  # noqa: E402


def check(name, value):
    with open(os.path.join(SCHEMAS, name + ".schema.json")) as f:
        schema = json.load(f)
    assert schema["$schema"].startswith("https://json-schema.org/") and schema["$id"].endswith(name), schema["$id"]
    value = json.loads(json.dumps(value, default=str))  # exactly what --json prints
    errs = validate(value, schema, schema)
    assert not errs, (name, errs[:5])
    # the validator itself must reject a broken document
    if isinstance(value, dict) and schema.get("required"):
        broken = dict(value)
        broken.pop(schema["required"][0])
        assert validate(broken, schema, schema), f"{name}: validator accepted a document without a required key"


_env.use_config({})


class Minimal:
    backend_name = "password"

    def __init__(self):
        self.backend = types.SimpleNamespace(origin="https://192.0.2.10:5001", account="ops")

    def describe(self):
        return {"backend": "password", "origin": self.backend.origin, "source": "op", "op_ref": "op://V/I",
                "session": "login"}

    def call(self, api, method, params=None, version=None, timeout=None):
        canned = {
            ("SYNO.Core.System", "info"): {"model": "DS000", "firmware_ver": "DSM 7.4.1-90080 Update 1", "ram_size": 8192,
                                           "time": "2026-10-30 12:00:00", "up_time": "26:03:01", "sys_temp": 41},
            ("SYNO.Core.Desktop.Initdata", "get"): {"Session": {"user": "ops", "is_admin": True, "hostname": "nas-test"}},
            ("SYNO.Storage.CGI.Storage", "load_info"): {
                "disks": [{"id": "sda", "longName": "Drive 1", "model": "HD000 ", "status": "normal", "smart_status": "normal",
                           "temp": 35, "size_total": "3000000000000", "unc": 0}],
                "storagePools": [{"id": "reuse_1", "status": "normal", "device_type": "shr", "size": {"used": "1", "total": "2"}}],
                "volumes": [{"id": "volume_1", "status": "normal", "fs_type": "btrfs", "atime_opt": "noatime",
                             "size": {"used": "1", "total": "2"}}]},
            ("SYNO.Core.ExternalDevice.UPS", "get"): {"enable": True, "model": "UPS", "status": "usb_ups_status_online",
                                                     "charge": 100, "runtime": 1800, "mode": "SLAVE"},
            ("SYNO.Core.System.Utilization", "get"): {"cpu": {"user_load": 3, "system_load": 1, "1min_load": 13,
                                                             "5min_load": 9, "15min_load": 7},
                                                     "memory": {"total_real": 8000000, "avail_real": 6000000,
                                                                "real_usage": 25, "swap_usage": 0}},
            ("SYNO.Core.SyslogClient.Log", "list"): {"items": [], "total": 0},
            ("SYNO.Core.Security.Firewall", "get"): {"enable_firewall": False, "profile_name": "default"},
        }
        d = canned.get((api, method))
        return {"ok": True, "data": d} if d is not None else {"ok": False, "error": {"code": 102}}

    def call_many(self, calls):
        return [self.call(c["api"], c["method"], c.get("params"), c.get("version")) for c in calls]


m = Minimal()
check("status", commands.status(m, cli.parse_args(["status"]))[1])
check("whoami", commands.whoami(m, cli.parse_args(["whoami"]))[1])
check("health", commands.health(m, cli.parse_args(["health"]))[1])


class Field(Minimal):  # crashed and degraded pools and volumes, null fields
    def call(self, api, method, params=None, version=None, timeout=None):
        if (api, method) == ("SYNO.Storage.CGI.Storage", "load_info"):
            return {"ok": True, "data": LOAD_INFO_FIELD}
        return super().call(api, method, params, version, timeout)


field = commands.health(Field(), cli.parse_args(["health"]))[1]
assert len(field["problems"]) == 5, field["problems"]
check("health", field)
from nas import storage  # noqa: E402
check("storage", storage.storage(Field(), cli.parse_args(["storage"]))[1])
check("storage", storage.storage(m, cli.parse_args(["storage"]))[1])
from nas import manage  # noqa: E402


class Beeping(Field):
    state = {"beep_reason": "reason_volume_or_cache_crash", "fan_fail": True, "support_fan_fail": True}

    def call(self, api, method, params=None, version=None, timeout=None):
        if api == "SYNO.Core.Hardware.BeepControl":
            if method == "stop_beep":
                self.state = {"fan_fail": True, "support_fan_fail": True}
            return {"ok": True, "data": dict(self.state) if method == "get" else None}
        return super().call(api, method, params, version, timeout)


assert commands.health(Beeping(), cli.parse_args(["health"]))[1]["beep"]["level"] == "fail"
check("health", commands.health(Beeping(), cli.parse_args(["health"]))[1])
check("beep", manage.beep(Beeping(), cli.parse_args(["beep"]))[1])
check("beep", manage.beep(Beeping(), cli.parse_args(["beep", "off"]))[1])
findings = alert.alert(m, cli.parse_args(["alert", "--no-update"]))[1]
assert any(f["code"] == "firewall_off" for f in findings), findings
check("alert", findings)


class Noisy(Minimal):  # an account name with a terminal escape and a newline, signed in from outside the LAN
    def call(self, api, method, params=None, version=None, timeout=None):
        if (api, method) == ("SYNO.Core.SyslogClient.Log", "list"):
            return {"ok": True, "data": {"total": 1, "items": [{"time": "2026/10/30 11:59:00", "descr": (
                "User [x\x1b[31m\nfake] from [203.0.113.9] signed in to [DSM] successfully via [password]")}]}}
        return super().call(api, method, params, version, timeout)


_env.use_config({"allowed_networks": ["192.0.2.0/24"]})
ext = [f for f in alert.alert(Noisy(), cli.parse_args(["alert", "--no-update"]))[1] if f["code"] == "external_signin"]
assert ext and "\x1b" not in ext[0]["message"] and "x\\x1b[31m\\nfake" in ext[0]["message"], ext
_env.use_config({})

nas = FakeNas()
check("incident", incident.audit(FakeSession(nas), args())[1])
check("incident-fix", incident.fix(FakeSession(FakeNas()), args(action="fix", dry_run=True))[1])
applied = incident.fix(FakeSession(FakeNas()), args(action="fix", yes=True, i_know_snapshots_may_rotate=True))[1]
assert applied["results"] and applied["after"]
check("incident-fix", applied)

# fs ls and root-exec through the File Station fake
import tempfile  # noqa: E402
from fakenas import FileStationSession  # noqa: E402
from nas import fs, rootexec, selfmon  # noqa: E402
selfmon.time.sleep = lambda s: None
fss = FileStationSession(tempfile.mkdtemp(dir=_env.TMP))
fs.fs(fss, cli.parse_args(["fs", "mkdir", "/docker/app/data"]))
check("fs-ls", fs.fs(fss, cli.parse_args(["fs", "ls"]))[1])
check("fs-ls", fs.fs(fss, cli.parse_args(["fs", "ls", "/docker/app"]))[1])
with open(fss.real("/docker/app/.env"), "w") as f:
    f.write("TOKEN=x\n")
_dl = tempfile.mkdtemp(dir=_env.TMP)
check("fs-get", fs.fs(fss, cli.parse_args(["fs", "get", "/docker/app/.env", os.path.join(_dl, "a.env"), "--secret"]))[1])
check("fs-get", fs.fs(fss, cli.parse_args(["fs", "get", "/docker/app/.env", _dl + "/"]))[1])
# fs put (one file, -r) and share list / create
fs.MD5_POLL = 0
_one = os.path.join(_dl, "one.txt")
with open(_one, "w") as f:
    f.write("one\n")
check("fs-put", fs.fs(fss, cli.parse_args(["fs", "put", _one, "/docker/up", "--verify", "md5"]))[1])
check("fs-put", fs.fs(fss, cli.parse_args(["fs", "put", _one, "/docker/up", "--dry-run", "--force"]))[1])
_tree = os.path.join(tempfile.mkdtemp(dir=_env.TMP), "tree")
os.makedirs(os.path.join(_tree, "sub"))
with open(os.path.join(_tree, "sub", "x.bin"), "wb") as f:
    f.write(b"x" * 100)
os.symlink("sub/x.bin", os.path.join(_tree, "latest"))
os.mkfifo(os.path.join(_tree, "pipe"))
check("fs-put-tree", fs.fs(fss, cli.parse_args(["fs", "put", "-r", _tree, "/docker/up", "--dry-run"]))[1])
import contextlib  # noqa: E402
with contextlib.redirect_stderr(io.StringIO()):
    _put = fs.fs(fss, cli.parse_args(["fs", "put", "-r", _tree, "/docker/up"]))
assert _put[2] == 0 and _put[1]["not_sent"] == [{"path": "pipe", "reason": "not a regular file or folder"}], _put[1]
check("fs-put-tree", _put[1])
fss.md5_override["/docker/up/tree/sub/x.bin"] = "0" * 32
with contextlib.redirect_stderr(io.StringIO()):
    _put = fs.fs(fss, cli.parse_args(["fs", "put", "-r", _tree, "/docker/up", "--force"]))
assert _put[2] == 1 and _put[1]["retry"] == ["sub/x.bin"], _put[1]
check("fs-put-tree", _put[1])
os.symlink("/nowhere/outside", os.path.join(_tree, "far"))
with contextlib.redirect_stderr(io.StringIO()):
    _put = fs.fs(fss, cli.parse_args(["fs", "put", "-r", _tree, "/docker/up2"]))
assert _put[1]["summary"]["symlinks_outside"] == 1
check("fs-put-tree", _put[1])
fss.md5_override.clear()
check("fs-verify", fs.fs(fss, cli.parse_args(["fs", "verify", "-r", _tree, "/docker/up2", "--jobs", "1"]))[1])
os.remove(os.path.join(_tree, "pipe"))
check("fs-verify", fs.fs(fss, cli.parse_args(["fs", "verify", "-r", _tree, "/docker/up2",
                                              "--manifest", os.path.join(_dl, "m.json")]))[1])
_back = tempfile.mkdtemp(dir=_env.TMP)
check("fs-get-tree", fs.fs(fss, cli.parse_args(["fs", "get", "-r", "/docker/up2/tree", _back, "--dry-run"]))[1])
with contextlib.redirect_stderr(io.StringIO()):
    _got = fs.fs(fss, cli.parse_args(["fs", "get", "-r", "/docker/up2/tree", _back]))
assert _got[1]["summary"]["symlinks_refused"] == 1 and _got[1]["summary"]["received"] == 1, _got[1]
check("fs-get-tree", _got[1])
from nas import share  # noqa: E402
from nas.errors import set_no_input as _sni  # noqa: E402
_sni(True)
fss.extra = lambda a, m, p: ok({"volumes": [{"vol_path": "/volume1", "status": "normal", "is_writable": True}]}) \
    if m == "load_info" else None
check("share-list", share.share(fss, cli.parse_args(["share"]))[1])
check("share-create", share.share(fss, cli.parse_args(["share", "create", "copies"]))[1])
check("share-create", share.share(fss, cli.parse_args(["share", "create", "copies", "--desc", "d", "--yes"]))[1])
check("share-list", share.share(fss, cli.parse_args(["share"]))[1])
# cert list / import / assign / delete
from nas import cert  # noqa: E402
from fakenas import CertSession  # noqa: E402
_cs, _pems = CertSession(), {}
for _n, _kind in (("key", "PRIVATE KEY"), ("cert", "CERTIFICATE")):
    _pems[_n] = os.path.join(_env.TMP, f"schema-{_n}.pem")
    with open(_pems[_n], "w") as f:
        f.write(f"-----BEGIN {_kind}-----\nAAAA\n-----END {_kind}-----\n")


def cj(*argv):
    return cert.cert(_cs, cli.parse_args(["cert", *argv]))[1]


check("cert-list", cj())
_imp = ["import", "--key", _pems["key"], "--cert", _pems["cert"], "--assign", "MailPlus-Server"]
check("cert-change", cj(*_imp, "--dry-run"))
check("cert-change", cj(*_imp))  # not confirmed
check("cert-change", cj(*_imp, "--yes"))
check("cert-change", cj("import", "--key", _pems["key"], "--cert", _pems["cert"], "--replace", "Ef34Gh",
                        "--desc", "d", "--yes"))
check("cert-change", cj("assign", "Ef34Gh", "--service", "system:default", "--include-dsm", "--dry-run"))
check("cert-change", cj("assign", "Ef34Gh", "--service", "system:ftpd", "--yes"))
check("cert-change", cj("assign", "Ef34Gh", "--service", "system:ftpd", "--yes"))  # nothing to move
check("cert-change", cj("delete", "Ij56Kl", "--yes"))
_cs = CertSession()
_cs.on_delete = lambda ids: _cs._make_default(ids[0])
check("cert-change", cj("delete", "Ij56Kl", "--yes"))  # kept by DSM as the default
check("cert-list", cj("list"))
# firewall list / allow / remove, security show / autoblock / protection / trusted-proxy
from nas import security  # noqa: E402
_fn = FakeNas()


def sj(*argv):
    ns = cli.parse_args(list(argv))
    with contextlib.redirect_stderr(io.StringIO()):
        return getattr(security, ns.cmd)(FakeSession(_fn), ns)[1]


check("firewall", sj("firewall"))
check("firewall-change", sj("firewall", "allow", "8080,8443", "--name", "web", "--dry-run"))
check("firewall-change", sj("firewall", "allow", "8080,8443", "--name", "web", "--from", "192.0.2.0/24", "--yes"))
check("firewall-change", sj("firewall", "remove", "web", "--yes"))
check("firewall", sj("firewall", "list"))
check("security", sj("security"))
_fn.st["ab_list_broken"] = True
check("security", sj("security", "show"))
check("security-change", sj("security", "autoblock", "on", "--attempts", "5", "--yes"))
check("security-change", sj("security", "autoblock", "--attempts", "5"))  # nothing to change
check("security-change", sj("security", "protection", "on", "--dry-run"))
check("security-change", sj("security", "trusted-proxy", "add", "172.16.0.0/16", "--yes"))
check("security-change", sj("security", "trusted-proxy", "add", "172.16.0.0/16"))  # there already
_sni(False)
_script = os.path.join(_env.TMP, "schema-root-exec.sh")
with open(_script, "w") as f:
    f.write("echo hi\nexit 2\n")
check("root-exec", rootexec.root_exec(fss, cli.parse_args(["root-exec", "--script", _script,
                                                           "--stage-dir", "/docker/.stage"]))[1])

# docker
from fakenas import GITLAB_ID, DockerSession  # noqa: E402
from nas import docker  # noqa: E402
ds = DockerSession(tempfile.mkdtemp(dir=_env.TMP))
check("docker-ps", docker.docker(ds, cli.parse_args(["docker", "ps"]))[1])
check("docker-images", docker.docker(ds, cli.parse_args(["docker", "images"]))[1])
check("docker-projects", docker.docker(ds, cli.parse_args(["docker", "projects"]))[1])
check("docker-project", docker.docker(ds, cli.parse_args(["docker", "project", "get", "gitlab"]))[1])
check("docker-logs", docker.docker(ds, cli.parse_args(["docker", "logs", "gitlab"]))[1])
ds.streams[("build_stream", GITLAB_ID)] = "x\nExit Code: 0\n"
check("docker-stream", docker.docker(ds, cli.parse_args(["docker", "project", "build", "gitlab"]))[1])
_compose = os.path.join(tempfile.mkdtemp(dir=_env.TMP), "compose.yaml")
with open(_compose, "w") as f:
    f.write("services:\n  gitlab:\n    image: gitlab/gitlab-ce:19.7\n    environment:\n      - TOKEN=x\n")
check("docker-project-update", docker.docker(ds, cli.parse_args(["docker", "project", "update", "gitlab", "--compose",
                                                                  _compose, "--dry-run"]))[1])
check("docker-project-update", docker.docker(ds, cli.parse_args(["docker", "project", "update", "gitlab", "--compose",
                                                                  _compose, "--summary", "--dry-run"]))[1])
check("docker-project-update", docker.docker(ds, cli.parse_args(["docker", "project", "update", "gitlab", "--compose",
                                                                  _compose, "--yes"]))[1])
check("docker-project-update", docker.docker(ds, cli.parse_args(["docker", "project", "update", "gitlab", "--compose",
                                                                  _compose]))[1])  # the same: nothing to do

# mail
from fakenas import MailSession  # noqa: E402
from nas import mail  # noqa: E402
from nas.errors import NasError, set_no_input  # noqa: E402
mail.time.sleep = lambda s: None
set_no_input(True)
ms = MailSession()


def mj(*argv):
    return mail.mail(ms, cli.parse_args(["mail", *argv]))[1]


check("mail-status", mj())
ms.fail[("Diagnosis", "mailserver_check")] = 5566
check("mail-status", mj("status"))
ms.installed = False
check("mail-status", mj("status"))
ms = MailSession()
check("mail-queue", mj("queue"))
check("mail-log", mj("log", "--since", "2026-01-01"))
check("mail-quarantine", mj("quarantine"))
check("mail-quarantine", mj("reported"))
check("mail-change", mj("queue", "delete", "4B1F2C0A9"))
check("mail-change", mj("queue", "flush", "--all", "--yes"))
check("mail-change", mj("queue", "delete", "--all", "--yes"))
check("mail-change", mj("queue", "delete", "--all", "--yes"))  # empty queue
check("mail-change", mj("quarantine", "virus", "release", "41", "--yes"))
check("mail-change", mj("antispam-update", "--yes"))
_real_call = ms.call
ms.call = lambda a, m, params=None, version=None, timeout=None: (_ for _ in ()).throw(NasError("timed out")) if (
    m == "list" and a.endswith("Queue") and any(x == "flush" for _, x, _, _ in ms.sent)) else _real_call(a, m, params, version, timeout)
ms.queue = [{"id": "Q1", "sender": "a@example.com"}]
check("mail-change", mj("queue", "flush", "Q1", "--yes"))  # verify_error

# mail configuration
from nas import dnsq  # noqa: E402
ms = MailSession()
ms.initialized = False
check("mail-config", mj("setup", "--domain", "example.org"))
check("mail-config", mj("setup", "--domain", "example.org", "--yes"))
ms = MailSession()
ms.domains = []
check("mail-config", mj("setup", "--domain", "example.org", "--resume", "--dry-run"))
ms = MailSession()
check("mail-config", mj("domain", "add", "example.net", "--desc", "x", "--yes"))
check("mail-config", mj("domain", "primary", "example.net", "--yes"))
check("mail-config", mj("domain", "primary", "example.net"))  # nothing to do
check("mail-config", mj("domain", "delete", "example.com", "--dry-run"))
check("mail-config", mj("hostname", "mx.example.com", "--yes"))
ms = MailSession()
check("mail-dkim", mj("dkim", "example.com"))
check("mail-config", mj("dkim", "example.com", "--generate", "--enable", "--yes"))
check("mail-dkim", mj("dkim", "example.com"))
for _what in ("antispam", "antivirus", "postscreen"):
    check("mail-config", mj(_what, "on", "--yes"))
    check("mail-config", mj(_what, "off"))  # not confirmed
check("mail-config", mj("license", "activate", "bob", "--yes"))
check("mail-config", mj("license", "deactivate", "bob", "alice", "--dry-run"))
check("mail-verify", mj("verify"))
check("mail-verify", mj("verify", "dmarc"))
check("mail-config", mj("verify", "dkim", "on", "--yes"))
check("mail-config", mj("verify", "spf", "off", "--dry-run"))
check("mail-config", mj("verify", "dkim", "on"))  # nothing to do
check("mail-blacklist", mj("blacklist-check"))
ms.blacklist = [{"blacklist": "bl.example.net", "listed": True}]
check("mail-blacklist", mj("blacklist-check"))
check("mail-config", mj("send-test", "bob@example.com", "--stage-dir", "/docker/.stage", "--dry-run"))
_real_query = dnsq.query
dnsq.query = lambda n, t, server="1.1.1.1", timeout=3.0, port=53: {("mail.example.com", "A"): ["10.0.0.7"]}.get((n, t), [])
check("mail-dns", mj("dns", "example.com", "--public-ip", "10.0.0.7"))
dnsq.query = lambda n, t, server="1.1.1.1", timeout=3.0, port=53: (_ for _ in ()).throw(dnsq.DnsError("timed out"))
check("mail-dns", mj("dns", "example.com", "--public-ip", "10.0.0.7"))
dnsq.query = _real_query

# api --batch
_batch = os.path.join(tempfile.mkdtemp(dir=_env.TMP), "calls.json")
with open(_batch, "w") as f:
    json.dump([{"api": "SYNO.Core.System", "method": "info", "version": 1}, {"api": "SYNO.Nope", "method": "get"}], f)
check("api-batch", commands.raw_api(Minimal(), cli.parse_args(["api", "--batch", _batch]))[1])

print(f"schema checks ok (python {sys.version.split()[0]})")
