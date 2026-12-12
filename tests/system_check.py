"""Offline checks of `nas net static|dhcp` (plan, refusals, the root script run here against fake synonet / ip /
ping and a fake /etc/sysconfig, revert to DHCP when the check fails, polling through connection errors), `nas time`
(show, set sends unchanged fields back) and `nas task` (list, create-root schedules, run, enable/disable, delete)."""
import os
import stat
import sys
import tempfile

import _env

from nas import cli, netset, selfmon, tasks
from nas.errors import InputRequired, NasError
from fakenas import FileStationSession, err, ok

selfmon.time.sleep = lambda s: None
_env.use_config({"deploy": {"stage_dir": "/docker/.nas-cli-deploy"}})
ROOT = tempfile.mkdtemp(dir=_env.TMP)


def raises(exc, fn, *a, want=""):
    try:
        fn(*a)
    except exc as e:
        assert want in str(e), (want, str(e))
        return e
    raise AssertionError(f"{getattr(fn, '__name__', fn)}{a} did not raise {exc.__name__}")


# --- net ------------------------------------------------------------------------------------------------------
BIN, ETC = os.path.join(ROOT, "bin"), os.path.join(ROOT, "etc")
os.makedirs(BIN)
os.makedirs(os.path.join(ETC, "network-scripts"))
for name, body in {
    "synonet": 'echo "$*" >> "$FAKE_LOG"\n',
    "ping": 'exit "${FAKE_PING_RC:-0}"\n',
    "ip": 'case "$*" in *route*) echo "default via ${FAKE_ROUTE_GW:-192.168.31.1} dev eth1";; '
          '*) echo "3: eth1    inet 192.168.31.157/24 brd 192.168.31.255 scope global eth1";; esac\n',
}.items():
    path = os.path.join(BIN, name)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(path, 0o755)
with open(os.path.join(ETC, "network-scripts", "ifcfg-eth1"), "w") as f:
    f.write("DEVICE=eth1\nBOOTPROTO=static\n")
with open(os.path.join(ETC, "network"), "w") as f:
    f.write("GATEWAY=192.168.31.1\n")
LOG = os.path.join(ROOT, "synonet.log")
os.environ.update(PATH=BIN + os.pathsep + os.environ["PATH"], FAKE_LOG=LOG)
netset.SYNONET = os.path.join(BIN, "synonet")
netset.IFCFG_DIR, netset.NETWORK_FILE = os.path.join(ETC, "network-scripts"), os.path.join(ETC, "network")
netset.BACKUP_DIR = os.path.join(ROOT, "backup")
netset.WAIT = 0

IFACES = [{"ifname": "eth0", "ip": "169.254.56.3", "mask": "255.255.0.0", "status": "disconnected", "type": "lan",
           "use_dhcp": True},
          {"ifname": "eth1", "ip": "192.168.31.157", "mask": "255.255.255.0", "status": "connected", "type": "lan",
           "use_dhcp": False},
          {"ifname": "pppoe", "ip": "", "mask": "", "type": "pppoe", "use_dhcp": True}]
NETWORK = {"gateway": "192.168.31.1", "dns_primary": "192.168.31.1", "gateway_info": {"ifname": "eth1"}}


def answers(api, method, p):
    if (api, method) == ("SYNO.Core.Network.Interface", "list"):
        return ok(IFACES)
    if (api, method) == ("SYNO.Core.Network", "get"):
        return ok(NETWORK)
    return None


class Flaky(FileStationSession):
    """The first `fail` File Station downloads fail like a dropped connection."""
    fail = 0

    def http_raw(self, path, *a, **kw):
        if "SYNO.FileStation.Download" in path and self.fail > 0:
            self.fail -= 1
            raise NasError(f"HTTP to https://192.0.2.10:5001 failed: [Errno 61] Connection refused")
        return super().http_raw(path, *a, **kw)


def net(s, *argv):
    return cli.COMMANDS["net"][0](s, cli.parse_args(["net", *argv]))


s = Flaky(os.path.join(ROOT, "nas"), extra=answers)
NOOP = ("static", "eth1", "192.168.31.157/24", "--gateway", "192.168.31.1", "--dns", "192.168.31.1")
lines, data, rc = net(s, *NOOP)
assert rc == 0 and not data["applied"] and lines[-1] == "Plan only: apply with --yes" and "[same as now" in lines[0]
assert data["commands"] == [f"{netset.SYNONET} --manual eth1 192.168.31.157 255.255.255.0",
                            f"{netset.SYNONET} --set_gateway 192.168.31.1", f"{netset.SYNONET} --set_dns 192.168.31.1"]
assert not s.ran and not os.path.exists(LOG), "a plan sends nothing"
raises(NasError, net, s, "static", "eth1", "10.0.0.5/24", "--gateway", "10.0.0.1", "--dns", "10.0.0.1",
       want="not in eth1's current subnet (192.168.31.0/24)")
raises(NasError, net, s, "static", "eth1", "192.168.31.157/24", "--gateway", "10.0.0.1", "--dns", "1.1.1.1",
       want="gateway 10.0.0.1 is not in 192.168.31.0/24")
raises(NasError, net, s, "static", "eth1", "192.168.31.255/24", "--gateway", "192.168.31.1", "--dns", "1.1.1.1",
       want="broadcast")
raises(NasError, net, s, "static", "eth9", "192.168.31.5/24", "--gateway", "192.168.31.1", "--dns", "1.1.1.1",
       want="not a LAN interface (have: eth0, eth1)")
raises(NasError, net, s, "static", "eth1", "192.168.31.5", "--gateway", "192.168.31.1", "--dns", "1.1.1.1",
       want="with the prefix")
raises(NasError, net, s, "static", "eth1", "192.168.31.5/24", want="usage: nas net static")
forced = net(s, "--force", "static", "eth1", "10.0.0.5/24", "--gateway", "10.0.0.1", "--dns", "10.0.0.1")
assert "WARNING (--force)" in forced[0][2] and not forced[1]["applied"], forced[0]

# the address this computer uses goes away: the plan says what to expect and how to check
s.backend.origin = "https://192.168.31.157:5001"
note = [l for l in net(s, "static", "eth1", "192.168.31.158/24", "--gateway", "192.168.31.1", "--dns", "1.1.1.1")[0]
        if l.startswith("NOTE:")]
assert note and "new address 192.168.31.158" in note[0] and "--lan-origin https://192.168.31.158:5001" in note[0], note
assert any("DHCP can replace" in l for l in net(s, "dhcp", "eth1")[0])
assert not any(l.startswith("NOTE:") for l in net(s, *NOOP)[0]), "re-applying the same address keeps the session"
s.backend.origin = "https://192.0.2.10:5001"

# no staging folder: refused before anything runs
_env.use_config({})
raises(NasError, net, s, "--yes", *NOOP, want="nothing changed")
assert not s.ran
_env.use_config({"deploy": {"stage_dir": "/docker/.nas-cli-deploy"}})

# apply the no-op; the check passes; two failed reads of the result are retried
s.fail = 2
lines, data, rc = net(s, "--yes", *NOOP)
assert rc == 0 and data["applied"] and data["result"] == "ok" and s.fail == 0, (rc, data["result"], data["output"])
assert open(LOG).read().splitlines() == ["--manual eth1 192.168.31.157 255.255.255.0", "--set_gateway 192.168.31.1",
                                         "--set_dns 192.168.31.1"]
backups = os.listdir(netset.BACKUP_DIR)
assert len(backups) == 1 and sorted(os.listdir(os.path.join(netset.BACKUP_DIR, backups[0]))) == ["ifcfg-eth1", "network"]
assert data["now"]["ip"] == "192.168.31.157" and lines[-1].startswith("result: ok; eth1 now static 192.168.31.157")
assert "before: 192.168.31.157/24 default via 192.168.31.1" in data["output"], data["output"]
assert s.tasks == {} and "NET_RESULT" not in "\n".join(lines)

# the gateway does not answer: the script restores the static setup from before; exit 1
os.remove(LOG)
os.environ["FAKE_PING_RC"] = "1"
lines, data, rc = net(s, "--yes", *NOOP)
os.environ.pop("FAKE_PING_RC")
assert rc == 1 and data["result"] == "reverted", data["output"]
assert data["revert_to"] == {"dhcp": False, "ip": "192.168.31.157", "mask": "255.255.255.0", "gateway": "192.168.31.1",
                             "dns": "192.168.31.1"}, data["revert_to"]
assert open(LOG).read().splitlines()[-3:] == ["--manual eth1 192.168.31.157 255.255.255.0", "--set_gateway 192.168.31.1",
                                              "--set_dns 192.168.31.1"]
assert "gateway 192.168.31.1 does not answer ping" in data["output"] and "--dhcp" not in open(LOG).read()

# the default route goes elsewhere: reverted too
os.remove(LOG)
os.environ["FAKE_ROUTE_GW"] = "192.168.31.254"
assert net(s, "--yes", *NOOP)[1]["result"] == "reverted"
os.environ.pop("FAKE_ROUTE_GW")

# dhcp: plan, then apply
os.remove(LOG)
lines, data, rc = net(s, "dhcp", "eth1")
assert not data["applied"] and data["commands"] == [f"{netset.SYNONET} --dhcp eth1"] and not os.path.exists(LOG)
lines, data, rc = net(s, "--yes", "dhcp", "eth1")
# the NAS's check passed, but this fake's API still reports eth1 static: not ok (L2)
assert rc == 1 and data["result"] == "mismatch" and open(LOG).read().splitlines() == ["--dhcp eth1"], data

# no backup, no change
os.remove(LOG)
os.rename(os.path.join(ETC, "network-scripts", "ifcfg-eth1"), os.path.join(ROOT, "ifcfg-eth1.away"))
lines, data, rc = net(s, "--yes", *NOOP)
assert rc == 1 and data["result"] == "backup_failed" and not os.path.exists(LOG), data
os.rename(os.path.join(ROOT, "ifcfg-eth1.away"), os.path.join(ETC, "network-scripts", "ifcfg-eth1"))

# the result never comes back (the NAS moved away): the error says what the NAS does on its own
s.fail = float("inf")
real_time = selfmon.time.time
clock = [real_time()]
selfmon.time.time = lambda: clock.__setitem__(0, clock[0] + 30) or clock[0]  # each poll: 30 s later
try:
    e = raises(NasError, net, s, "--yes", *NOOP, want="restores the previous setup")
finally:
    selfmon.time.time = real_time
s.fail = 0
assert "nas net" in str(e)
lines, data = net(s)  # plain `nas net` still shows the interfaces
assert any(l.strip().startswith("eth1") for l in lines), lines

# --- time -----------------------------------------------------------------------------------------------------
NTP = {"timezone": "Taipei", "enable_ntp": "ntp", "server": "time.google.com", "date_format": "Y-m-d",
       "time_format": "H:i", "now": "Sat Dec 12 12:14:08 2026\n", "timestamp": 1797048848}
sets = []


def ntp(api, method, p):
    if api != "SYNO.Core.Region.NTP":
        return answers(api, method, p)
    if method == "get":
        return ok(dict(NTP))
    if method == "listzone":
        return ok({"zonedata": [{"value": "Taipei"}, {"value": "Pacific"}, {"value": "Amsterdam"}]})
    if method == "set":
        sets.append(p)
        NTP.update(timezone=p["timezone"], server=p["server"], enable_ntp=p["enable_ntp"])
        return ok(None)
    return err(103)


ts = FileStationSession(os.path.join(ROOT, "nas-time"), extra=ntp)
lines, data = cli.COMMANDS["time"][0](ts, cli.parse_args(["time"]))
assert data["timezone"] == "Taipei" and data["ntp"] and data["server"] == "time.google.com", data
assert lines[0] == "Time zone    Taipei" and lines[1] == "NTP          on, server time.google.com", lines
lines, data = cli.COMMANDS["time"][0](ts, cli.parse_args(["time", "set", "--timezone", "Taipei"]))
assert sets == [{"timezone": "Taipei", "enable_ntp": "ntp", "server": "time.google.com", "date_format": "Y-m-d",
                 "time_format": "H:i"}] and lines[0].startswith("unchanged: "), (sets, lines)
lines, data = cli.COMMANDS["time"][0](ts, cli.parse_args(["time", "set", "--ntp", "pool.ntp.org"]))
assert sets[-1]["server"] == "pool.ntp.org" and sets[-1]["timezone"] == "Taipei" and lines[0].startswith("set: ")
raises(NasError, cli.COMMANDS["time"][0], ts, cli.parse_args(["time", "set", "--timezone", "taipe"]),
       want="did you mean Taipei")
raises(NasError, cli.COMMANDS["time"][0], ts, cli.parse_args(["time", "set"]), want="usage: nas time set")
NTP["enable_ntp"] = "manual"  # NTP off: --timezone alone would turn it on, so it is refused
n_sets = len(sets)
raises(NasError, cli.COMMANDS["time"][0], ts, cli.parse_args(["time", "set", "--timezone", "Pacific"]),
       want="pass --ntp SERVER")
assert len(sets) == n_sets
cli.COMMANDS["time"][0](ts, cli.parse_args(["time", "set", "--timezone", "Taipei", "--ntp", "time.google.com"]))
assert sets[-1]["enable_ntp"] == "ntp" and NTP["enable_ntp"] == "ntp"

# --- task -----------------------------------------------------------------------------------------------------
tk = FileStationSession(os.path.join(ROOT, "nas-task"))
tk.tasks[3] = {"name": "gitlab-backup", "script": "B=/volume1/docker/gitlab\n/usr/local/bin/docker exec gitlab x\n",
               "enable": True}
tk.tasks[7] = {"name": "user-task", "script": "\n\necho hi\n", "enable": False, "owner": "ops"}


def task(*argv):
    return tasks.task(tk, cli.parse_args(["task", *argv]))


lines, data = task("list")
rows = {r["name"]: r for r in data["tasks"]}
assert rows["gitlab-backup"]["script_first_line"] == "B=/volume1/docker/gitlab" and rows["gitlab-backup"]["enabled"]
assert rows["user-task"]["script_first_line"] == "echo hi" and rows["user-task"]["owner"] == "ops", rows
script = os.path.join(ROOT, "job.sh")
with open(script, "w") as f:
    f.write("echo nascli-task\n")
lines, data = task("create-root", "nascli-test-task", "--script", script, "--daily", "03:30")
tid = data["id"]
assert tk.tasks[tid]["schedule"] == {"date_type": 0, "week_day": "0,1,2,3,4,5,6", "hour": 3, "minute": 30,
                                     "repeat_hour": 0, "repeat_min": 0, "last_work_hour": 3, "repeat_date": 1001,
                                     "monthly_week": "[]"}, tk.tasks[tid]
assert tk.tasks[tid]["script"] == "echo nascli-task\n" and data["enabled"] and "daily at 03:30" in lines[0]
raises(NasError, task, "create-root", "nascli-test-task", "--script", script, "--daily", "03:30", want="exists (id")
lines, data = task("create-root", "every5", "--script", script, "--every-min", "5", "--disabled")
assert tk.tasks[data["id"]]["schedule"]["repeat_min"] == 5 and not data["enabled"]
raises(NasError, task, "create-root", "x", "--script", script, want="--daily HH:MM or --every-min N")
raises(NasError, task, "create-root", "x", "--script", script, "--daily", "25:00", want="HH:MM")
with open(script, "w") as f:
    f.write("curl -H 'PRIVATE-TOKEN: abcdef' http://x\n")
raises(NasError, task, "create-root", "leaky", "--script", script, "--daily", "01:00", want="line 1: a PRIVATE-TOKEN")
assert raises(SystemExit, cli.parse_args, ["task", "create-root", "x", "--every-min", "7"])
lines, data = task("run", "nascli-test-task")
assert data["started"] and len(tk.ran) == 1 and "nascli-task" in tk.ran[0]
lines, data = task("disable", str(tid))
assert data == {"id": tid, "name": "nascli-test-task", "enabled": False, "was_enabled": True} and not tk.tasks[tid]["enable"]
assert task("enable", "nascli-test-task")[1]["enabled"] and tk.tasks[tid]["enable"]
assert task("enable", "user-task")[1]["enabled"], "a task of another owner is addressed with its real_owner"
raises(InputRequired, task, "delete", "nascli-test-task", want="add --yes")
assert tasks.task(tk, cli.parse_args(["--yes", "task", "delete", "nascli-test-task"]))[1]["deleted"] and tid not in tk.tasks
assert tasks.task(tk, cli.parse_args(["--yes", "task", "delete", "user-task"]))[1]["deleted"] and 7 not in tk.tasks
raises(NasError, task, "run", "nascli", want="no task with id or name 'nascli'")
assert 3 in tk.tasks and tk.tasks[3]["enable"], "the other tasks are untouched"


class Chrome:
    backend_name = "chrome"


raises(NasError, tasks.create_root, Chrome(), cli.parse_args(["task", "create-root", "x", "--script", script,
                                                              "--daily", "01:00"]), want="--backend password")

# the outputs match their schemas
import json  # noqa: E402
from jsonschema_min import validate  # noqa: E402


def check(name, value):
    with open(os.path.join(_env.ROOT, "schemas", name + ".schema.json")) as f:
        schema = json.load(f)
    value = json.loads(json.dumps(value, default=str))
    assert not validate(value, schema, schema), (name, validate(value, schema, schema)[:5])


check("net-change", net(s, *NOOP)[1])
check("net-change", net(s, "--yes", "dhcp", "eth1")[1])
check("time", cli.COMMANDS["time"][0](ts, cli.parse_args(["time"]))[1])
check("time", cli.COMMANDS["time"][0](ts, cli.parse_args(["time", "set", "--timezone", "Pacific"]))[1])
check("task-list", task("list")[1])
print(f"system checks ok (python {sys.version.split()[0]})")
