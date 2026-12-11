"""Offline checks of the storage views against the load_info DSM returned on a DS920+ with crashed and degraded
pools (fakenas.LOAD_INFO_FIELD): `health` and `volume list` with null fields."""
import copy
import sys
import types

import _env

from nas import cli, commands, manage
from fakenas import LOAD_INFO_FIELD

_env.use_config({})


class Storage:
    """A session that answers load_info with `info` and everything else with `extra` or code 102."""

    def __init__(self, info, extra=None):
        self.info, self.extra, self.sent = copy.deepcopy(info), dict(extra or {}), []

    def call(self, api, method, params=None, version=None, timeout=None):
        self.sent.append((api, method, params, version))
        if (api, method) == ("SYNO.Storage.CGI.Storage", "load_info"):
            return {"ok": True, "data": self.info}
        if (api, method) in self.extra:
            return self.extra[(api, method)]
        return {"ok": False, "error": {"code": 102}}

    def call_many(self, calls):
        return [self.call(c["api"], c["method"], c.get("params"), c.get("version")) for c in calls]


# 1. health: no TypeError on null fields; crashed and degraded pools/volumes are FAIL lines
lines, data = commands.health(Storage(LOAD_INFO_FIELD), cli.parse_args(["health"]))
text = "\n".join(lines)
vol2 = next(line for line in lines if line.strip().startswith("volume_2"))
assert "crashed" in vol2 and "FAIL" in vol2 and " - " in vol2, vol2  # fs_type null printed as "-"
vol1 = next(line for line in lines if line.strip().startswith("volume_1"))
assert "FAIL" in vol1 and "degraded" in vol1, vol1
assert next(line for line in lines if line.strip().startswith("reuse_3")).split()[2] == "-"  # no device_type
assert "nas storage" in text and text.count("FAIL") >= 5, text
assert {(p["kind"], p["id"], p["level"]) for p in data["problems"]} == {
    ("pool", "reuse_1", "fail"), ("pool", "reuse_2", "fail"), ("pool", "reuse_3", "fail"),
    ("volume", "volume_1", "fail"), ("volume", "volume_2", "fail")}, data["problems"]
assert "WD-SECRET" not in text and "WD-SECRET" not in str(data)
# every field DSM can leave null, all at once
bare = {"disks": [{"id": None}], "storagePools": [{"id": "reuse_9"}], "volumes": [{"id": "volume_9", "status": "x"}]}
lines, data = commands.health(Storage(bare, {("SYNO.Core.System.Utilization", "get"): {"ok": True, "data": {
    "cpu": {}, "memory": {"total_real": None, "avail_real": None}}}}), cli.parse_args(["health"]))
assert data["problems"] == [{"level": "warn", "kind": "volume", "id": "volume_9", "status": "x", "message": "status x"}]
assert data["memory"]["total_mb"] == 0 and any(line.startswith("Storage      WARN") for line in lines), lines
# all normal: no problems, no Storage line
ok = copy.deepcopy(LOAD_INFO_FIELD)
for x in ok["storagePools"] + ok["volumes"]:
    x["status"] = "normal"
lines, data = commands.health(Storage(ok), cli.parse_args(["health"]))
assert data["problems"] == [] and not any("FAIL" in line or line.startswith("Storage") for line in lines), lines

# 2. volume list: a crashed volume has no vol_path / atime_opt; no capacity call is sent for it
s = Storage(LOAD_INFO_FIELD, {("SYNO.Core.Storage.Volume", "conf_get"): {"ok": True, "data": {"capacity_warn_percent": 80}}})
lines, data = manage.volume(s, types.SimpleNamespace(action="list"))
assert lines[1].split()[:4] == ["volume_2", "-", "crashed", "-"] and lines[1].endswith("capacity warning -"), lines
assert lines[0].endswith("capacity warning 80%"), lines
assert [p for a, m, p, v in s.sent if m == "conf_get"] == [{"volume_path": "/volume1"}], s.sent

# 3. the other tables with null fields
nulls = Storage({}, {
    ("SYNO.Core.Network.Interface", "list"): {"ok": True, "data": [{"ifname": None, "type": None, "status": None}]},
    ("SYNO.Core.Package", "list"): {"ok": True, "data": {"packages": [{"id": None, "version": None}]}},
    ("SYNO.Docker.Container", "list"): {"ok": True, "data": {"containers": [{"name": None, "status": None}]}},
    ("SYNO.Core.User", "list"): {"ok": True, "data": {"users": [{"name": None, "expired": None}]}},
})
assert commands.net(nulls, cli.parse_args(["net"]))[0][1].split()[:3] == ["-", "-", "-"]
inv = commands.inventory(nulls, cli.parse_args(["inventory"]))[0]
assert any(line.split()[:2] == ["-", "-"] for line in inv), inv
pk = manage.pkg(Storage({}, {("SYNO.Core.Package", "list"): {"ok": True, "data": {"packages": [
    {"id": "X", "version": None, "additional": {}}]}}}), types.SimpleNamespace(action="list", pkg_id=None))[0]
assert pk[1].split()[:3] == ["X", "-", "-"], pk

print(f"storage checks ok (python {sys.version.split()[0]})")
