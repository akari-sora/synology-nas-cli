"""Offline checks of the storage views against the load_info DSM returned on a DS920+ with crashed and degraded
pools (fakenas.LOAD_INFO_FIELD): `health` and `volume list` with null fields, `storage` (RAID members, missing
slots, pools holding single members of different arrays), `beep` and the beep line of `health`."""
import copy
import sys
import types

import _env

from nas import cli, commands, manage, storage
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
lines, data, rc = commands.health(Storage(LOAD_INFO_FIELD), cli.parse_args(["health"]))
text = "\n".join(lines)
vol2 = next(line for line in lines if line.strip().startswith("volume_2"))
assert "crashed" in vol2 and "FAIL" in vol2 and " - " in vol2, vol2  # fs_type null printed as "-"
vol1 = next(line for line in lines if line.strip().startswith("volume_1"))
assert "FAIL" in vol1 and "degraded" in vol1, vol1
assert next(line for line in lines if line.strip().startswith("reuse_3")).split()[2] == "-"  # no device_type
assert "nas storage" in text and text.count("FAIL") >= 5 and rc == 1, text
assert {(p["kind"], p["id"], p["level"]) for p in data["problems"]} == {
    ("pool", "reuse_1", "fail"), ("pool", "reuse_2", "fail"), ("pool", "reuse_3", "fail"),
    ("volume", "volume_1", "fail"), ("volume", "volume_2", "fail")}, data["problems"]
assert "WD-SECRET" not in text and "WD-SECRET" not in str(data)
# every field DSM can leave null, all at once
bare = {"disks": [{"id": None}], "storagePools": [{"id": "reuse_9"}], "volumes": [{"id": "volume_9", "status": "x"}]}
lines, data, rc = commands.health(Storage(bare, {("SYNO.Core.System.Utilization", "get"): {"ok": True, "data": {
    "cpu": {}, "memory": {"total_real": None, "avail_real": None}}}}), cli.parse_args(["health"]))
assert data["problems"] == [{"level": "warn", "kind": "volume", "id": "volume_9", "status": "x", "message": "status x"}]
assert data["memory"]["total_mb"] == 0 and any(line.startswith("Storage      WARN") for line in lines), lines
assert data["memory"]["avail_mb"] == 0 and data["memory"]["swap_used_mb"] == 0, data["memory"]
assert rc == 0, "WARN only: exit 0"
# memory: avail_real is MemFree; page cache and buffers count as available (DS920+ with GitLab, 2026-12-11)
util = {"cpu": {}, "memory": {"avail_real": 479532, "avail_swap": 3684964, "buffer": 7956, "cached": 570088,
                              "memory_size": 4194304, "real_usage": 72, "swap_usage": 16, "total_real": 3856556,
                              "total_swap": 4411308}}
lines, data, rc = commands.health(Storage(bare, {("SYNO.Core.System.Utilization", "get"): {"ok": True, "data": util}}),
                                  cli.parse_args(["health"]))
assert data["memory"] == {"total_mb": 3766, "installed_mb": 4096, "avail_mb": 1031, "free_mb": 468, "cached_mb": 563,
                          "used_pct": 72, "swap_total_mb": 4307, "swap_used_mb": 709, "swap_used_pct": 16}, data["memory"]
assert "Memory       72% used, 1031 / 3766 MB available (468 free + 563 cache), swap 709 / 4307 MB (16%)" in lines, lines
# all normal: no problems, no Storage line
ok = copy.deepcopy(LOAD_INFO_FIELD)
for x in ok["storagePools"] + ok["volumes"]:
    x["status"] = "normal"
lines, data, rc = commands.health(Storage(ok), cli.parse_args(["health"]))
assert data["problems"] == [] and not any("FAIL" in line or line.startswith("Storage") for line in lines), lines
assert rc == 0
ok_beeping = Storage(ok, {("SYNO.Core.Hardware.BeepControl", "get"): {"ok": True, "data": {
    "beep_reason": "reason_volume_or_cache_crash"}}})
assert commands.health(ok_beeping, cli.parse_args(["health"]))[2] == 1, "beeping for a crash: exit 1"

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

# 4. storage: members present vs designed per array, missing slots, the different-arrays pattern
lines, data, rc = storage.storage(Storage(LOAD_INFO_FIELD), cli.parse_args(["storage"]))
text = "\n".join(lines)
pools = {p["id"]: p for p in data["pools"]}
assert {k: p["verdict"] for k, p in pools.items()} == {"reuse_1": "degraded", "reuse_2": "incomplete",
                                                       "reuse_3": "incomplete"}, pools
a1 = pools["reuse_1"]["arrays"][0]
assert (a1["designed"], a1["present"], a1["working"], a1["missing_slots"], a1["readable"]) == (3, 2, 2, [2], True), a1
assert [m["disk"] for m in a1["members"]] == ["sata4", "sata2"] and a1["members"][0]["name"] == "Drive 3"
assert "2 of 3 members" in a1["summary"] and "slot 2 missing" in a1["summary"] and "readable" in a1["summary"]
a2 = pools["reuse_2"]["arrays"][0]
assert (a2["present"], a2["missing_slots"], a2["readable"]) == (1, [0, 1], False) and "needs 2 of 3" in a2["summary"]
assert pools["reuse_1"]["lvm"] is True and pools["reuse_3"]["lvm"] is False and pools["reuse_3"]["space_path"] == "/dev/md4"
assert pools["reuse_1"]["reused"] and pools["reuse_1"]["volumes"] == ["volume_1"] and pools["reuse_3"]["volumes"] == []
codes = [(f["code"], f["ids"]) for f in data["findings"]]
assert codes == [("pool_fragments", ["reuse_2", "reuse_3"]), ("pool_degraded", ["reuse_1"]),
                 ("volume_status", ["volume_1"]), ("volume_status", ["volume_2"])], codes
frag = data["findings"][0]["message"]
assert "single member of a different 3-disk array" in frag and "sata1 (Drive 1)" in frag and "sata3 (Drive 4)" in frag
assert rc == 1 and "sata4 (Drive 3)" in text and "no LVM (/dev/md4)" in text and "WD-SECRET" not in text + str(data)
# sizes: TB with two decimals in the text, bytes in JSON; volumes also free (total - used); absent sizes are null
v1 = data["volumes"][0]
assert (v1["used"], v1["total"], v1["free"]) == ("6.00 TB", "7.99 TB", "1.99 TB"), v1
assert (v1["used_bytes"], v1["total_bytes"], v1["free_bytes"]) == (6000000000000, 7991698259968, 1991698259968), v1
assert (data["volumes"][1]["free_bytes"], pools["reuse_1"]["total_bytes"], pools["reuse_1"]["used_bytes"]) == (
    0, 7991698259968, 7000000000000)
assert (pools["reuse_3"]["total_bytes"], pools["reuse_3"]["total"]) == (None, "?")
vline = next(line for line in lines if line.strip().startswith("volume_1"))
assert vline.endswith("used 6.00 TB of 7.99 TB, free 1.99 TB"), vline
pline = next(line for line in lines if line.strip().startswith("reuse_1"))
assert "used 7.00 TB of 7.99 TB" in pline, pline
assert data["disks"][3] == {"id": "sata4", "name": "Drive 3", "model": "WD40EFRX-68N32N0", "status": "normal",
                            "smart": "normal", "temp_c": 36, "size": "4.00 TB", "pool": "reuse_1", "bad_sectors": 0}
# one crashed pool alone is incomplete, not "different arrays"
one = copy.deepcopy(LOAD_INFO_FIELD)
one["storagePools"] = one["storagePools"][:2]
one["disks"][2]["used_by"] = ""
data = storage.analyze(one)
assert [(f["code"], f["ids"]) for f in data["findings"]][:2] == [("pool_degraded", ["reuse_1"]),
                                                                  ("pool_incomplete", ["reuse_2"])], data["findings"]
assert ("disk_unused", ["sata3"]) in [(f["code"], f["ids"]) for f in data["findings"]]
# a lone member of a 2-disk mirror is readable: degraded, never "different arrays"
mirror = copy.deepcopy(LOAD_INFO_FIELD)
for p, d in zip(mirror["storagePools"], ("sata1", "sata2", "sata3")):
    p.update(device_type="raid_1", status="degrade", raids=[{"designedDiskCount": 2, "hasParity": False,
                                                              "devices": [{"id": d, "slot": 0, "status": "normal"}]}])
data = storage.analyze(mirror)
assert {p["verdict"] for p in data["pools"]} == {"degraded"} and "pool_fragments" not in str(data["findings"])
assert "with no redundancy left" in data["pools"][0]["arrays"][0]["summary"]
# RAID 6 missing one: readable with one failure to spare; unknown type without parity: unknown
r6 = storage._array({"designedDiskCount": 4, "devices": [{"id": f"sata{i}", "slot": i - 1, "status": "normal"}
                                                          for i in (1, 2, 3)]}, "raid_6", {})
assert r6["verdict"] == "degraded" and "1 more failure lose" in r6["summary"], r6
assert storage._array({"designedDiskCount": 2, "devices": [{"id": "sata1", "slot": 0}]}, "mystery", {})["verdict"] == "unknown"
# healthy: no findings, exit 0
ok = copy.deepcopy(LOAD_INFO_FIELD)
ok["storagePools"] = [dict(ok["storagePools"][0], status="normal", raids=[
    {"designedDiskCount": 2, "normalDevCount": 2, "hasParity": True,
     "devices": [{"id": "sata2", "slot": 0, "status": "normal"}, {"id": "sata4", "slot": 1, "status": "normal"}]}])]
ok["volumes"] = [dict(ok["volumes"][0], status="normal")]
ok["disks"] = [d for d in ok["disks"] if d["id"] in ("sata2", "sata4")]
lines, data, rc = storage.storage(Storage(ok), cli.parse_args(["storage"]))
assert rc == 0 and data["findings"] == [] and lines[-1] == "Findings     none" and "2 of 2 members" in lines[2], lines
# --json data passes through unchanged: no DSM write, one read
s = Storage(LOAD_INFO_FIELD)
storage.storage(s, cli.parse_args(["storage"]))
assert [(a, m) for a, m, _, _ in s.sent] == [("SYNO.Storage.CGI.Storage", "load_info")]

# 5. beep: reason codes in plain text; a crash is FAIL and points at `nas storage`; `beep off` sends stop_beep v1
from nas.commands import beep_state, is_read_method  # noqa: E402

BEEPING = {"beep_reason": "reason_volume_or_cache_crash", "fan_fail": True, "volume_or_cache_crash": True,
           "poweron_beep": True, "poweroff_beep": False, "support_fan_fail": True, "support_poweron_beep": True}
QUIET = {k: v for k, v in BEEPING.items() if k != "beep_reason"}
b = beep_state(BEEPING)
assert (b["beeping"], b["level"], b["storage"], b["text"]) == (True, "fail", True, "a volume or SSD cache crashed"), b
assert b["alarms_on"] == ["fan_fail", "poweron_beep", "volume_or_cache_crash"], b
assert beep_state(QUIET) == {"beeping": False, "reason": None, "text": None, "level": "ok", "storage": False,
                             "alarms_on": ["fan_fail", "poweron_beep", "volume_or_cache_crash"]}
assert beep_state({"beep_reason": "reason_fan_fail"})["level"] == "warn"
assert beep_state({"beep_reason": "reason_reset_btn"})["text"] == "the RESET button was pressed"
assert beep_state({"beep_reason": "reason_redundant_power_fail"})["text"] == "redundant power fail"  # unknown: generic
assert beep_state({"beep_reason": "reason_volume_crash"})["storage"] and beep_state(None)["level"] == "ok"
BEEP = "SYNO.Core.Hardware.BeepControl"


class Beeper(Storage):
    def __init__(self, state):
        super().__init__(LOAD_INFO_FIELD)
        self.state = dict(state)

    def call(self, api, method, params=None, version=None, timeout=None):
        if (api, method) == (BEEP, "get"):
            self.sent.append((api, method, params, version))
            return {"ok": True, "data": dict(self.state)}
        if (api, method) == (BEEP, "stop_beep"):
            self.sent.append((api, method, params, version))
            self.state.pop("beep_reason", None)
            return {"ok": True, "data": None}
        return super().call(api, method, params, version, timeout)


lines, data, rc = commands.health(Beeper(BEEPING), cli.parse_args(["health"]))
beep_line = next(line for line in lines if line.startswith("Beep"))
assert "FAIL beeping: a volume or SSD cache crashed" in beep_line and "nas storage" in beep_line, beep_line
assert data["beep"]["reason"] == "reason_volume_or_cache_crash"
lines, data, rc = commands.health(Storage(LOAD_INFO_FIELD), cli.parse_args(["health"]))  # no BeepControl on this DSM
assert data["beep"] is None and any(line.startswith("Beep         (unavailable") for line in lines)
nas_b = Beeper(BEEPING)
lines, data = manage.beep(nas_b, cli.parse_args(["beep"]))
assert data["beeping"] and "nas beep off" in lines[0] and lines[1].startswith("Alarms on    fan_fail")
assert [(m, p, v) for a, m, p, v in nas_b.sent] == [("get", None, 1)], "status only reads"
lines, data = manage.beep(nas_b, cli.parse_args(["beep", "off"]))
assert [(m, p, v) for a, m, p, v in nas_b.sent][1:] == [("get", None, 1), ("stop_beep", None, 1), ("get", None, 1)]
assert data["stopped"] and data["before"]["beeping"] and not data["beeping"], data
assert "volume or SSD cache crashed" in lines[0] and "Alarm settings unchanged" in lines[0] and "nas storage" in lines[-1]
assert nas_b.state["volume_or_cache_crash"] is True, "alarm settings untouched"
assert not is_read_method("stop_beep"), "api / api_read keep refusing it; only `nas beep off` sends it"
lines, data = manage.beep(Beeper(QUIET), cli.parse_args(["beep", "off"]))
assert "no beep reason was reported" in lines[0] and len(lines) == 1, lines

# a new pool after creation: background_optimizing is WARN with the reason, never FAIL
busy = commands._space_problem("pool", {"id": "reuse_1", "status": "background_optimizing"})
assert busy["level"] == "warn" and "no action needed" in busy["message"], busy
assert commands._space_problem("volume", {"id": "volume_1", "status": "crashed"})["level"] == "fail"
assert commands._space_problem("volume", {"id": "volume_1", "status": "normal"}) is None

print(f"storage checks ok (python {sys.version.split()[0]})")
