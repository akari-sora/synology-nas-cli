"""A fake DSM for offline tests: a vulnerable DSM 7.1 box whose writes change its state (see FakeNas.st)."""
import copy
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
import types
import urllib.parse

from nas import incident

incident.time.sleep = lambda s: None  # no waiting on the fake NAS
incident.client_address = lambda origin: ("192.0.2.50", "192.0.2.10")  # LAN client, LAN origin
incident.fresh_login_error = lambda s: None
incident.get_proxies = lambda: {}

def ok(data):
    return {"ok": True, "data": data}


def err(code):
    return {"ok": False, "error": {"code": code}}


class FakeNas:
    """A vulnerable DSM 7.1 box with a public PPPoE address. Writes change `self.st`."""

    def __init__(self):
        self.st = {
            "fw_on": False,
            "profile": {"name": "default", "global": {"policy": "none", "rules": []},
                        "eth0": {"policy": "allow", "rules": []},
                        "pppoe": {"policy": "allow", "rules": [{"enable": True, "policy": "allow", "source_ip": "all",
                                                                "source_ip_group": "all", "ports": "5001"}]}},
            "qc": True, "qc_upnp": True, "ab": False, "ab_allow": set(), "smb_min": 0, "admin": "normal",
            "php": "running", "worm": {"photos": True, "docs": False},
            "sched": {"photos": (True, 5), "docs": (False, -1), "media": (False, 9)},
            "pf": [{"enable": True, "rule_id": 1, "ds_port": 5001, "router_port": 5001, "router_protocol": "tcp",
                    "serviceid": {"id": "dsm"}, "service_name": "DSM", "force": False}],
            "retention_set": {},
        }
        self.sent = []

    def handle(self, api, method, p):
        st = self.st
        log = (st.get("own_signin", [{"time": "2026/10/30 11:59:00",
                                      "descr": "User [ops] from [192.0.2.50] signed in to [DSM] successfully via [password]"}]) +
               [{"time": f"2026/10/30 11:{m:02d}:00", "descr": f"User [admin] from [203.0.113.{m}] failed to sign in"}
                for m in range(24, -1, -1)] +
               [{"time": "2026/10/29 23:51:00", "descr": "User [ops] from [1.2.3.4] signed in to [DSM] successfully via [password]"},
                {"time": "2026/10/29 22:00:00", "descr": "User [ops] from [192.0.2.50] signed in to [DSM] successfully via [password]"}])
        R = {
            ("SYNO.Core.System", "info"): ok({"firmware_ver": "DSM 7.1.1-42962 Update 9", "time": "2026-10-30 12:00:00"}),
            ("SYNO.Core.Package", "list"): ok({"packages": [
                {"id": "PHP7.4", "version": "7.4.33-0120", "additional": {"status": st["php"]}},
                {"id": "Calendar", "version": "3.0.4-21435", "additional": {"status": "running"}}]
                + st.get("extra_pkgs", [])}),
            ("SYNO.Core.Upgrade.Setting", "get"): ok({"autoupdate_type": st.get("autoupd", "notify"),
                                                      "smart_nano_enabled": True}),
            ("SYNO.Core.Security.Firewall", "get"): ok({"enable_firewall": st["fw_on"], "profile_name": "default"}),
            ("SYNO.Core.Security.Firewall.Profile", "get"): ok(copy.deepcopy(st["profile"])),
            ("SYNO.Core.Security.Firewall.Adapter", "list"): ok({"adapter_names": ["eth0", "global", "pppoe"]}),
            ("SYNO.Core.Network.PPPoE", "list"): ok([{"status": "connected", "ip": "203.0.113.7", "ipv6": []}]),
            ("SYNO.Core.Network.Interface", "list"): ok([{"ifname": "eth0", "ip": "192.0.2.10", "type": "lan"},
                                                         {"ifname": "pppoe", "ip": "203.0.113.7", "type": "pppoe"}]),
            ("SYNO.Core.Desktop.Initdata", "get"): ok({"Session": {"user": "ops", "is_admin": True}}),
            ("SYNO.Core.Group.Member", "list"): st.get("admins_resp", ok({"users": [{"name": "admin"}, {"name": "ops"}],
                                                                           "total": 2})),
            ("SYNO.Core.QuickConnect", "get"): ok({"enabled": st["qc"], "server_alias": "example"}),
            ("SYNO.Core.QuickConnect.Upnp", "get"): ok({"enabled": st["qc_upnp"]}),
            ("SYNO.Core.Security.AutoBlock", "get"): ok(dict({"attempts": 10, "within_mins": 5, "expire_day": 0},
                                                             **st.get("ab_cfg", {}), enable=st["ab"])),
            ("SYNO.Core.SmartBlock", "get"): ok(dict(st.setdefault("smart", {
                "enabled": False, "trust_try": 10, "trust_minute": 1, "trust_lock": 30, "untrust_try": 5,
                "untrust_minute": 1, "untrust_lock": 30}))),
            ("SYNO.Core.Security.DSM.Proxy", "get"): ok({"proxylist": list(st.setdefault("proxies", []))}),
            ("SYNO.Core.Security.AutoBlock.Rules", "list"): (
                ok({"ip_info": [{"ip": ip} for ip in sorted(st["ab_allow"])], "total": len(st["ab_allow"])})
                if p.get("type") == "allow" and not st.get("ab_list_broken") else err(103)),
            ("SYNO.Core.Security.AutoBlock.Rules", "get"): ok({"ip": p.get("ip"), "type": "allow" if isinstance(p.get("ip"), str) and "/" not in p["ip"] and p["ip"] in st["ab_allow"] else "none"}),
            ("SYNO.Core.FileServ.SMB", "get"): ok({"enable_samba": True, "smb_min_protocol": st["smb_min"], "smb_max_protocol": 3}),
            ("SYNO.Core.User", "list"): ok({"users": [{"name": "admin", "expired": st["admin"]}, {"name": "ops", "expired": "normal"}]}),
            ("SYNO.Core.User", "get"): ok({"users": [{"name": "admin", "expired": st["admin"]}]}),
            ("SYNO.Core.PortForwarding.Rules", "load"): ok({"rules": copy.deepcopy(st["pf"])}),
            ("SYNO.Core.Web.DSM", "get"): ok({"http_port": 5000, "https_port": 5001}),
            ("SYNO.Core.SyslogClient.Log", "list"): ok({"items": log if p.get("start") in (0, "0") else [], "total": len(log)}),
            ("SYNO.FileStation.List", "list_share"): ok({"shares": [{"name": n, "path": "/" + n} for n in ("photos", "docs", "media")]}),
            ("SYNO.DisasterRecovery.Retention", "info"): ok({"adv_features": ["lun_uuid_name", "trigger_by_time", "space_reclaim"]}),
            ("SYNO.DisasterRecovery.Retention", "get_worm_lock"): ok({"worm_lock_enable": st["worm"].get(p.get("name")), "worm_lock_day": 7}),
            ("SYNO.DisasterRecovery.Retention", "get"): ok({"name": p.get("name"), "policyType": 0, "retainDay": 7, "hourly": 24, "schedule": None, "tid": -1}),
        }
        if (api, method) == ("SYNO.Core.Share.Snapshot", "get_schedule"):
            on, tid = st["sched"][p["name"]]
            return ok({"enable_snapshot_schedule": on, "task_id": tid, "schedule": {
                "date": "2026/10/30", "date_type": 0, "week_name": "0,1,2,3,4,5,6", "hour": 2, "min": 0, "repeat": 0,
                "repeat_hour": 0, "repeat_min": 0, "last_work_hour": 2, "monthly_week": [], "next_trigger_time": "x",
                "repeat_hour_store_config": None}})
        if (api, method) == ("SYNO.Core.Share.Snapshot", "list"):
            snaps = [{"time": "GMT+01-2026.10.30-03.30.01", "schedule_snapshot": True}] if p["name"] == "photos" else []
            return ok({"snapshots": snaps})
        if (api, method) in R:
            return R[(api, method)]
        # writes
        if (api, method) == ("SYNO.Core.Security.Firewall.Profile", "set"):
            st["profile"] = copy.deepcopy(p["profile"])
            return ok(None)
        if (api, method) == ("SYNO.Core.Security.Firewall.Profile.Apply", "start"):
            st["fw_on"] = True
            return ok({"task_id": "@fw1"})
        if (api, method) == ("SYNO.Core.Security.Firewall.Profile.Apply", "status"):
            return ok({"finish": True, "success": True})
        if (api, method) == ("SYNO.Core.Security.Firewall.Profile.Apply", "stop"):
            return ok(None)
        if (api, method) == ("SYNO.Core.QuickConnect", "set"):
            st["qc"] = p["enabled"]
            return ok(None)
        if (api, method) == ("SYNO.Core.QuickConnect.Upnp", "set"):
            st["qc_upnp"] = p["enabled"]
            return ok(None)
        if (api, method) == ("SYNO.Core.Security.AutoBlock", "set"):
            st["ab"] = p["enable"]
            st["ab_cfg"] = {k: p[k] for k in ("attempts", "within_mins", "expire_day") if k in p}
            return ok(None)
        if (api, method) == ("SYNO.Core.SmartBlock", "set"):
            st["smart"] = dict(p)
            return ok(None)
        if (api, method) == ("SYNO.Core.Security.DSM.Proxy", "set"):
            st["proxies"] = list(p["proxylist"])
            return ok(None)
        if (api, method) == ("SYNO.Core.Security.AutoBlock.Rules", "create"):
            st["ab_allow"] |= set(p["ip"])
            return ok(None)
        if (api, method) == ("SYNO.Core.FileServ.SMB", "set"):
            st["smb_min"] = p["smb_min_protocol"]
            return ok(None)
        if (api, method) == ("SYNO.Core.User", "set"):
            return err(105)  # what DSM answers from a password session, even after PasswordConfirm
        if (api, method) == ("SYNO.Core.User.PasswordConfirm", "auth"):
            return ok({"SynoConfirmPWToken": "t"})
        if (api, method) == ("SYNO.Core.TaskScheduler", "list"):
            return ok({"tasks": [{"id": i, "name": t["name"]} for i, t in st.setdefault("tasks", {}).items()]})
        if (api, method) == ("SYNO.Core.TaskScheduler.Root", "create"):
            tid = len(st.setdefault("tasks", {})) + 100
            st["tasks"][tid] = {"name": p["name"], "script": json.loads(p["extra"])["script"]}
            return ok({"id": tid})
        if (api, method) == ("SYNO.Core.TaskScheduler", "run"):
            script = st["tasks"][p["tasks"][0]["id"]]["script"]
            if "api=SYNO.Core.User method=set" in script and """name='"admin"'""" in script:
                st["admin"] = "now"  # synowebapi as root
            return ok(None)
        if (api, method) == ("SYNO.Core.TaskScheduler", "delete"):
            del st["tasks"][p["tasks"][0]["id"]]
            return ok(None)
        if (api, method) == ("SYNO.Core.Package.Control", "stop"):
            st["php"] = "stop"
            return ok(None)
        if (api, method) == ("SYNO.DisasterRecovery.Retention", "set_worm_lock"):
            st["worm"][p["name"]] = p["worm_lock_enable"]
            return ok(None)
        if (api, method) == ("SYNO.DisasterRecovery.Retention", "set"):
            st["retention_set"][p["name"]] = p
            return ok(None)
        if (api, method) == ("SYNO.Core.Share.Snapshot", "set_schedule"):
            st["sched"][p["name"]] = (p["enable_snapshot_schedule"], p["task_id"] if p["task_id"] != -1 else 99)
            return ok(None)
        if (api, method) == ("SYNO.Core.PortForwarding.Rules", "save"):
            st["pf"] = copy.deepcopy(p["rules"])
            return ok({"task_id": "PF1"})
        if (api, method) == ("SYNO.Core.PortForwarding.Rules", "save_status"):
            return ok({"status": "success"})
        return err(102)


class FakeSession:
    def __init__(self, nas, backend_name="password"):
        self.nas, self.backend_name = nas, backend_name
        self.backend = types.SimpleNamespace(origin="https://192.0.2.10:5001", account="ops",
                                             confirm_password=lambda: "t")

    def call(self, api, method, params=None, version=None, timeout=None):
        self.nas.sent.append((api, method))
        return self.nas.handle(api, method, params or {})

    def call_many(self, calls):
        return [self.call(c["api"], c["method"], c.get("params"), c.get("version")) for c in calls]


def args(**kw):
    a = dict(action=None, probe=False, scan=False, probe_timeout=1, scan_timeout=10, log_limit=1000, hours=24,
             failed_threshold=20, dry_run=False, yes=False, only=None, skip=None, share=None, upgrade=False,
             rotate_password=False, ransom_scan=False, deep=False)
    a.update(kw)
    return types.SimpleNamespace(**a)


def status(items):
    return {i["id"]: i["status"] for i in items}


# SYNO.Storage.CGI.Storage load_info of a DS920+ after a DSM reinstall with disks from different old arrays
# (2026-12-11): reuse_1 is a 3-disk array with one member missing (degraded, readable); reuse_2 and reuse_3
# each hold a single member of a different 3-disk array (crashed). volume_2 is the record DSM returned as it was;
# volume_1 keeps the reported fields (status degrade, fs_type ext4, deploy_path null), the rest is filled in.
def _disk(sata, drive, pool, temp, model="WD40EFRX-68N32N0 "):
    return {"id": sata, "name": f"Drive {drive}", "longName": f"Drive {drive}", "model": model, "status": "normal",
            "smart_status": "normal", "temp": temp, "size_total": "4000787030016", "used_by": pool, "unc": 0,
            "serial": "WD-SECRET", "device": f"/dev/{sata}"}


def _raid(path, designed, members, has_parity=True):
    return {"designedDiskCount": designed, "devices": [{"id": d, "slot": slot, "status": "normal"} for d, slot in members],
            "normalDevCount": len(members), "raidPath": path, "raidStatus": 2 if len(members) < designed else 1,
            "raidCrashedReason": 0, "hasParity": has_parity}


LOAD_INFO_FIELD = {
    "disks": [_disk("sata1", 1, "reuse_2", 33), _disk("sata2", 2, "reuse_1", 35),
              _disk("sata3", 4, "reuse_3", 34), _disk("sata4", 3, "reuse_1", 36)],
    "storagePools": [
        {"id": "reuse_1", "pool_path": "reuse_1", "status": "degrade", "summary_status": "degrade",
         "device_type": "shr_with_1_disk_protect", "raids": [_raid("/dev/md3", 3, [("sata4", 0), ("sata2", 1)])],
         "repair_action": "degrade", "pool_child": [{"id": "volume_1"}], "can_do": {"repair": True, "delete": True},
         "space_path": "/dev/vg1", "uuid": "aaaa-1111", "size": {"used": "7000000000000", "total": "7991698259968"}},
        {"id": "reuse_2", "pool_path": "reuse_2", "status": "crashed", "summary_status": "crashed",
         "device_type": "shr_with_1_disk_protect", "raids": [_raid("/dev/md2", 3, [("sata1", 2)])],
         "repair_action": "rebuild", "pool_child": [{"id": "volume_2"}], "can_do": {"delete": True},
         "space_path": "/dev/vg2", "uuid": "bbbb-2222", "size": {"used": "0", "total": "0"}},
        {"id": "reuse_3", "pool_path": "reuse_3", "status": "crashed", "summary_status": "crashed",
         "raids": [_raid("/dev/md4", 3, [("sata3", 1)])], "repair_action": "rebuild", "pool_child": [],
         "can_do": {"delete": True}, "space_path": "/dev/md4", "uuid": "cccc-3333", "size": {}},
    ],
    "volumes": [
        {"id": "volume_1", "status": "degrade", "fs_type": "ext4", "size": {"total": "7991698259968",
                                                                            "used": "6000000000000"},
         "pool_path": "reuse_1", "vol_path": "/volume1", "atime_opt": "relatime", "summary_status": "degrade",
         "is_writable": True, "readonly": False, "desc": "", "deploy_path": None},
        {"id": "volume_2", "status": "crashed", "fs_type": None,
         "size": {"free_inode": "0", "total": "0", "total_device": "7991698259968", "total_inode": "0", "used": "0"},
         "pool_path": "reuse_2", "summary_status": "crashed", "is_writable": False, "readonly": None, "desc": "",
         "deploy_path": "volume_2"},
    ],
}


class FileStationSession:
    """A password-backend session whose File Station is a local folder: share NAME is ROOT/NAME (also its
    real_path). Handles SYNO.API.Info query (self.apis), List (list_share with perm.share_right and volume_status,
    list, getinfo), CreateFolder, Delete (start/status), MD5 (start/status/stop: the MD5 of the local file, after
    one unfinished poll and while `md5_busy(fs_path)` is not true; each task stays in md5_tasks with its `started`
    and `finished` times or `stopped`; md5_peak is the most tasks running at once), Core.Share (list/get/create),
    upload() (overwrite true / false = skip / absent = 1805; on_chunk sees each block), backend.download_to(),
    http_raw() File Station downloads, and root Task Scheduler tasks, whose scripts run here with /bin/sh (python3
    replaced by this interpreter) when the task is run.
    `extra(api, method, p)` answers anything else (None: code 102). `on_upload(real_path)` runs after each upload;
    `before_upload(fields, path)` runs first and may raise or return an answer instead of uploading."""

    backend_name = "password"

    def __init__(self, root, shares=("docker",), extra=None, account=None):
        import getpass
        import itertools
        import threading
        self.root, self.extra, self.on_upload, self.before_upload = root, extra, None, None
        self.before_download = None
        self.sent, self.tasks, self.ran, self.deleted = [], {}, [], []
        self.volume = {"freespace": 4 * 10 ** 12, "totalspace": 8 * 10 ** 12, "readonly": False}
        self.share_right, self.shares, self.md5_tasks, self.md5_override = {}, {}, {}, {}
        self.md5_busy, self.md5_peak = None, 0
        self.apis = {"SYNO.API.Info": {"minVersion": 1, "maxVersion": 1, "path": "query.cgi"}}
        for name, top in (("List", 2), ("Upload", 3), ("MD5", 2), ("CreateFolder", 2), ("Delete", 2)):
            self.apis["SYNO.FileStation." + name] = {"minVersion": 1, "maxVersion": top, "path": "entry.cgi",
                                                     "requestFormat": "JSON"}
        self.apis["SYNO.Core.Share"] = {"minVersion": 1, "maxVersion": 1, "path": "entry.cgi", "requestFormat": "JSON"}
        self._ids, self.lock = itertools.count(1), threading.Lock()
        for share in shares:
            os.makedirs(os.path.join(root, share), exist_ok=True)
            self.shares[share] = {"name": share, "vol_path": "/volume1", "desc": "", "enable_recycle_bin": False,
                                  "recycle_bin_admin_only": False, "encryption": 0}
        self.backend = types.SimpleNamespace(origin="https://192.0.2.10:5001", account=account or getpass.getuser(),
                                             confirm_password=lambda: "t", download_to=self.download_to)

    def real(self, fs_path):
        return os.path.join(self.root, fs_path.strip("/"))

    @staticmethod
    def _list(v):
        return json.loads(v) if isinstance(v, str) else list(v)

    @staticmethod
    def _text(v):
        """A string field as DSM reads it from a JSON-format API: '"x"' is the string x."""
        return json.loads(v) if isinstance(v, str) and v.startswith('"') else v

    def _record(self, fs_path):
        rp = self.real(fs_path)
        st = os.stat(rp)
        return {"path": fs_path, "name": fs_path.rsplit("/", 1)[1], "isdir": os.path.isdir(rp),
                "additional": {"size": st.st_size, "owner": {"user": "ops", "group": "users"},
                               "time": {"mtime": int(st.st_mtime)},
                               "perm": {"posix": int(oct(st.st_mode & 0o777)[2:]), "is_acl_mode": False},
                               "real_path": rp}}

    def call(self, api, method, params=None, version=None, timeout=None):
        p = params or {}
        self.sent.append((api, method, p))
        if (api, method) == ("SYNO.API.Info", "query"):
            return ok({n: self.apis[n] for n in str(p.get("query", "")).split(",") if n in self.apis})
        if (api, method) == ("SYNO.FileStation.List", "list_share"):
            add = self._list(p.get("additional") or [])
            shares = []
            for n in sorted(os.listdir(self.root)):
                r = self._record("/" + n)
                r["additional"]["perm"]["share_right"] = self.share_right.get(n, "RW")
                if "volume_status" in add and self.volume is not None:
                    r["additional"]["volume_status"] = dict(self.volume)
                shares.append(r)
            return ok({"shares": shares})
        if (api, method) == ("SYNO.FileStation.MD5", "start"):
            if not os.path.isfile(self.real(p["file_path"])):
                return err(408)
            tid = f"MD5_{next(self._ids):04d}"
            self.md5_tasks[tid] = {"path": p["file_path"], "polls": 0, "started": time.time()}
            self.md5_peak = max(self.md5_peak, sum(1 for t in self.md5_tasks.values()
                                                   if not t.get("finished") and not t.get("stopped")))
            return ok({"taskid": tid})
        if (api, method) == ("SYNO.FileStation.MD5", "status"):
            t = self.md5_tasks.get(self._text(p["taskid"]))
            if t is None or t.get("stopped"):
                return err(599)
            t["polls"] += 1
            if t["polls"] < 2 or (self.md5_busy is not None and self.md5_busy(t["path"])):
                return ok({"finished": False})
            import hashlib
            with open(self.real(t["path"]), "rb") as f:
                digest = hashlib.md5(f.read()).hexdigest()
            t["finished"] = time.time()
            return ok({"finished": True, "md5": self.md5_override.get(t["path"], digest)})
        if (api, method) == ("SYNO.FileStation.MD5", "stop"):
            t = self.md5_tasks.get(self._text(p["taskid"]))
            if t is not None:
                t["stopped"] = True
            return ok(None)
        if (api, method) == ("SYNO.Core.Share", "list"):
            return ok({"shares": [dict(self.shares[n]) for n in sorted(self.shares)], "total": len(self.shares)})
        if (api, method) == ("SYNO.Core.Share", "get"):
            return ok(dict(self.shares[p["name"]])) if p.get("name") in self.shares else err(402)
        if (api, method) == ("SYNO.Core.Share", "create"):
            info = p["shareinfo"] if isinstance(p["shareinfo"], dict) else json.loads(p["shareinfo"])
            if p["name"] in self.shares or info.get("name") != p["name"]:
                return err(3300)
            os.makedirs(os.path.join(self.root, p["name"]))
            self.shares[p["name"]] = {k: info.get(k) for k in ("name", "vol_path", "desc", "enable_recycle_bin",
                                                               "recycle_bin_admin_only")}
            self.shares[p["name"]]["enable_share_cow"] = bool(info.get("enable_share_cow"))
            self.shares[p["name"]]["encryption"] = 1 if info.get("encryption") else 0
            return ok({"name": p["name"]})
        if (api, method) == ("SYNO.FileStation.List", "getinfo"):
            return ok({"files": [self._record(x) if os.path.lexists(self.real(x)) else {"code": 408, "path": x}
                                 for x in self._list(p["path"])]})
        if (api, method) == ("SYNO.FileStation.List", "list"):
            folder = p["folder_path"]
            if not os.path.isdir(self.real(folder)):
                return err(408)
            names = sorted(os.listdir(self.real(folder)))[int(p.get("offset", 0)):]
            return ok({"files": [self._record(folder.rstrip("/") + "/" + n) for n in names], "total": len(names),
                       "offset": int(p.get("offset", 0))})
        if (api, method) == ("SYNO.FileStation.CreateFolder", "create"):
            for parent, name in zip(self._list(p["folder_path"]), self._list(p["name"])):
                if not os.path.isdir(self.real(parent)) and not p.get("force_parent"):
                    return err(408)
                os.makedirs(os.path.join(self.real(parent), name), exist_ok=True)
            return ok({"folders": []})
        if (api, method) == ("SYNO.FileStation.Delete", "start"):
            for x in self._list(p["path"]):
                rp = self.real(x)
                self.deleted.append((x, os.stat(rp).st_mode & 0o777 if os.path.lexists(rp) else None))
                if os.path.isdir(rp) and not os.path.islink(rp):
                    if not p.get("recursive"):
                        if os.listdir(rp):  # DSM: without recursive only an empty folder can be deleted
                            return err(900)
                        os.rmdir(rp)
                        continue
                    shutil.rmtree(rp)
                elif os.path.lexists(rp):
                    os.remove(rp)
            return ok({"taskid": "FileStation_del1"})
        if (api, method) == ("SYNO.FileStation.Delete", "status"):
            return ok({"finished": True})
        if (api, method) == ("SYNO.Core.TaskScheduler", "list"):
            return ok({"tasks": [{"id": i, "name": t["name"], "owner": t.get("owner", "root"),
                                  "real_owner": t.get("owner", "root"), "enable": t["enable"], "type": "script",
                                  "next_trigger_time": t.get("next", "2026-12-13 03:30"),
                                  "action": "Run: " + " ".join(t["script"].split())} for i, t in self.tasks.items()],
                       "total": len(self.tasks)})
        if (api, method) == ("SYNO.Core.TaskScheduler", "get"):
            t = self.tasks.get(p["id"])
            if t is None or p.get("real_owner") != t.get("owner", "root"):
                return err(4800)
            return ok({"id": p["id"], "name": t["name"], "extra": {"script": t["script"]}, "enable": t["enable"]})
        if (api, method) == ("SYNO.Core.TaskScheduler", "set_enable"):
            for x in p["status"]:
                self.tasks[x["id"]]["enable"] = x["enable"]
            return ok(None)
        if (api, method) == ("SYNO.Core.TaskScheduler.Root", "create"):
            tid = 100 + len(self.tasks) + len(self.ran)
            self.tasks[tid] = {"name": p["name"], "script": json.loads(p["extra"])["script"],
                               "enable": p["enable"], "schedule": json.loads(p["schedule"])}
            return ok({"id": tid})
        if (api, method) == ("SYNO.Core.TaskScheduler", "run"):
            assert version == 2, "TaskScheduler run needs v2"
            script = self.tasks[p["tasks"][0]["id"]]["script"]
            self.ran.append(script)
            script = script.replace("python3 -I -B -c", shlex.quote(sys.executable) + " -I -B -c")
            subprocess.run(["/bin/sh", "-c", script], stdin=subprocess.DEVNULL, timeout=120)
            return ok(None)
        if (api, method) == ("SYNO.Core.TaskScheduler", "delete"):
            t = self.tasks.get(p["tasks"][0]["id"])
            if t is not None and p["tasks"][0]["real_owner"] == t.get("owner", "root"):
                del self.tasks[p["tasks"][0]["id"]]
            return ok(None)
        got = self.extra(api, method, p) if self.extra else None
        return got if got is not None else err(102)

    def call_many(self, calls):
        return [self.call(c["api"], c["method"], c.get("params"), c.get("version")) for c in calls]

    def upload(self, api, method, version, fields, path, timeout=3600, on_chunk=None):
        self.sent.append((api, method, dict(fields)))
        if self.before_upload:
            got = self.before_upload(fields, path)
            if got is not None:
                return got
        dest = self.real(fields["path"])
        if not os.path.isdir(dest):
            if fields.get("create_parents") != "true":
                return err(408)
            os.makedirs(dest, exist_ok=True)
        target = os.path.join(dest, os.path.basename(path))
        if os.path.exists(target) and fields.get("overwrite") != "true":
            # DSM: false skips the upload (success), no overwrite field answers 1805
            return {"ok": True, "data": {}, "version": version} if fields.get("overwrite") == "false" else err(1805)
        with open(path, "rb") as src, open(target, "wb") as out:
            while True:
                block = src.read(1 << 16)
                if not block:
                    break
                if on_chunk is not None:
                    on_chunk(block)
                out.write(block)
        if self.on_upload:
            self.on_upload(target)
        return {"ok": True, "data": {}, "version": version}

    def download_to(self, fs_path, local_path, timeout=600, on_chunk=None):
        if self.before_download:
            self.before_download(fs_path, local_path)
        fd = os.open(local_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        n = 0
        with open(self.real(fs_path), "rb") as src, os.fdopen(fd, "wb") as out:
            for block in iter(lambda: src.read(1 << 16), b""):
                if on_chunk is not None:
                    on_chunk(block)
                out.write(block)
                n += len(block)
        return n

    def http_raw(self, path, data=None, headers=None, cookies=None, timeout=30, progress=None):
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
        if q.get("api") == ["SYNO.FileStation.Download"]:
            rp = self.real(json.loads(q["path"][0])[0])
            if not os.path.isfile(rp):
                return 200, {}, '{"error":{"code":408},"success":false}', {}
            with open(rp, encoding="utf-8", errors="replace") as f:
                return 200, {}, f.read(), {}
        handler = getattr(self, "raw_handler", None)
        if handler:
            out = handler(path, q, timeout)
            if progress:
                for line in out[2].splitlines(True):
                    progress(line)
            return out
        return 404, {}, "", {}


GITLAB_ID = "0f3a2c1e-5b6d-4e7f-8a9b-0c1d2e3f4a5b"


class DockerSession(FileStationSession):
    """FileStationSession plus Container Manager: answers shaped like the ones a DS920+ (DSM 7.4.1, ContainerManager
    24.0.2) gave on 2026-12-12; project streams come from self.streams[(method, id)]."""

    def __init__(self, root):
        super().__init__(root, extra=self.docker)
        self.projects = {GITLAB_ID: {"id": GITLAB_ID, "name": "gitlab", "status": "RUNNING", "share_path": "/docker/gitlab",
                                     "path": "/volume1/docker/gitlab", "containerIds": ["238e5e663f60"],
                                     "content": "services:\n  gitlab:\n    image: gitlab/gitlab-ce\n"}}
        self.containers = [{"name": "gitlab", "id": "238e5e663f607ca20cd8", "image": "gitlab/gitlab-ce:19.6.3-ce.0",
                            "status": "running", "up_status": "Up 31 minutes (healthy)",
                            "Labels": {"com.docker.compose.project": "gitlab"},
                            "State": {"Status": "running", "Health": {"Status": "healthy"},
                                      "StartedAt": "2026-12-12T02:55:57Z"}}]
        self.streams = {}
        self.raw_handler = self.stream
        os.makedirs(self.real("/docker/gitlab"), exist_ok=True)

    def docker(self, api, method, p):
        if (api, method) == ("SYNO.Docker.Container", "list"):
            return ok({"containers": json.loads(json.dumps(self.containers)), "total": len(self.containers)})
        if (api, method) == ("SYNO.Docker.Container.Resource", "get"):
            return ok({"resources": [{"cpu": 9.424999, "memory": 2611621888, "memoryPercent": 66.131851,
                                      "name": "gitlab"}]})
        if (api, method) == ("SYNO.Docker.Container", "get"):
            return ok({"details": {"Config": {"Env": ["GITLAB_ROOT_PASSWORD=SECRET-PW"]}, "HostConfig": {
                "PortBindings": {"22/tcp": [{"HostIp": "", "HostPort": "2224"}],
                                 "8929/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8929"}]}}},
                "profile": {"env_variables": [{"key": "X", "value": "SECRET-PW"}]}})
        if (api, method) == ("SYNO.Docker.Container", "delete"):
            self.containers = [c for c in self.containers if c["name"] != p["name"]]
            return ok(None)
        if (api, method) == ("SYNO.Docker.Image", "list"):
            return ok({"images": [{"repository": "gitlab/gitlab-ce", "tags": ["19.6.3-ce.0"], "size": 3702202857,
                                   "id": "sha256:e800eeee83a353acf5aaa569580fcc", "created": 1796730015,
                                   "upgradable": False}], "total": 1})
        if (api, method) == ("SYNO.Docker.Project", "list"):
            return ok({k: {kk: vv for kk, vv in v.items() if kk != "content"} for k, v in self.projects.items()})
        if (api, method) == ("SYNO.Docker.Project", "get"):
            pr = self.projects.get(p["id"])
            if not pr:
                return err(2101)
            return ok(dict(pr, containers=[{"Name": "/gitlab", "State": {"Status": "running"},
                                            "Config": {"Image": "gitlab/gitlab-ce", "Env": ["P=SECRET-PW"]}}]))
        if (api, method) == ("SYNO.Docker.Project", "get_share_info"):
            for name in ("compose.yaml", "docker-compose.yml"):
                f = os.path.join(self.real(p["path"]), name)
                if os.path.exists(f):
                    return ok({"is_docker_compose_yml_exist": True, "content": open(f).read(),
                               "compose_path": p["path"] + "/" + name})
            return ok({"is_docker_compose_yml_exist": False})
        if (api, method) == ("SYNO.Docker.Project", "create"):
            assert set(p) == {"name", "content", "share_path", "enable_service_portal", "service_portal_name",
                              "service_portal_port", "service_portal_protocol"}, p
            assert (p["enable_service_portal"], p["service_portal_name"], p["service_portal_port"],
                    p["service_portal_protocol"]) == (False, "", 0, ""), p
            pid = "new-%d" % len(self.projects)
            self.projects[pid] = {"id": pid, "name": p["name"], "status": "CREATED", "share_path": p["share_path"],
                                  "path": self.real(p["share_path"]), "containerIds": [], "content": p["content"]}
            with open(os.path.join(self.real(p["share_path"]), "compose.yaml"), "w") as f:
                f.write(p["content"])
            return ok({"id": pid, "name": p["name"]})
        if (api, method) == ("SYNO.Docker.Project", "delete"):
            self.projects.pop(p["id"], None)
            return ok(None)
        if (api, method) == ("SYNO.Docker.Project", "update"):
            assert set(p) == {"id", "content"}, p
            if p["id"] not in self.projects:
                return err(2101)
            self.projects[p["id"]]["content"] = p["content"]
            return ok(None)
        if (api, method) == ("SYNO.Docker.Container.Log", "get"):
            assert p["sort_dir"] == "DESC" and p["offset"] == 0
            logs = [{"created": "2026-12-12T03:27:12.%dZ" % i, "stream": "stdout", "text": "line %d\x1b[31m\n" % i}
                    for i in range(5, 0, -1)][:p["limit"]]
            return ok({"logs": logs, "total": 13792, "limit": p["limit"], "offset": 0})
        return None

    def stream(self, path, q, timeout):
        assert path.startswith("/webapi/entry.cgi?") and q["api"] == ["SYNO.Docker.Project"] and q["version"] == ["1"]
        pid = json.loads(q["id"][0])
        body = self.streams.get((q["method"][0], pid))
        if body is None:
            return 200, {}, '{"error":{"code":2101},"success":false}', {}
        return 200, {}, body, {}


class MailSession:
    """MailPlus Server 4.1 (SYNO.MailPlusServer.*): answers shaped like the ones a DS920+ (DSM 7.4.1, MailPlus Server
    4.1.2) gave on 2026-12-14, with invented names. Writes change the state; `fail[(api, method)] = code` makes a call
    fail, `installed = False` unregisters every MailPlus API. `sent` holds (api, method, version, params)."""

    backend_name = "password"
    MP = "SYNO.MailPlusServer."

    def __init__(self):
        self.backend = types.SimpleNamespace(origin="https://192.0.2.10:5001", account="ops")
        self.sent, self.fail, self.installed, self.pkg_status = [], {}, True, "running"
        self.queue = [{"id": "4B1F2C0A9", "sender": "alice@example.com", "rcpt": "bob@example.net", "size": 2048,
                       "reason": "connect to mx.example.net[192.0.2.25]:25: Connection timed out"},
                      {"id": "7D3E5A11C", "sender": "carol@example.com", "rcpt": "dave@example.org", "size": 512,
                       "reason": "host mx.example.org said: 451 try again later"}]
        self.log = [{"log_id": i, "msgid": f"<m{i}@mail.example.com>", "hostname": "nas", "sender": "alice@example.com",
                     "rcpt": ["bob"], "ori_rcpt": ["bob@example.com"], "subject": f"report {i}" + ("\x1b[31m" if i == 3 else ""),
                     "status": "complete", "status_detail": "", "src_ip": "192.0.2.50", "timestamp": 1797000000 + 60 * i,
                     "update_timestamp": 1797000000 + 60 * i, "sec_type": [], "sec_event": [], "attachment_count": 0}
                    for i in range(1, 6)]
        self.quarantine = {
            "Security.VirusQuarantine": [{"mail_uid": 41, "time": 1797000100, "sender": "x@example.net",
                                          "recipient": "alice@example.com", "subject": "invoice", "virus": "EICAR-Test"}],
            "Security.MCPQuarantine": [], "Security.ModerationQuarantine": []}
        self.spam_update = "none"
        self.update_polls = 0
        self.initialized = self.clustered = self.cluster_healthy = True
        self.env_check_answer = {}
        self.domains = [{"domain_id": 1, "name": "example.com", "is_primary": True, "user_num": 2, "desc": "",
                         "default_alias_pattern": "<a>", "domain_admin": False, "sharing_peer_count": 0}]
        self.users = {1: [{"id": 1026, "name": "alice", "is_activated": True, "role": "user", "aliases": [{"alias": "info"}],
                           "result_group_role": "", "is_under_group_control": False},
                          {"id": 1027, "name": "bob", "is_activated": False, "role": "user", "aliases": []}]}
        self.license_limit = 5
        self.general = {"hostname": "mail.example.com", "message_size_limit": 10, "max_recipients": 1000,
                        "enable_smtp_auth": True, "banner": "", "max_hops": 50, "ignore_lan_auth": False,
                        "reject_header_from_mismatch": True, "reject_login_name_mismatch": True, "security_auth": True,
                        "skip_login_mismatch_check": False}
        self.spam = {"enable": False, "enable_auto_update": True, "enable_auto_learn": False, "enable_greylist": False,
                     "enable_postscreen": False, "move_spam_into_junk": True, "report_spam_account": "alice",
                     "primary_domain": "example.com", "required_score": 5, "bitdefender": {},
                     "bitdefender_spam_types": ["spam"], "rspamd": {"db_version": 1}, "spam_engine": "rspamd",
                     "status": "none"}
        self.av = {"enable": False, "anti_virus_engine": "clamav", "status": "stop", "virus_action": "reject",
                   "virus_auto_update": True, "frequency": 15, "clamav": {"engine_version": ""}}
        self.dkim = {1: {"dkim_public_key": "", "dkim_selector": "", "dkim_sign_key_length": -1,
                         "enable_dkim_sign": False}}
        self.blacklist = None  # None: code 5587 (no cached check)
        # Security v3 get_authentication as a DS920+ answered it (2026-12-14)
        self.auth = {"dane_level": "dane", "dkim_key_min_length": 1024, "enable_dane": False, "enable_dkim": False,
                     "enable_dmarc": False, "enable_spf": True, "reject_spf_soft_fail": False}

    def config(self, name, method, version, p):
        """Setup, domains, host name, DKIM, filters, licenses, blacklist cache; None when not one of these."""
        key = (name, method, version)
        if key == ("CreateWizard", "get_node_ip_list", 1):
            return ok({"host_ip_list": ["192.0.2.10"]})
        if key == ("CreateWizard", "env_check", 7):
            assert p == {"peer_info": [{"server": "192.0.2.10", "account": "", "password": ""}]}, p
            return ok(self.env_check_answer)
        if key == ("CreateWizard", "get_node_weight", 1):
            assert p == {"server": "192.0.2.10", "account": "", "password": ""}, p
            return ok({"weight": 42})
        if key == ("Cluster", "setup", 3):
            assert p["mailer_info"] == [{"ip": "192.0.2.10", "weight": 42}], p
            self.setup_params = p
            self.clustered = self.initialized = True
            return ok(None)
        if key in (("Service.SMTP", "set", 1), ("IMAP_POP3", "set", 1)):
            return ok(None)
        if key == ("SMTP.General", "set", 3):
            assert set(p) >= {"hostname", "message_size_limit", "max_recipients"}, p
            self.general["hostname"] = p["hostname"]
            return ok(None)
        if key == ("Domain", "create_primary", 1):
            self.domains = [{"domain_id": 1, "name": p["name"], "is_primary": True, "user_num": 0, "desc": ""}]
            self.users, self.dkim = {1: []}, {1: dict(self.dkim.get(1, {}))}
            self.initialized = True
            return ok(None)
        if key == ("Domain", "create", 1):
            assert set(p) == {"name", "desc", "default_alias_pattern", "is_automatically_adding_users"}, p
            did = max([d["domain_id"] for d in self.domains] + [0]) + 1
            self.domains.append({"domain_id": did, "name": p["name"], "is_primary": False, "user_num": 0,
                                 "desc": p["desc"]})
            self.users[did], self.dkim[did] = [], {"dkim_public_key": "", "dkim_selector": "",
                                                   "dkim_sign_key_length": -1, "enable_dkim_sign": False}
            return ok({"domain_id": did})
        if key == ("Domain", "set_primary", 1):
            assert set(p) == {"domain_id"} and isinstance(p["domain_id"], int), p
            for d in self.domains:
                d["is_primary"] = d["domain_id"] == p["domain_id"]
            return ok(None)
        if key == ("Domain", "delete", 1):
            assert set(p) == {"domain_ids"} and all(isinstance(x, int) for x in p["domain_ids"]), p
            self.domains = [d for d in self.domains if d["domain_id"] not in p["domain_ids"]]
            return ok(None)
        if key == ("Domain", "get_security", 2):
            return ok(dict(self.dkim[p["domain_id"]]))
        if key == ("Domain", "generate_dkim_key", 2):
            assert set(p) == {"domain_id", "dkim_sign_key_length"}, p
            k = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + "x" * (300 if p["dkim_sign_key_length"] > 1024 else 120)
            self.dkim[p["domain_id"]].update(dkim_public_key=k, dkim_sign_key_length=p["dkim_sign_key_length"])
            return ok({"dkim_public_key": k})
        if key == ("Domain", "set_security", 2):
            assert set(p) == {"domain_id", "enable_dkim_sign", "dkim_selector"}, p
            self.dkim[p["domain_id"]].update(enable_dkim_sign=p["enable_dkim_sign"], dkim_selector=p["dkim_selector"])
            return ok(None)
        if key == ("Security", "set_spam", 4):
            assert set(p) <= {"spamassassin", "enable_postscreen", "enable_greylist"}, p
            # the settings dialogs send the whole get_spam object back (engine objects included), as read
            assert "spamassassin" not in p or set(p["spamassassin"]) == set(self.spam), p
            if "spamassassin" in p:
                self.spam.update({k: v for k, v in p["spamassassin"].items() if k != "status"})
            self.spam.update(enable_postscreen=p["enable_postscreen"], enable_greylist=p["enable_greylist"])
            self.set_spam_params = p
            return ok(None)
        if key == ("Security", "get_authentication", 3):
            return ok(copy.deepcopy(self.auth))
        if key == ("Security", "set_authentication", 3):
            # the UI sends the whole form: every key get_authentication answered
            assert set(p) == {"authentication"} and set(p["authentication"]) == set(self.auth), p
            a = p["authentication"]
            if a["enable_dmarc"] and not (a["enable_spf"] and a["enable_dkim"]):
                return {"ok": False, "error": {"code": 5566}, "version": 3}
            self.auth.update(a)
            return ok(None)
        if key == ("Security", "get_antivirus", 3):
            return ok(copy.deepcopy(self.av))
        if key == ("Security", "set_antivirus", 3):
            assert set(p) == {"anti_virus"} and set(p["anti_virus"]) == set(self.av), p  # the whole object
            self.av.update({k: v for k, v in p["anti_virus"].items() if k != "status"})
            self.av["status"] = "starting" if self.av["enable"] else "stop"
            return ok(None)
        if key == ("License", "edit_activate_member", 1):
            assert set(p) == {"activate_list", "deactivate_list", "unselect_list"}, p
            for lst, on in ((p["activate_list"], True), (p["deactivate_list"], False)):
                for e in lst:
                    assert e["type"] == "user", e
                    for us in self.users.values():
                        for u in us:
                            if u["name"] == e["name"]:
                                u["is_activated"] = on
            return ok({"default_active": False, "total": self._active()})
        if key == ("Diagnosis", "blacklist_check_cache", 1):
            return err(5587) if self.blacklist is None else ok({"result": copy.deepcopy(self.blacklist)})
        return None

    def _active(self):
        return len({u["name"] for us in self.users.values() for u in us if u["is_activated"]})

    def handle(self, api, method, version, p):
        MP = self.MP
        if api == "SYNO.Core.Package" and method == "list":
            pk = [{"id": "Perl", "version": "5.34.1-0301", "additional": {"status": "running"}}]
            if self.installed:
                pk.append({"id": "MailPlus-Server", "version": "4.1.2-31787", "additional": {
                    "status": self.pkg_status, "installed_info": {"path": "/volume1/@appstore/MailPlus-Server"}}})
            return ok({"packages": pk})
        if not api.startswith(MP) or not self.installed:
            return {"ok": False, "noapi": True}
        name = api[len(MP):]
        if (name, method) in self.fail:
            return {"ok": False, "error": {"code": self.fail[(name, method)]}, "version": version}
        got = self.config(name, method, version, p)
        if got is not None:
            return got

        def page(items, key):
            off, lim = int(p.get("offset", 0)), int(p.get("limit", 50))
            return ok({key: copy.deepcopy(items[off:off + lim]), "total": len(items)})

        reads = {
            ("Util", "initial_check", 2): lambda: ok({"plusserver_initialized": self.initialized, "mailserver_initialized": 0,
                                                    "is_migrating": False, "is_account_type_migrating": False,
                                                    "is_sha_running": False}),
            ("ServerList", "list", 1): lambda: ok({"server_list": [{"ip": "192.0.2.10", "server_name": "nas",
                                                                   "deletable": False}] if self.clustered else [],
                                                  "balancer_enabled": False, "cluster_syncing": False}),
            ("Cluster", "check_health", 1): lambda: ok({"cluster_is_health": self.cluster_healthy}),
            ("Version", "check", 1): lambda: ok({"need_upgrade": False}),
            ("Service.SMTP", "get", 1): lambda: ok({"enable_smtp": True, "smtp_port": 25, "enable_smtp_ssl": True,
                                                   "smtp_ssl_port": 465, "enable_smtp_tls": True, "smtp_tls_port": 587,
                                                   "account_type": "local", "account_domain_name": ""}),
            ("SMTP.General", "get", 3): lambda: ok(dict(self.general)),
            ("IMAP_POP3", "get", 1): lambda: ok({"enable_imap": True, "enable_imaps": True, "enable_pop3": False,
                                                "enable_pop3s": True, "security_imappop3_auth": True}),
            ("Domain", "list", 1): lambda: page(self.domains, "domains"),
            ("Domain.User", "list", 1): lambda: page(self.users.get(p.get("domain_id"), []), "users"),
            ("Alias", "list", 2): lambda: page([{"alias": "sales", "member_count": 2, "description": "team"}]
                                               if p.get("domain_id") == 1 else [], "alias_list"),
            ("License", "get_user_limit", 1): lambda: ok({"limit": self.license_limit}),
            ("License", "get_active_user_num", 1): lambda: ok({"total": self._active()}),
            ("License", "list_active_member", 1): lambda: ok({"member_list": [{"name": "1026", "type": "alice"}]}),
            ("Queue", "list", 1): lambda: page(self.queue, "items"),
            ("Audit.TransactionLog", "list", 1): lambda: page(
                [x for x in self.log if "time_from" not in p or x["timestamp"] >= int(json.loads(p["time_from"]))],
                "items"),
            ("SecurityDashboard", "get_threat_info", 1): lambda: ok({
                "anti_spam_status": "disabled", "anti_virus_status": "disabled", "last_updated_time": 1797000000,
                "threat_count": {"spam": 3, "virus": 1, "dnsbl": 0, "content": 0, "attachment": 0, "blacklist": 0,
                                 "spf": 0, "dkim": 0, "dmarc": 0, "mcp": 0}}),
            ("Diagnosis", "mailserver_check", 2): lambda: ok({"settings": [
                {"key": "smtp_auth_enabled", "status": "good"}, {"key": "enable_dkim", "status": "warning"}]}),
            ("Security", "get_spam", 4): lambda: ok(copy.deepcopy(self.spam)),
            ("Security", "get_anti_spam_update_status", 1): self._update_status,
            ("Spam.ReportedSpam", "list", 1): lambda: page([{"mail_uid": 7, "time": 1797000200,
                                                            "sender": "y@example.net", "recipient": "bob@example.com",
                                                            "subject": "win"}], "mail_list"),
            ("Spam.ReportedHam", "list", 1): lambda: page([], "mail_list"),
        }
        for qname, items in self.quarantine.items():
            v = 2 if qname == "Security.VirusQuarantine" else 1
            reads[(qname, "list", v)] = lambda items=items: page(items, "mail_list")
        if (name, method, version) in reads:
            return reads[(name, method, version)]()
        if (name, method, version) in (("Queue", "flush", 1), ("Queue", "delete", 1)):
            assert set(p) == {"queue_list"} and all(isinstance(x, str) for x in p["queue_list"]), p
            if method == "delete":
                self.queue = [q for q in self.queue if q["id"] not in p["queue_list"]]
            return ok(None)
        if (name, method, version) in (("Queue", "flush_all", 1), ("Queue", "delete_all", 1)):
            assert p == {}, p
            if method == "delete_all":
                self.queue = []
            return ok(None)
        if name in self.quarantine and method in ("release", "delete") and version == (
                2 if name == "Security.VirusQuarantine" else 1):
            assert set(p) == {"mail_uid_list"} and all(isinstance(x, int) for x in p["mail_uid_list"]), p
            self.quarantine[name] = [m for m in self.quarantine[name] if m["mail_uid"] not in p["mail_uid_list"]]
            return ok(None)
        if (name, method, version) == ("Security", "update_anti_spam", 1):
            self.spam_update, self.update_polls = "updating", 0
            return ok(None)
        if (name, method) in {(n, m) for n, m, _ in reads}:
            return {"ok": False, "error": {"code": 104}, "version": version}
        return {"ok": False, "error": {"code": 103}, "version": version}

    def _update_status(self):
        if self.spam_update == "updating":
            self.update_polls += 1
            if self.update_polls >= 2:
                self.spam_update = "success"
        return ok({"status": self.spam_update})

    def call(self, api, method, params=None, version=None, timeout=None):
        p = params or {}
        self.sent.append((api, method, version, copy.deepcopy(p)))
        return self.handle(api, method, version, p)

    def call_many(self, calls):
        return [self.call(c["api"], c["method"], c.get("params"), c.get("version")) for c in calls]


# Package Center entries as SYNO.Core.Package.Server list v2 gave them on a DS920+ (DSM 7.4.1) on 2026-12-14
# (fields cut down); Needy and Ghost are made up.
STORE = [
    {"id": "MailPlus-Server", "version": "4.1.2-31787", "deppkgs": {"Perl": {">=": "5.34.1-0300"}},
     "conflictpkgs": {"HighAvailability": {"<": "2.0.2-0125"}, "Zarafa": ""}},
    {"id": "Perl", "version": "5.34.1-0301", "deppkgs": None, "conflictpkgs": None},
    {"id": "Needy", "version": "1.0.0-0001", "deppkgs": {"Ghost": ""}, "conflictpkgs": None},
]


class PackageCenterSession:
    """Package Center: installed packages (id -> version), the store list, install tasks. As on DSM, the install task
    of a package whose dependency is not installed finishes without an error and without the package."""

    backend_name = "password"

    def __init__(self, installed=None, store=None, store_ok=True):
        self.installed, self.store_ok = dict(installed or {}), store_ok
        self.store = {p["id"]: p for p in (STORE if store is None else store)}
        self.sent, self.tasks = [], {}

    def call(self, api, method, params=None, version=None, timeout=None):
        p = params or {}
        self.sent.append((api, method, p))
        if (api, method) == ("SYNO.Core.Package", "list"):
            return ok({"packages": [{"id": k, "version": v, "additional": {
                "status": "running", "startable": True, "installed_info": {"path": "/volume1/@appstore/" + k}}}
                for k, v in sorted(self.installed.items())]})
        if (api, method) == ("SYNO.Core.Package.Setting.Volume", "get"):
            return ok({"default_vol": "/volume1"})
        if (api, method) == ("SYNO.Core.Package.Server", "list"):
            assert version == 2, version
            if not self.store_ok:
                return err(102)
            return ok({"packages": copy.deepcopy(list(self.store.values())), "beta_packages": [], "banners": [],
                       "categories": []})
        if (api, method) == ("SYNO.Core.Package.Installation", "install"):
            entry = self.store.get(p["name"]) or {}
            self.tasks[p["name"]] = all(d in self.installed for d in entry.get("deppkgs") or {})
            return ok({"taskid": "@SYNOPKG_DOWNLOAD_" + p["name"]})
        if (api, method) == ("SYNO.Core.Package.Installation", "status"):
            pid = p["task_id"][len("@SYNOPKG_DOWNLOAD_"):]
            if self.tasks.pop(pid, False):
                self.installed[pid] = (self.store.get(pid) or {}).get("version", "1.0-0001")
            return ok({"finished": True})
        return err(102)

    def call_many(self, calls):
        return [self.call(c["api"], c["method"], c.get("params"), c.get("version")) for c in calls]


def _cert_service(display, subscriber, service, pkg=False):
    return {"display_name": display, "display_name_i18n": "", "isPkg": pkg, "owner": "root", "service": service,
            "subscriber": subscriber, "multiple_cert": False, "user_setable": True}


class CertSession:
    """DSM 7 certificates: SYNO.Core.Certificate.CRT list / set / delete, SYNO.Core.Certificate.Service set, and
    SYNO.Core.Certificate import through upload_files, shaped like DSM 7's answers (2026-12-15) with invented names.
    Both quirks: import makes the imported certificate the default whatever as_default says; CRT delete answers
    success and keeps a certificate that is the default. SYNO.Core.Certificate set|delete answer 103. `sent` holds
    (api, method, version, params); `uploads` (api, method, version, fields, [(form field, file name, sha256)]).
    `fail[(api, method)] = code` makes a call fail; `on_delete(ids)` runs inside a delete before it is applied;
    `dsm_follows_default`: DSM's web service moves with the default (import and CRT set); `answer_id`: the import
    answer carries the id; `replace_new_id`: a replaced certificate comes back under a new id (its services with it)."""

    backend_name = "password"

    def __init__(self):
        self.backend = types.SimpleNamespace(origin="https://192.0.2.10:5001", account="ops")
        self.sent, self.uploads, self.fail, self.on_delete = [], [], {}, None
        self.dsm_follows_default, self.answer_id, self.replace_new_id, self.next_id = False, True, False, 1
        dsm = _cert_service("DSM Desktop Service", "system", "default")
        ftps = _cert_service("FTPS", "system", "ftpd")
        smtp = _cert_service("MailPlus Server SMTP", "MailPlus-Server", "postfix", True)
        imap = _cert_service("MailPlus Server IMAP/POP3", "MailPlus-Server", "dovecot", True)
        self.certs = [self._cert("Ab12Cd", "nas.example.com", True, "nas.example.com", [dsm, ftps]),
                      self._cert("Ef34Gh", "mail.example.com (old)", False, "mail.example.com", [smtp, imap]),
                      self._cert("Ij56Kl", "unused", False, "old.example.com", [])]

    @staticmethod
    def _cert(cid, desc, default, cn, services):
        return {"id": cid, "desc": desc, "is_default": default, "is_broken": False,
                "subject": {"common_name": cn, "sub_alt_name": [cn, "www." + cn], "organization": ""},
                "issuer": {"common_name": "Example CA R1", "organization": "Example CA"},
                "valid_from": "Dec 15 00:00:00 2026 GMT", "valid_till": "Mar 15 23:59:59 2027 GMT",
                "signature_algorithm": "sha256WithRSAEncryption", "key_types": "RSA", "services": services}

    def by_id(self, cid):
        return next((c for c in self.certs if c["id"] == cid), None)

    def _make_default(self, cid):
        for c in self.certs:
            c["is_default"] = c["id"] == cid
        if self.dsm_follows_default:
            for c in self.certs:
                c["services"] = [x for x in c["services"] if (x["subscriber"], x["service"]) != ("system", "default")]
            self.by_id(cid)["services"].append(_cert_service("DSM Desktop Service", "system", "default"))

    def call(self, api, method, params=None, version=None, timeout=None):
        p = params or {}
        self.sent.append((api, method, version, copy.deepcopy(p)))
        if (api, method) in self.fail:
            return err(self.fail[(api, method)])
        if api == "SYNO.Core.Certificate" and method in ("set", "delete"):
            return err(103)
        if api in ("SYNO.Core.Certificate.CRT", "SYNO.Core.Certificate.Service"):
            assert version == 1, (api, method, version)
        if (api, method) == ("SYNO.Core.Certificate.CRT", "list"):
            return ok({"certificates": copy.deepcopy(self.certs)})
        if (api, method) == ("SYNO.Core.Certificate.CRT", "set"):
            c = self.by_id(p["id"])
            if c is None:
                return err(120)
            c["desc"] = p["desc"]
            if p.get("as_default") is True:
                self._make_default(c["id"])
            return ok({})
        if (api, method) == ("SYNO.Core.Certificate.CRT", "delete"):
            ids = json.loads(p["ids"])  # a string containing JSON
            if self.on_delete:
                self.on_delete(ids)
            self.certs = [c for c in self.certs if c["id"] not in ids or c["is_default"]]
            return ok({})
        if (api, method) == ("SYNO.Core.Certificate.Service", "set"):
            for st in json.loads(p["settings"]):
                old, new, svc = self.by_id(st["old_id"]), self.by_id(st["id"]), st["service"]
                key = (svc["subscriber"], svc["service"])
                if old is None or new is None or key not in [(x["subscriber"], x["service"]) for x in old["services"]]:
                    return err(120)
                old["services"] = [x for x in old["services"] if (x["subscriber"], x["service"]) != key]
                new["services"].append(svc)
            return ok({})
        return err(102)

    def call_many(self, calls):
        return [self.call(c["api"], c["method"], c.get("params"), c.get("version")) for c in calls]

    def upload_files(self, api, method, version, fields, files, timeout=120):
        import hashlib
        parts = []
        for name, filename, path in files:
            with open(path, "rb") as f:
                parts.append((name, filename, hashlib.sha256(f.read()).hexdigest()))
        self.uploads.append((api, method, version, dict(fields), parts))
        if (api, method) in self.fail:
            return err(self.fail[(api, method)])
        if (api, method) != ("SYNO.Core.Certificate", "import"):
            return err(103)
        names = [n for n, _, _ in parts]
        if names[:2] != ["key", "cert"] or set(fields) != {"id", "desc", "as_default"}:
            return err(114)
        if fields["id"]:
            c = self.by_id(fields["id"])
            if c is None:
                return err(120)
            if self.replace_new_id:
                c["id"] = f"New{self.next_id:03d}"
                self.next_id += 1
        else:
            c = self._cert(f"New{self.next_id:03d}", "", False, "mail.example.com", [])
            self.next_id += 1
            self.certs.append(c)
        c.update(desc=fields["desc"], subject={"common_name": "mail.example.com",
                                               "sub_alt_name": ["mail.example.com"], "organization": ""},
                 valid_till="Jun 13 23:59:59 2027 GMT")
        self._make_default(c["id"])  # quirk 1: whatever as_default says
        return ok({"id": c["id"]} if self.answer_id else {})
