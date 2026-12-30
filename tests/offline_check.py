"""Offline checks of argument parsing, parameter encoding and parsers (ported from the private smoke test)."""
import json
import os
import sys

import _env  # noqa: F401

from nas import cli
from nas.backends import _encode_params
from nas.commands import is_read_method
from nas.upgrade import _strip_html, _version_key, _version_tuple
from nas import advisories, commands

a = cli.parse_args(["api", "SYNO.X", "list", "--version", "2", "k=v", "a=b"])
assert a.version == 2 and a.params == ["k=v", "a=b"], a
a = cli.parse_args(["api", "SYNO.X", "list", "k=v", "--version", "3", "--allow-write"])
assert a.version == 3 and a.params == ["k=v"] and a.allow_write, a
a = cli.parse_args(["--lan-origin", "https://a:5001,https://b:5001", "status"])
assert a.lan_origin == ["https://a:5001,https://b:5001"], a
a = cli.parse_args(["--dsm-origin", "https://a:5001", "status"])
assert a.lan_origin == ["https://a:5001"], a
assert is_read_method("get") and is_read_method("list_share") and not is_read_method("set")
assert is_read_method("conf_get") and is_read_method("smart_list") and not is_read_method("uninstall")
assert is_read_method("get_schedule") and is_read_method("get_worm_lock") and is_read_method("load")
assert not is_read_method("set_worm_lock") and not is_read_method("save") and not is_read_method("create")
e = _encode_params({"id": "Tailscale", "n": 3, "flag": True, "q": '"x"', "num": "20", "l": ["a"], "empty": ""}, True)
assert e == {"id": '"Tailscale"', "n": "3", "flag": "true", "q": '"x"', "num": "20", "l": '["a"]', "empty": '""'}, e
assert _encode_params({"id": "Tailscale"}, False) == {"id": "Tailscale"}
a = cli.parse_args(["pkg", "uninstall", "X", "--remove-data"])
assert a.action == "uninstall" and a.pkg_id == "X" and a.remove_data, a
a = cli.parse_args(["volume", "atime", "volume_1", "noatime"])
assert (a.volume_id, a.mode) == ("volume_1", "noatime"), a
a = cli.parse_args(["incident"])
assert a.action is None and not a.probe and not a.scan, a
a = cli.parse_args(["incident", "fix", "--dry-run", "--only", "smb_min_protocol,quickconnect", "--share", "photos"])
assert a.action == "fix" and a.dry_run and a.only == "smb_min_protocol,quickconnect" and a.share == ["photos"], a
a = cli.parse_args(["login", "--save", "--trust-device"])
assert a.save and a.trust_device, a
a = cli.parse_args(["config", "show"])
assert a.action == "show", a
assert _version_tuple("DSM 7.4.1-90080 Update 1") == (7, 4, 90080)
assert _version_tuple("DSM 7.1.1-42962 Update 9") == (7, 1, 42962)
# the Update number breaks ties on one build: Synology ships security fixes as Updates
assert _version_key("DSM 7.4.1-90080 Update 0") == (7, 4, 90080, 0)
assert _version_key("DSM 7.4.1-90080 Update 1") == (7, 4, 90080, 1)
assert _version_key("7.4.1-90080-1") == (7, 4, 90080, 1)
assert _version_key("DSM 7.4.1-90080 Update 0") < _version_key("7.4.1-90080-1")
assert _version_key("DSM 7.4.1-90080 Update 1") > _version_key("7.4.1-90080")
assert _version_key("DSM 7.3.2-86009 Update 4") < _version_key("DSM 7.3.2-86009 Update 5")
# tolerant of the spellings DSM never prints, so dsm_behind cannot misfire on them
assert _version_key("DSM 7.4.1-90080 update 2") == (7, 4, 90080, 2)
assert _version_key("DSM 7.4.1-90080 Update1") == (7, 4, 90080, 1)
assert _strip_html("<style>x</style><div><b>A</b><br>B&amp;C</div>") == "A\nB&C"

# SA-26:13 compares (build, update) only. A higher micro version is not a substitute.
for fw in ("DSM 7.3.2-86009 Update 3", "DSM 7.4.1-1", "DSM 7.3.2-1 Update 0"):
    assert advisories.dsm_advisory_verdict(fw, "sa_26_13")["status"] == "vulnerable", fw

# (firmware, SA-26:13, SA-26:19, aggregate). Boundaries are the build just below
# and at each fixed release. 7.5 is an unlisted future branch; 7.1 has no fix.
CASES = [
    ("DSM 7.4.1-90074", "vulnerable", "vulnerable", "vulnerable"),
    ("DSM 7.4.1-90075", "patched", "vulnerable", "vulnerable"),
    ("DSM 7.4.1-90080", "patched", "vulnerable", "vulnerable"),
    ("DSM 7.4.1-90080 Update 0", "patched", "vulnerable", "vulnerable"),
    ("DSM 7.4.1-90080 Update 1", "patched", "patched", "vulnerable"),
    ("7.4.1-90080-1", "patched", "patched", "vulnerable"),
    ("DSM 7.4.1-90080 Update 2", "patched", "patched", "patched"),
    ("DSM 7.4.0-90080 Update 1", "patched", "vulnerable", "vulnerable"),
    ("DSM 7.4.1-1", "vulnerable", "vulnerable", "vulnerable"),
    ("DSM 7.4.2-1", "vulnerable", "patched", "vulnerable"),
    ("DSM 7.3.2-86009 Update 3", "vulnerable", "vulnerable", "vulnerable"),
    ("DSM 7.3.2-86009 Update 4", "patched", "vulnerable", "vulnerable"),
    ("DSM 7.3.2-86009 Update 5", "patched", "patched", "vulnerable"),
    ("DSM 7.3.2-86009 Update 6", "patched", "patched", "patched"),
    ("DSM 7.3.2-1 Update 0", "vulnerable", "vulnerable", "vulnerable"),
    ("DSM 7.3.1-86009 Update 5", "vulnerable", "vulnerable", "vulnerable"),
    ("DSM 7.3.1-86003 Update 4", "vulnerable", "vulnerable", "vulnerable"),
    ("DSM 7.2.2-72806 Update 8", "vulnerable", "vulnerable", "vulnerable"),
    ("DSM 7.2.2-72806 Update 9", "patched", "vulnerable", "vulnerable"),
    ("DSM 7.2.2-72806 Update 10", "patched", "patched", "vulnerable"),
    ("DSM 7.2.2-72806 Update 11", "patched", "patched", "patched"),
    ("DSM 7.2.1-69057 Update 11", "vulnerable", "vulnerable", "vulnerable"),
    ("DSM 7.2.1-69057 Update 12", "patched", "vulnerable", "vulnerable"),
    ("DSM 7.2.1-69057 Update 13", "patched", "patched", "vulnerable"),
    ("DSM 7.2.1-69057 Update 14", "patched", "patched", "patched"),
    ("DSM 7.5.0-100000", "unknown", "unknown", "unknown"),
    ("DSM 7.5-100000", "unknown", "unknown", "unknown"),
    ("DSM 7.1.1-42962 Update 9", "no_fix_for_branch", "no_fix_for_branch", "no_fix_for_branch"),
    ("DSM 7.2-64570 Update 4", "no_fix_for_branch", "no_fix_for_branch", "no_fix_for_branch"),
    ("garbage", "unknown", "unknown", "unknown"),
]
for fw, sa13, sa19, overall in CASES:
    a = advisories.dsm_advisory_verdict(fw, "sa_26_13")
    b = advisories.dsm_advisory_verdict(fw, "sa_26_19")
    g = advisories.dsm_verdict(fw)
    assert a["status"] == sa13, (fw, "sa_26_13", a)
    assert b["status"] == sa19, (fw, "sa_26_19", b)
    assert g["status"] == overall and g["advisories"]["sa_26_13"]["status"] == sa13, (fw, g)
    assert g["advisories"]["sa_26_19"]["status"] == sa19, (fw, g)
    if overall == "patched":
        assert sa13 == "patched" and sa19 == "patched" and "fixed_in" not in g, (fw, g)
    elif sa19 == "vulnerable":
        assert overall != "patched", (fw, g)
        if g["advisories"]["sa_26_21"]["status"] == "vulnerable":
            assert g.get("fixed_in") == g["advisories"]["sa_26_21"]["fixed_in"], (fw, g)
assert advisories.dsm_advisory_verdict("DSM 7.4.1-90080 Update 1", "sa_26_13")["fixed_in"] == "7.4-90075"
assert advisories.dsm_advisory_verdict("DSM 7.3.2-86009 Update 5", "sa_26_13")["fixed_in"] == "7.3.2-86009-4"
assert advisories.dsm_advisory_verdict("DSM 7.2.2-72806 Update 10", "sa_26_13")["fixed_in"] == "7.2.2-72806-9"
assert advisories.dsm_advisory_verdict("DSM 7.2.1-69057 Update 13", "sa_26_13")["fixed_in"] == "7.2.1-69057-12"
assert advisories.dsm_advisory_verdict("DSM 7.4.1-90080 Update 1", "sa_26_19")["fixed_in"] == "7.4.1-90080-1"
assert advisories.dsm_advisory_verdict("DSM 7.3.2-86009 Update 5", "sa_26_19")["fixed_in"] == "7.3.2-86009-5"
assert advisories.dsm_advisory_verdict("DSM 7.2.2-72806 Update 10", "sa_26_19")["fixed_in"] == "7.2.2-72806-10"
assert advisories.dsm_advisory_verdict("DSM 7.2.1-69057 Update 13", "sa_26_19")["fixed_in"] == "7.2.1-69057-13"
assert advisories.dsm_advisory_verdict("DSM 7.4.1-90080", "sa_26_19")["cves"] == ["CVE-2026-76954", "CVE-2026-85101"]
assert "cves" not in advisories.dsm_advisory_verdict("DSM 7.4.1-90080", "sa_26_13")
assert advisories.SA_26_19["published"] == "2026-11-10"
# December advisories have the same fixed builds, including 7.1 and 6.2.
for key, cve in (("sa_26_20", "CVE-2026-123007"), ("sa_26_21", "CVE-2026-120382")):
    for before, after, fixed in (
        ("7.4.1-90080-1", "7.4.1-90080-2", "7.4.1-90080-2"),
        ("7.3.2-86009-5", "7.3.2-86009-6", "7.3.2-86009-6"),
        ("7.2.2-72806-10", "7.2.2-72806-11", "7.2.2-72806-11"),
        ("7.2.1-69057-13", "7.2.1-69057-14", "7.2.1-69057-14"),
        ("7.1.1-42962-9", "7.1.1-42962-10", "7.1.1-42962-10"),
        ("6.2.4-25556-8", "6.2.4-25556-9", "6.2.4-25556-9"),
    ):
        open_verdict = advisories.dsm_advisory_verdict(before, key)
        assert open_verdict["status"] == "vulnerable" and open_verdict["fixed_in"] == fixed, (key, before)
        assert open_verdict["cves"] == [cve], (key, before)
        assert advisories.dsm_advisory_verdict(after, key)["status"] == "patched", (key, after)
    assert advisories.dsm_advisory_verdict("DSM 7.5-100000", key)["status"] == "unknown"
later_micro = advisories.dsm_verdict("DSM 7.4.2-1")
assert later_micro["advisories"]["sa_26_13"]["status"] == "vulnerable"
assert later_micro["advisories"]["sa_26_19"]["status"] == "patched"
# the only fix is on an older product version, so it is not offered as this box's fixed_in
assert later_micro["status"] == "vulnerable" and "fixed_in" not in later_micro, later_micro
# an Update on the build already installed: the note points at the verified pack
u_gap = advisories.dsm_advisory_verdict("DSM 7.4.1-90080 Update 0", "sa_26_19")
assert "Update & Restore" in u_gap["note"] and "nas upgrade --dry-run" in u_gap["note"], u_gap
for fw in ("DSM 7.3.2-86009 Update 4", "DSM 7.2.2-72806 Update 9", "DSM 7.2.1-69057 Update 12"):
    assert "Update & Restore" in advisories.dsm_advisory_verdict(fw, "sa_26_19")["note"], fw
# a fix on another branch or a lower micro keeps the "upgrade" hint
assert "nas upgrade --dry-run" in advisories.dsm_advisory_verdict("DSM 7.4.0-90080 Update 1", "sa_26_19")["note"]
assert "nas upgrade --dry-run" in advisories.dsm_advisory_verdict("DSM 7.4.0-90080", "sa_26_19")["note"]
assert "nas upgrade --dry-run" in advisories.dsm_advisory_verdict("DSM 7.3.1-86009 Update 5", "sa_26_19")["note"]
# only an Update on the installed build takes the pack route
assert advisories.update_gap_only("DSM 7.4.1-90080 Update 0")
assert advisories.update_gap_only("DSM 7.3.2-86009 Update 4")
assert advisories.update_gap_only("DSM 7.4.1-90080 Update 1")
assert not advisories.update_gap_only("DSM 7.4.1-90080 Update 2")
assert not advisories.update_gap_only("DSM 7.4.0-90080")
assert not advisories.update_gap_only("DSM 7.3.1-86009 Update 5")
assert not advisories.update_gap_only("DSM 7.1.1-42962 Update 9")
assert not advisories.update_gap_only("garbage")
# SA-26:18 (25 CVEs, same day as SA-26:19): DSM 7.4/7.3 only, same fixed releases as SA-26:19
for fw, want in (("DSM 7.4.1-90080", "vulnerable"), ("DSM 7.4.1-90080 Update 1", "patched"),
                 ("DSM 7.3.2-86009 Update 4", "vulnerable"), ("DSM 7.3.2-86009 Update 5", "patched"),
                 ("DSM 7.3.1-86009 Update 9", "vulnerable"), ("DSM 7.2.2-72806 Update 9", "not_affected"),
                 ("DSM 7.2.1-69057 Update 13", "not_affected"), ("DSM 7.5-1", "unknown")):
    got18 = advisories.dsm_advisory_verdict(fw, "sa_26_18")
    assert got18["status"] == want, (fw, got18)
assert len(advisories.SA_26_18["cves"]) == 25 and len(advisories.SA_26_19["cves"]) == 2  # the "27 vulnerabilities"
# not_affected never blocks the aggregate, and is named as such
agg = advisories.dsm_verdict("DSM 7.2.2-72806 Update 11")
assert agg["status"] == "patched" and agg["advisories"]["sa_26_18"]["status"] == "not_affected", agg
assert "SA-26:18 not affected" in advisories.dsm_detail("DSM 7.2.2-72806 Update 11", agg)
# advisories needing the same step share one note; the Update route still applies with SA-26:18 open
u0 = advisories.dsm_verdict("DSM 7.4.1-90080")
assert u0["note"].startswith("SA-26:18, SA-26:19: this build needs Update 1"), u0["note"]
assert "SA-26:20, SA-26:21: this build needs Update 2" in u0["note"], u0["note"]
assert advisories.update_gap_only("DSM 7.4.1-90080") and advisories.needed_update("DSM 7.4.1-90080") == 2
assert advisories.update_gap_only("DSM 7.2.2-72806 Update 9") and advisories.needed_update("DSM 7.2.2-72806 Update 9") == 11
# packages: SA-26:14 fixes are per DSM release line; SA-26:17 Plex
pv = advisories.package_verdict
assert pv("PHP7.4", "7.4.33-0122", "DSM 7.1.1-42962 Update 9")["status"] == "patched"      # the 7.0-7.1 build
assert pv("PHP7.4", "7.4.33-0120", "DSM 7.1.1-42962 Update 9")["status"] == "vulnerable"
assert pv("PHP7.4", "7.4.33-0122", "DSM 7.4.1-90080 Update 1")["fixed_in"] == "7.4.33-0131"
assert pv("Calendar", "2.4.8-10948", "DSM 7.1.1-42962")["status"] == "patched"
assert pv("MailStation", "30000002.3.19-0333", "DSM 6.2.4-25556 Update 8")["status"] == "patched"
assert pv("PHP8.0", "8.0.30-0104", "DSM 6.2.4-25556")["status"] == "unknown"               # no 6.2 build listed
assert pv("PHP7.3", "7.3.29-0001", "DSM 7.4.1-90080")["status"] == "no_fix"
assert pv("PlexMediaServer", "1.42.2.10156-720010156", "DSM 7.4.1-90080 Update 1") == {
    "advisory": "SA-26:17", "url": advisories.SA_26_17["url"], "status": "vulnerable",
    "fixed_in": "1.43.5.11079-720011079"}
assert pv("PlexMediaServer", "1.43.5.11079-700011079", "DSM 7.2.2-72806 Update 10")["status"] == "patched"
assert pv("PlexMediaServer", "1.43.5.11079-720011079", None)["status"] == "patched"
assert pv("SynoFinder", "1.9.0-0900", "DSM 7.4.1-90080") is None
# the Update pack route: needed_update is the highest Update closing every open advisory
assert advisories.needed_update("DSM 7.4.1-90080 Update 0") == 2
assert advisories.needed_update("DSM 7.3.2-86009 Update 4") == 6
assert advisories.needed_update("DSM 7.3.2-86009 Update 3") == 6
assert advisories.needed_update("DSM 7.2.2-72806 Update 9") == 11
assert advisories.needed_update("DSM 7.2.1-69057 Update 12") == 14
assert advisories.needed_update("DSM 7.4.1-90080 Update 1") == 2
assert advisories.needed_update("DSM 7.4.1-90080 Update 2") is None
assert advisories.needed_update("DSM 7.4.0-90080") is None
assert advisories.needed_update("DSM 7.3.1-86009 Update 5") is None
assert advisories.needed_update("DSM 7.1.1-42962 Update 9") is None
assert advisories.needed_update("garbage") is None
# two branch notes are joined as sentences, not with a stray ".;"
joined = advisories.dsm_verdict("DSM 7.1.1-42962 Update 9")["note"]
assert ".;" not in joined and joined.count("is not covered by SA-26:") == 2, joined
gap = advisories.dsm_verdict("DSM 7.3.2-86009 Update 4")
assert gap["status"] == "vulnerable" and "SA-26:19" in gap["note"] and "patched" != gap["status"]
# status JSON keeps sa_26_13 and does not call the box patched while SA-26:19 is open
class _Sys:
    def call(self, api, method, params=None, version=None, timeout=None):
        return {"ok": True, "data": {"model": "DS000", "firmware_ver": "DSM 7.3.2-86009 Update 4",
                                     "firmware_date": "2026-01-01", "up_time": "1:00:00",
                                     "time": "2026-11-11 12:00:00", "sys_temp": 40, "ram_size": 4096}}
lines, data = commands.status(_Sys(), cli.parse_args(["status"]))
assert data["sa_26_13"]["status"] == "patched" and data["sa_26_13"]["advisory"] == "SA-26:13"
assert data["sa_26_19"]["status"] == "vulnerable" and data["dsm_patch"]["status"] == "vulnerable"
assert data["sa_26_20"]["status"] == "vulnerable" and data["sa_26_21"]["status"] == "vulnerable"
text = "\n".join(lines)
assert "SA-26:13     patched" in text and "SA-26:19     vulnerable" in text
assert "DSM patch    vulnerable" in text and "DSM patch    patched" not in text
assert data["memory"] == {"installed_mb": 4096, "usable_mb": None}, data["memory"]  # no Utilization answer
# status: CPU and installed vs usable RAM (DS920+); DSM's API has no memory-module details, so none are printed
class _Sys920(_Sys):
    def call(self, api, method, params=None, version=None, timeout=None):
        if api == "SYNO.Core.System.Utilization":
            return {"ok": True, "data": {"memory": {"total_real": 3856556, "memory_size": 4194304}}}
        r = super().call(api, method, params, version, timeout)
        r["data"].update(cpu_vendor="INTEL", cpu_family="Celeron", cpu_series="J4125", cpu_cores="4",
                         cpu_clock_speed=1996)
        return r
lines, data = commands.status(_Sys920(), cli.parse_args(["status"]))
assert data["cpu"] == {"vendor": "INTEL", "family": "Celeron", "series": "J4125", "cores": "4", "clock_mhz": 1996}
assert data["memory"] == {"installed_mb": 4096, "usable_mb": 3766}, data["memory"]
assert "CPU          INTEL Celeron J4125, 4 cores, 1996 MHz" in lines, lines
assert "Memory       4096 MB installed, 3766 MB usable by DSM (memory modules: not reported by the DSM API)" in lines
# alert fires for an SA-26:19 gap and stays quiet when both advisories are patched
class _Alert:
    def __init__(self, fw):
        self.fw = fw
    def call_many(self, calls):
        out = []
        for c in calls:
            if c["api"] == "SYNO.Core.System":
                out.append({"ok": True, "data": {"firmware_ver": self.fw, "time": "2026-11-11 12:00:00",
                                                 "up_time": "1:00:00"}})
            elif c["api"] == "SYNO.Core.Security.Firewall":
                out.append({"ok": True, "data": {"enable_firewall": True}})
            else:
                out.append({"ok": True, "data": {}})
        return out
    def call(self, *a, **k):
        return {"ok": True, "data": {"items": [], "total": 0}}
from nas import alert
args = cli.parse_args(["alert", "--no-update"])
open_19 = [f for f in alert.alert(_Alert("DSM 7.3.2-86009 Update 4"), args)[1] if f["code"] == "dsm_unpatched"]
assert open_19 and "SA-26:19 vulnerable" in open_19[0]["message"] and "SA-26:13 patched" in open_19[0]["message"]
open_december = [f for f in alert.alert(_Alert("DSM 7.4.1-90080 Update 1"), args)[1] if f["code"] == "dsm_unpatched"]
assert open_december and "SA-26:20 vulnerable" in open_december[0]["message"]
assert "SA-26:21 vulnerable" in open_december[0]["message"]
closed = [f for f in alert.alert(_Alert("DSM 7.4.1-90080 Update 2"), args)[1] if f["code"] == "dsm_unpatched"]
assert closed == []
old = [f for f in alert.alert(_Alert("DSM 7.1.1-42962 Update 9"), args)[1] if f["code"] == "dsm_unpatched"]
assert old and "no_fix_for_branch" in old[0]["message"]
# dsm_behind compares the Update too, so latest_dsm=7.4.1-90080-1 flags Update 0 but not Update 1
from nas import config as _cfg
_saved = _cfg.get()["latest_dsm"]
_cfg.get()["latest_dsm"] = "7.4.1-90080-1"
behind = [f for f in alert.alert(_Alert("DSM 7.4.1-90080 Update 0"), args)[1] if f["code"] == "dsm_behind"]
assert behind and "7.4.1-90080-1" in behind[0]["message"], behind
assert [f for f in alert.alert(_Alert("DSM 7.4.1-90080 Update 1"), args)[1] if f["code"] == "dsm_behind"] == []
assert [f for f in alert.alert(_Alert("DSM 7.4.1-90080 Update 9"), args)[1] if f["code"] == "dsm_behind"] == []
_cfg.get()["latest_dsm"] = _saved
assert advisories.package_verdict("PHP7.4", "7.4.33-0120")["status"] == "vulnerable"
assert advisories.package_verdict("PHP7.4", "7.4.33-0131")["status"] == "patched"
assert advisories.package_verdict("PHP7.3", "7.3.0")["status"] == "no_fix"
assert advisories.package_verdict("FileStation", "1.0") is None

# the deploy payload carries code, a launcher and the config without secrets
import io
import json
import tarfile
from nas import config, selfmon
config.get()["credentials"]["password_command"] = "echo secret"
tar = tarfile.open(fileobj=io.BytesIO(selfmon._payload()))
names = tar.getnames()
assert "bin/nas" in names and "nas/cli.py" in names and "config.json" in names, names
deployed = tar.extractfile("config.json").read().decode()
assert "echo secret" not in deployed and not {"credentials", "webhook", "session"} & set(json.loads(deployed)), deployed
script = selfmon._run_script("/volume1/@nas-alert")
assert 'NAS_CONFIG="$D/app/config.json"' in script and script.rstrip().endswith("exit 0"), script
# deploy hardening: root dir shape, quoted paths, symlinked staging folder refused, per-run success marker
assert selfmon.ROOT_DIR_RE.match("/volume1/@nas-alert") and not selfmon.ROOT_DIR_RE.match("/volume1/@x; rm -rf /")
assert not selfmon.ROOT_DIR_RE.match("/volume1/files/app") and not selfmon.ROOT_DIR_RE.match("/tmp/@x")
inst = selfmon._install_script("ab" * 32, "e30=", "/volume1/@nas-alert", "/volume1/my share/.nas-cli-deploy", "f00d")
assert "S='/volume1/my share/.nas-cli-deploy'" in inst and '[ -L "$S" ]' in inst and 'echo "DEPLOY_OK f00d"' in inst

# alert --push wants https (http only for localhost)
from nas import alert
from nas.errors import NasError
for url, good in [("https://hooks.example.net/x", True), ("http://127.0.0.1:8080/x", True),
                  ("http://hooks.example.net/x", False), ("ftp://x", False)]:
    hook = os.path.join(_env.TMP, "hook.json")
    json.dump({"url": url, "header": "Authorization: Bearer x"}, open(hook, "w"))
    try:
        alert._push_config(type("A", (), {"push": hook, "state": os.path.join(_env.TMP, "b.json")}))
        assert good, url
    except NasError as e:
        assert not good and "https://" in str(e), (url, e)

# incident fix --upgrade: PreCheck notes stop the install unless confirmed on a terminal
import types
from nas import upgrade


class UpSession:
    backend_name = "password"

    def __init__(self):
        self.sent = []
        self.backend = types.SimpleNamespace()

    def call(self, api, method, params=None, version=None, timeout=None):
        self.sent.append((api, method))
        if api == "SYNO.Core.System":
            return {"ok": True, "data": {"model": "DS000", "firmware_ver": "DSM 7.1.1-42962 Update 9"}}
        if api == "SYNO.Core.Upgrade.PreCheck":
            return {"ok": False, "error": {"code": 5223, "errors": {"can_continue": True, "message": "<b>Note</b>"}}}
        return {"ok": True, "data": {}}

    def upload(self, *a, **kw):
        return {"ok": True, "data": {"buildnumber": 90080, "upgradetype": "patch", "reboot": True}}


pat = os.path.join(_env.TMP, "x.pat")
open(pat, "wb").write(b"x")
us = UpSession()
lines, data = upgrade.upgrade(us, types.SimpleNamespace(pat=pat, dry_run=False, yes=True, force=False, wait_only=False,
                                                         download_dir=_env.TMP, lang="enu", timeout=1,
                                                         ask_on_notes=True))
assert data["action"] == "precheck-notes-not-confirmed" and ("SYNO.Core.Upgrade", "start") not in us.sent, us.sent
assert ("SYNO.Core.Upgrade.Patch", "clean") in us.sent
# colors: status words and suggested commands on a terminal only
from nas import cli as _cli
_sample = "FAIL  firewall  off\n      -> nas incident fix --only firewall\n  FAIL  -> PASS  firewall   (changed)\nSummary: 4 PASS, 1 SKIP"
_tty = sys.stdout.isatty
_term = os.environ.get("TERM")
try:
    sys.stdout.isatty = lambda: True
    os.environ.pop("NO_COLOR", None)
    os.environ["TERM"] = "xterm-256color"  # TERM=dumb (CI, agent shells) turns colors off
    painted = _cli._paint(_sample)
    assert "\033[1;31mFAIL\033[0m" in painted and "\033[32mPASS\033[0m" in painted and "\033[2mSKIP\033[0m" in painted
    assert "\033[36m      -> nas incident fix --only firewall\033[0m" in painted and "\033[1m(changed)" in painted
    os.environ["NO_COLOR"] = "1"
    assert _cli._paint(_sample) == _sample
finally:
    os.environ.pop("NO_COLOR", None)
    if _term is None:
        os.environ.pop("TERM", None)
    else:
        os.environ["TERM"] = _term
    sys.stdout.isatty = _tty
assert _cli._paint(_sample) == _sample or sys.stdout.isatty(), "plain when stdout is not a terminal"
# `nas pkg list` survives an unreadable default install volume (DSM 4501 after that volume was removed)
from nas import manage as _manage


class _PkgSession:
    def call(self, api, method, params=None, version=None, timeout=None):
        if api == "SYNO.Core.Package":
            return {"ok": True, "data": {"packages": [{"id": "Tailscale", "version": "1.58.2-700058002",
                                                       "additional": {"status": "running", "startable": True,
                                                                      "installed_info": {"path": "/volume1/@appstore/Tailscale"}}}]}}
        return {"ok": False, "error": {"code": 4501}, "version": 1}


_pl, _pd = _manage.pkg(_PkgSession(), types.SimpleNamespace(action="list", pkg_id=None))
assert _pd["default_volume"] is None and _pd["packages"][0]["id"] == "Tailscale", _pd
assert "none set" in _pl[-1] and "4501" in _pl[-1], _pl
_vl, _vd = _manage.pkg(_PkgSession(), types.SimpleNamespace(action="default-volume", pkg_id=None))
assert _vd == {"default_volume": None} and "none set" in _vl[0], (_vl, _vd)


# default-volume VOL: 4502 ("space not ready", also as root) explained with the volume's state; a good set is read back
class _DefVolSession:
    def __init__(self, status, set_code=None):
        self.status, self.set_code, self.default, self.sent = status, set_code, None, []

    def call(self, api, method, params=None, version=None, timeout=None):
        self.sent.append((api, method, params))
        if api == "SYNO.Storage.CGI.Storage":
            return {"ok": True, "data": {"volumes": [{"id": "volume_1", "vol_path": "/volume1", "status": self.status}]}}
        if (api, method) == ("SYNO.Core.Package.Setting.Volume", "set"):
            if self.set_code:
                return {"ok": False, "error": {"code": self.set_code}, "version": 1}
            self.default = params["default_vol"]
            return {"ok": True, "data": None}
        if (api, method) == ("SYNO.Core.Package.Setting.Volume", "get"):
            return ({"ok": True, "data": {"default_vol": self.default}} if self.default else
                    {"ok": False, "error": {"code": 4501, "errors": {"volume_status": "unknown"}}, "version": 1})
        return {"ok": False, "error": {"code": 102}}


try:
    _manage.pkg(_DefVolSession("background_optimizing", 4502),
                types.SimpleNamespace(action="default-volume", pkg_id="/volume1"))
    raise AssertionError("4502 accepted")
except NasError as e:
    assert "4502" in str(e) and "background_optimizing" in str(e) and "--volume /volume1" in str(e), e
    assert "with one volume" in str(e) and "not a permission" in str(e), e
_dv = _DefVolSession("normal")
assert _manage.pkg(_dv, types.SimpleNamespace(action="default-volume", pkg_id="volume1"))[1] == {"default_volume": "/volume1"}
assert ("SYNO.Core.Package.Setting.Volume", "set", {"default_vol": "/volume1"}) in _dv.sent
class _InstallSession(_DefVolSession):
    def call(self, api, method, params=None, version=None, timeout=None):
        if api == "SYNO.Core.Package" and method == "list":
            return {"ok": True, "data": {"packages": []}}
        if api == "SYNO.Core.Package.Installation" and method == "install":
            self.sent.append((api, method, params))
            return {"ok": False, "error": {"code": 4500}, "version": 1}  # stop here: only the parameters matter
        return super().call(api, method, params, version, timeout)


_is = _InstallSession("normal")
try:  # no default volume (4501) and one volume: install goes to that volume, not volume_path null
    _manage.pkg(_is, types.SimpleNamespace(action="install", pkg_id="Git", volume=None, timeout=1))
except NasError:
    pass
assert [p["volume_path"] for a, m, p in _is.sent if m == "install"] == ["/volume1"], _is.sent
try:
    _manage.pkg(_DefVolSession("normal"), types.SimpleNamespace(action="default-volume", pkg_id="/volume9"))
    raise AssertionError("unknown volume accepted")
except NasError as e:
    assert "not a volume (have: /volume1)" in str(e), e
# pkg install: dependencies (the store entry's deppkgs) first; a too-old dependency, a missing one or a conflicting
# package stops before anything is installed; an install task that finishes without the package says why
from fakenas import PackageCenterSession  # noqa: E402
_manage.time.sleep = lambda s: None


def _install(sess, pid):
    return _manage.pkg(sess, types.SimpleNamespace(action="install", pkg_id=pid, volume=None, timeout=5))


def _installs(sess):
    return [p["name"] for a, m, p in sess.sent if m == "install"]


_pc = PackageCenterSession()
_il, _id = _install(_pc, "MailPlus-Server")
assert _installs(_pc) == ["Perl", "MailPlus-Server"] and _id["dependencies_installed"] == [
    {"id": "Perl", "version": "5.34.1-0301"}] and _id["version"] == "4.1.2-31787", (_pc.sent, _id)
assert _il[0].startswith("dependency Perl 5.34.1-0301 installed") and _il[-1].startswith("MailPlus-Server 4.1.2"), _il
for _have, _want in (({"Perl": "5.30.0-0100"}, "needs Perl >= 5.34.1-0300; Perl 5.30.0-0100 is installed"),
                     ({"Zarafa": "7.0-1"}, "conflicts with the installed Zarafa 7.0-1"),
                     ({"HighAvailability": "2.0.1-0100", "Perl": "5.34.1-0301"},
                      "conflicts with the installed HighAvailability 2.0.1-0100 (HighAvailability < 2.0.2-0125)")):
    _pc = PackageCenterSession(_have)
    try:
        _install(_pc, "MailPlus-Server")
        raise AssertionError(f"installed next to {_have}")
    except NasError as e:
        assert _want in str(e) and "nothing was installed" in str(e), e
    assert _installs(_pc) == [], _pc.sent
_pc = PackageCenterSession({"HighAvailability": "2.0.3-0001", "Perl": "5.34.1-0301"})  # newer HA: no conflict
assert _install(_pc, "MailPlus-Server")[1]["dependencies_installed"] == [] and _installs(_pc) == ["MailPlus-Server"]
_pc = PackageCenterSession()
try:
    _install(_pc, "Needy")
    raise AssertionError("installed without its dependency")
except NasError as e:
    assert "Needy needs Ghost, which is not in Package Center's list" in str(e) and _installs(_pc) == [], e
# the store list unreadable (or the package not in it): straight to the install, as before; the task finishes
# without the package and the error names the likely cause instead of a timeout
_manage.APPEAR_TIMEOUT = -1
_pc = PackageCenterSession(store_ok=False)
try:
    _install(_pc, "MailPlus-Server")
    raise AssertionError("no error when the package never appeared")
except NasError as e:
    assert "install task of MailPlus-Server finished, but MailPlus-Server is not in the package list" in str(e), e
    assert "dependency" in str(e) and "timed out" not in str(e), e
assert _installs(_pc) == ["MailPlus-Server"]
_pc = PackageCenterSession(store=[{"id": "Other", "version": "1.0-1", "deppkgs": {"Perl": ""}}])
try:  # a known store entry whose dependency is not installed: the message names it
    _manage._install_one(_pc, "Other", "/volume1", 5, _pc.store["Other"])
    raise AssertionError("no error")
except NasError as e:
    assert "Other needs Perl, which is not installed (nas pkg install Perl)" in str(e), e
# the plan: printed before anything is installed and returned as `planned`
import contextlib as _cl, io as _io  # noqa: E401,E402
_err = _io.StringIO()
with _cl.redirect_stderr(_err):
    _pd = _install(PackageCenterSession(), "MailPlus-Server")[1]
assert _pd["planned"] == ["Perl", "MailPlus-Server"] and "plan: install Perl, MailPlus-Server (dependencies first)" in \
    _err.getvalue(), (_pd, _err.getvalue())
# conditions: only '' / None mean any version; another string, an empty object or a non-object deppkgs /
# conflictpkgs stops before anything is installed; a dependency cycle too; and a conflict between two packages the
# plan would install
assert _manage._matches("1.0-1", None) and _manage._matches("1.0-1", "")
for _bad in (">=5.40", {}, ["x"]):
    try:
        _manage._matches("1.0-1", _bad)
        raise AssertionError(f"condition {_bad!r} accepted")
    except NasError as e:
        assert "version condition this tool does not know" in str(e), e
for _store, _want in (([{"id": "A", "version": "1-1", "deppkgs": ">=5.40"}], "deppkgs of A is not a list of packages"),
                      ([{"id": "A", "version": "1-1", "conflictpkgs": ["Z"]}], "conflictpkgs of A is not a list"),
                      ([{"id": "A", "version": "1-1", "deppkgs": {"B": "x>1"}}, {"id": "B", "version": "1-1"}],
                       "version condition this tool does not know"),
                      ([{"id": "A", "version": "1-1", "deppkgs": {"B": ""}},
                        {"id": "B", "version": "1-1", "deppkgs": {"C": ""}},
                        {"id": "C", "version": "1-1", "deppkgs": {"A": ""}}], "dependencies form a cycle (A -> B -> C -> A)"),
                      ([{"id": "A", "version": "1-1", "deppkgs": {"B": "", "C": ""}},
                        {"id": "B", "version": "1-1", "conflictpkgs": {"C": ""}}, {"id": "C", "version": "1-1"}],
                       "B conflicts with C 1-1 (C), which installing A would install too")):
    _pc = PackageCenterSession(store=_store)
    try:
        _install(_pc, "A")
        raise AssertionError(f"installed: {_store}")
    except NasError as e:
        assert _want in str(e) and "nothing was installed" in str(e) and _installs(_pc) == [], (_want, str(e))
# versions: upstream parts padded (7.1 == 7.1.0), then the build; an unknown condition stops
assert _manage._matches("1.2.1-0050", {">=": "1.2-0100"}) and _manage._version_cmp("7.1-0001", "7.1.0-0001") == 0
assert _manage._matches("5.34.1-0301", {">=": "5.34.1-0300"}) and not _manage._matches("5.34.1-0299", {">=": "5.34.1-0300"})
assert _manage._matches("2.0.1-0100", {"<": "2.0.2-0125"}) and not _manage._matches("2.0.10-0001", {"<": "2.0.2-0125"})
assert _manage._matches("1.0", "") and _manage._version_cmp("5.34.1", "5.34.1-0000") == 0
try:
    _manage._matches("1.0-1", {"!=": "1.0-1"})
    raise AssertionError("unknown operator accepted")
except NasError as e:
    assert "version condition" in str(e) and "nothing was installed" in str(e), e
# a shared dependency: the stricter condition counts too
_pc = PackageCenterSession(store=[{"id": "A", "version": "1-1", "deppkgs": {"C": {">=": "1-0"}, "B": ""}},
                                  {"id": "B", "version": "1-1", "deppkgs": {"C": {">=": "3-0"}}},
                                  {"id": "C", "version": "2-0"}])
try:
    _install(_pc, "A")
    raise AssertionError("C 2-0 accepted for C >= 3-0")
except NasError as e:
    assert "B needs C >= 3-0; Package Center offers C 2-0" in str(e) and _installs(_pc) == [], e
# a deep tree (5 levels, a shared dependency): every package once, each after all it needs; an installed dependency
# that satisfies its condition is left out and named; --dry-run prints the plan and installs nothing
_deep = [{"id": "MailClient", "dname": "Synology MailPlus", "version": "3.2-1",
          "deppkgs": {"SynologyApplicationService": "", "PHP8.2": ""}},
         {"id": "SynologyApplicationService", "dname": "Synology Application Service", "version": "1.8-1",
          "deppkgs": {"Node.js_v26": {">=": "26.0-1"}}},
         {"id": "Node.js_v26", "dname": "Node.js v26", "version": "26.1-1", "deppkgs": {"Lib4": ""}},
         {"id": "Lib4", "version": "4-1", "deppkgs": {"Lib5": "", "Perl": ""}},
         {"id": "Lib5", "version": "5-1", "deppkgs": {"Perl": ""}},
         {"id": "PHP8.2", "dname": "PHP 8.2", "version": "8.2-1", "deppkgs": {"Lib5": ""}},
         {"id": "Perl", "dname": "Perl", "version": "5.34.1-0301"},
         {"id": "MailPlus-Server", "dname": "Synology MailPlus Server", "version": "4.1.2-31787"}]
_pc = PackageCenterSession({"Perl": "5.34.1-0301"}, store=_deep)
_err = _io.StringIO()
with _cl.redirect_stderr(_err):
    _il, _id = _install(_pc, "MailClient")
_want = ["Lib5", "Lib4", "Node.js_v26", "SynologyApplicationService", "PHP8.2", "MailClient"]
assert _installs(_pc) == _want and _id["planned"] == _want, (_installs(_pc), _id)
assert _id["installed_already"] == [{"id": "Perl", "version": "5.34.1-0301"}], _id
assert "installed already: Perl 5.34.1-0301" in _err.getvalue() and len(_id["dependencies_installed"]) == 5, _err.getvalue()
_pc = PackageCenterSession({"Perl": "5.34.1-0301"}, store=_deep)
_dl, _dd = _manage.pkg(_pc, types.SimpleNamespace(action="install", pkg_id="MailClient", volume="/volume1", timeout=5,
                                                  dry_run=True))
assert _dd["dry_run"] and _dd["planned"] == _want and _installs(_pc) == [] and _dl[-1].startswith("Dry run"), _dd
assert _dl[0].startswith("plan: install Lib5, Lib4, Node.js_v26") and "volume /volume1" in _dl[0], _dl
try:
    _manage.pkg(_pc, types.SimpleNamespace(action="list", pkg_id=None, dry_run=True))
    raise AssertionError("--dry-run accepted for list")
except NasError as e:
    assert "--dry-run goes with nas pkg install" in str(e), e
# an ID that is a display name: the IDs whose name matches are suggested and nothing is installed
for _ref, _ids in (("Synology MailPlus", ["MailClient", "MailPlus-Server"]), ("mailplus", ["MailClient",
                                                                                         "MailPlus-Server"]),
                   ("node.js", ["Node.js_v26"])):
    _pc = PackageCenterSession(store=_deep)
    try:
        _install(_pc, _ref)
        raise AssertionError(f"{_ref} installed")
    except NasError as e:
        assert all(f"{i} (" in str(e) for i in _ids) and "nothing was installed" in str(e) and _installs(_pc) == [], e
assert _manage._named({p["id"]: p for p in _deep}, "Synology MailPlus")[0] == "MailClient"
# the store list times out: the install goes ahead as before
_pc = PackageCenterSession({"Perl": "5.34.1-0301"})
_real = _pc.call
_pc.call = lambda a, m, params=None, version=None, timeout=None: (_ for _ in ()).throw(NasError("timed out")) if a.endswith(
    "Package.Server") else _real(a, m, params, version, timeout)
assert _install(_pc, "MailPlus-Server")[1]["dependencies_installed"] == [] and _installs(_pc) == ["MailPlus-Server"]
# the main package fails after its dependency went in: the message says what was installed
_pc = PackageCenterSession()
_real2 = _pc.call
_pc.call = lambda a, m, params=None, version=None, timeout=None: {"ok": False, "error": {"code": 4500}, "version": 1} if (
    m == "install" and params["name"] == "MailPlus-Server") else _real2(a, m, params, version, timeout)
try:
    _install(_pc, "MailPlus-Server")
    raise AssertionError("no error")
except NasError as e:
    assert "code 4500" in str(e) and "installed before it: Perl 5.34.1-0301" in str(e), e

# api --batch: one session, calls in order, one JSON line each; writes need --allow-write before anything is sent
import tempfile  # noqa: E402
from nas.errors import InputRequired  # noqa: E402


class _Raw:
    def __init__(self):
        self.sent = []

    def call(self, api, method, params=None, version=None, timeout=None):
        self.sent.append((api, method, version, params))
        if api == "SYNO.Gone":
            raise NasError("SYNO.Gone: timed out")
        if method == "get_broken":
            return {"ok": False, "error": {"code": 103}, "version": version}
        return {"ok": True, "data": {"echo": params}, "version": version or 1}


def _batch_file(calls):
    fd, path = tempfile.mkstemp(dir=_env.TMP, suffix=".json")
    with os.fdopen(fd, "w") as f:
        f.write(calls if isinstance(calls, str) else json.dumps(calls))
    return path


def _api(sess, *argv):
    out = commands.raw_api(sess, cli.parse_args(["api", *argv]))
    return out if len(out) == 3 else (out[0], out[1], 0)


_r = _Raw()
_f = _batch_file([{"api": "SYNO.A", "method": "get", "version": 2, "params": {"id": 7}}, {"api": "SYNO.Gone", "method": "list"},
                  {"api": "SYNO.A", "method": "get_broken"}, {"api": "SYNO.A", "method": "list"}])
lines, data, rc = _api(_r, "--batch", _f)
assert rc == 1 and data["failed"] == 2 and [x["ok"] for x in data["results"]] == [True, False, False, True], data
assert _r.sent[0] == ("SYNO.A", "get", 2, {"id": 7}) and len(_r.sent) == 4, _r.sent
assert [json.loads(l)["method"] for l in lines] == ["get", "list", "get_broken", "list"] and "timed out" in json.loads(lines[1])["error"]
assert data["results"][0]["data"] == {"echo": {"id": 7}} and "103" in data["results"][2]["error"], data
_r = _Raw()
_f = _batch_file([{"api": "SYNO.A", "method": "get"}, {"api": "SYNO.A", "method": "set", "params": {"x": 1}}])
try:
    _api(_r, "--batch", _f)
    raise AssertionError("a write went through without --allow-write")
except InputRequired as e:
    assert "SYNO.A set" in str(e) and "--allow-write" in str(e) and _r.sent == [], e
lines, data, rc = _api(_r, "--batch", _f, "--allow-write")
assert rc == 0 and [m for _, m, _, _ in _r.sent] == ["get", "set"], _r.sent
for bad, want in (("[]", "a JSON list"), ("{not json", "--batch"), ([{"api": "SYNO.A"}], "entry 1 is not"),
                  ([{"api": "SYNO.A", "method": "get", "version": "2"}], "entry 1 is not"),
                  ([{"api": "SYNO.A", "method": "get", "extra": 1}], "entry 1 is not"),
                  ([{"api": "SYNO.A", "method": "get"}] * (commands.BATCH_MAX + 1), "at most")):
    try:
        _api(_Raw(), "--batch", _batch_file(bad))
        raise AssertionError(f"accepted {bad!r}")
    except NasError as e:
        assert want in str(e), (want, str(e))
for argv, want in ((["--batch", _f, "SYNO.A", "get"], "no NAME, METHOD"), ([], "usage: nas api")):
    try:
        _api(_Raw(), *argv)
        raise AssertionError(argv)
    except NasError as e:
        assert want in str(e), (want, str(e))
# parameter names that are the request's own fields (api, method, version, _sid, SynoToken) never reach DSM: refused
# by nas api, --batch, every backend's call_many (Session), and the password backend sets its own fields last
from nas import backends  # noqa: E402
for kv in ("api=SYNO.Core.FileServ.SMB", "method=set", "Version=2", "_sid=x", "SynoToken=x", "synotoken=x"):
    _r = _Raw()
    try:
        _api(_r, "SYNO.Core.System", "info", kv)
        raise AssertionError(kv)
    except NasError as e:
        assert "request's own fields" in str(e) and _r.sent == [], (kv, e)
try:
    _api(_Raw(), "--batch", _batch_file([{"api": "SYNO.A", "method": "get", "params": {"method": "set"}}]))
    raise AssertionError("batch with params.method")
except NasError as e:
    assert "entry 1: parameter name(s) method" in str(e), e
_inner = types.SimpleNamespace(name="password", call_many=lambda calls: [{"ok": True, "data": None, "version": 1}])
_sess = backends.Session(_inner)
assert _sess.call("SYNO.A", "get", params={"x": 1})["ok"]
try:
    _sess.call("SYNO.A", "get", params={"api": "SYNO.B"})
    raise AssertionError("Session sent a reserved parameter")
except NasError as e:
    assert "request's own fields" in str(e), e
_pb = object.__new__(backends.PasswordBackend)
_pb._sid, _pb.session_kind, _seen = "SID", "login", []
_pb._api_info = lambda: {"SYNO.A": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1, "requestFormat": "JSON"}}
_pb._http = lambda path, fields, timeout=60: _seen.append(dict(fields)) or {"success": True, "data": {}}
assert _pb.call_many([{"api": "SYNO.A", "method": "get", "version": 1, "params": {"x": 1}}])[0]["ok"]
assert (_seen[0]["api"], _seen[0]["method"], _seen[0]["version"], _seen[0]["_sid"]) == ("SYNO.A", "get", "1", "SID")
try:
    _pb.call_many([{"api": "SYNO.A", "method": "get", "version": 1, "params": {"_sid": "OTHER"}}])
    raise AssertionError("the password backend sent a reserved parameter")
except NasError:
    assert len(_seen) == 1
print(f"offline checks ok (python {sys.version.split()[0]})")
