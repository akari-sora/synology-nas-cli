"""`pkg`, `volume`, `beep` and `tailscale`: thin wrappers over the DSM calls the
Package Center, Storage Manager, Control Panel and the Tailscale package UI make.

Each returns (lines, data) like the commands in commands.py."""

from __future__ import annotations

import json
import re
import sys
import time
import urllib.parse

from .backends import NasError
from .commands import BEEP_API, _t, beep_line, beep_state, need, part
from .ioc import clean

# --- pkg ------------------------------------------------------------------

_PKG_ADDITIONAL = ["status", "installed_info", "startable", "dsm_apps", "install_type"]


def _packages(s) -> dict[str, dict]:
    d = need("SYNO.Core.Package", s.call("SYNO.Core.Package", "list", version=2,
                                          params={"additional": _PKG_ADDITIONAL}))
    out = {}
    for p in d.get("packages", []):
        a = p.get("additional") or {}
        path = (a.get("installed_info") or {}).get("path") or ""
        out[p["id"]] = {
            "id": p["id"], "name": p.get("name"), "version": p.get("version"),
            "status": a.get("status"), "startable": a.get("startable"),
            "install_type": a.get("install_type") or "", "path": path,
            "volume": "/" + path.split("/")[1] if path.startswith("/volume") else "system",
            "dsm_apps": (a.get("dsm_apps") or "").strip(),
        }
    return out


def _wait(fn, timeout: float, interval: float = 3.0, what: str = ""):
    deadline = time.time() + timeout
    while True:
        v = fn()
        if v:
            return v
        if time.time() > deadline:
            raise NasError(f"timed out after {timeout:.0f}s waiting for {what}")
        time.sleep(interval)


APPEAR_TIMEOUT = 120  # seconds a finished install task may take to show the package in the list


def _version_cmp(a, b) -> int:
    """Synology package versions ('5.34.1-0300' = upstream 5.34.1, build 0300): upstream parts compared number by
    number (missing parts count as 0, so 7.1 == 7.1.0), then the build. -1, 0 or 1. Only the digits count: a
    pre-release tag ('1.0beta2', '2.0-rc1') is not ordered before its release (Package Center's store entries have
    none)."""
    def key(v):
        up, sep, build = str(v or "").rpartition("-")
        if not sep:
            up, build = build, ""
        b = re.findall(r"\d+", build)
        return [int(x) for x in re.findall(r"\d+", up)], int(b[0]) if b else 0
    (ua, ba), (ub, bb) = key(a), key(b)
    n = max(len(ua), len(ub))
    ka, kb = (ua + [0] * (n - len(ua)), ba), (ub + [0] * (n - len(ub)), bb)
    return (ka > kb) - (ka < kb)


_OPS = {">=": lambda c: c >= 0, ">": lambda c: c > 0, "<=": lambda c: c <= 0, "<": lambda c: c < 0,
        "=": lambda c: c == 0, "==": lambda c: c == 0}


def _matches(version, cond) -> bool:
    """A store condition (deppkgs / conflictpkgs value): '' or None = any version, or {op: version, ...}."""
    if cond is None or cond == "":
        return True
    unknown = [op for op in cond if op not in _OPS] if isinstance(cond, dict) else [cond]
    if unknown or not cond:
        raise NasError(f"Package Center gives a version condition this tool does not know ({clean(cond, 120)}); "
                       "install the package in Package Center; nothing was installed")
    return all(_OPS[op](_version_cmp(version, v)) for op, v in cond.items())


def _cond(name: str, cond) -> str:
    return clean(name + "".join(f" {op} {v}" for op, v in cond.items()) if isinstance(cond, dict) else name, 120)


def _store(s) -> dict | None:
    """Package Center's entries by id (SYNO.Core.Package.Server list v2, stable over beta), None when unreadable."""
    try:
        d, _ = part("SYNO.Core.Package.Server", s.call("SYNO.Core.Package.Server", "list", version=2, timeout=120))
    except NasError as e:  # timeout or HTTP failure: the install goes ahead without the dependency check
        if type(e) is not NasError:
            raise
        return None
    if not isinstance(d, dict):
        return None
    return {p["id"]: p for p in (d.get("beta_packages") or []) + (d.get("packages") or [])
            if isinstance(p, dict) and p.get("id")}


def _deps(pid: str, entry: dict, field: str) -> dict:
    """deppkgs / conflictpkgs of a store entry: None or a {name: condition} object."""
    v = entry.get(field)
    if v in (None, "", {}):
        return {}
    if not isinstance(v, dict):
        raise NasError(f"Package Center's {field} of {clean(pid, 64)} is not a list of packages ({clean(v, 120)}); "
                       "install it in Package Center; nothing was installed")
    return v


def _install_plan(pid: str, store: dict, installed: dict, kept: list | None = None) -> list:
    """_install_order, then each planned package's conflictpkgs against the other planned packages."""
    order = _install_order(pid, store, installed, kept=kept)
    for x in order:
        for other, cond in _deps(x, store[x], "conflictpkgs").items():
            if other != x and other in order and _matches(store[other].get("version"), cond):
                raise NasError(f"{clean(x, 64)} conflicts with {clean(other, 64)} "
                               f"{clean(store[other].get('version'), 40)} ({_cond(other, cond)}), which installing "
                               f"{clean(pid, 64)} would install too; nothing was installed")
    return order


def _install_order(pid: str, store: dict, installed: dict, path: list | None = None, order: list | None = None,
                   kept: list | None = None) -> list:
    """Packages to install for `pid`: the whole deppkgs tree, leaves first (a dependency before every package that
    needs it, each once). Installed dependencies whose version satisfies the condition are left out and listed in
    `kept`. Stops, naming the package, when a dependency is installed but too old, is not in Package Center, when
    the dependencies form a cycle, or when an installed package conflicts."""
    path = [] if path is None else path  # packages whose dependencies are being planned (cycle check)
    order = [] if order is None else order
    kept = [] if kept is None else kept
    if pid in path:
        raise NasError("Package Center's dependencies form a cycle (" + " -> ".join(clean(x, 64) for x in path + [pid])
                       + "); install them in Package Center; nothing was installed")
    entry = store[pid]
    for other, cond in _deps(pid, entry, "conflictpkgs").items():
        if other in installed and _matches(installed[other]["version"], cond):
            raise NasError(f"{clean(pid, 64)} conflicts with the installed {clean(other, 64)} "
                           f"{clean(installed[other]['version'], 40)} ({_cond(other, cond)}): Package Center does not "
                           "install it next to that; nothing was installed")
    path.append(pid)
    for dep, cond in _deps(pid, entry, "deppkgs").items():
        if dep in installed:
            if not _matches(installed[dep]["version"], cond):
                raise NasError(f"{clean(pid, 64)} needs {_cond(dep, cond)}; {clean(dep, 64)} "
                               f"{clean(installed[dep]['version'], 40)} is installed: update {clean(dep, 64)} in "
                               "Package Center first; nothing was installed")
            if dep not in kept:
                kept.append(dep)
            continue
        if dep not in store:
            raise NasError(f"{clean(pid, 64)} needs {_cond(dep, cond)}, which is not in Package Center's list for "
                           "this NAS; nothing was installed")
        if not _matches(store[dep].get("version"), cond):  # also when another package asked for it already
            raise NasError(f"{clean(pid, 64)} needs {_cond(dep, cond)}; Package Center offers {clean(dep, 64)} "
                           f"{clean(store[dep].get('version'), 40)}; nothing was installed")
        if dep in order:  # planned already for another package
            continue
        _install_order(dep, store, installed, path, order, kept)
    path.pop()
    order.append(pid)
    return order


def _norm(text) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def _named(store: dict, ref: str) -> list:
    """Store IDs whose ID or display name (dname, e.g. "Synology MailPlus" for MailClient) matches `ref` without case,
    spaces or punctuation: equal names first, then names that contain it."""
    q = _norm(ref)
    if not q:
        return []
    exact = [i for i, p in store.items() if q in (_norm(i), _norm(p.get("dname")))]
    part_ = [i for i, p in store.items() if i not in exact and (q in _norm(p.get("dname")) or q in _norm(i))]
    return sorted(exact, key=str.lower) + sorted(part_, key=str.lower)


def _install_one(s, pid: str, vol: str, timeout: float, entry: dict | None) -> dict:
    need("SYNO.Core.Package.Installation", s.call("SYNO.Core.Package.Installation", "install", version=1, params={
        "name": pid, "blqinst": True, "volume_path": vol, "is_syno": True, "beta": False,
        "installrunpackage": True}))
    task = f"@SYNOPKG_DOWNLOAD_{pid}"

    def done():
        r = s.call("SYNO.Core.Package.Installation", "status", version=1, params={"task_id": task})
        d, e = part("SYNO.Core.Package.Installation", r)
        if d and d.get("finished"):
            code = (d.get("error") or {}).get("code")
            if code:
                raise NasError(f"install of {pid} failed: code {code}")
            return True
        stage = (d.get("last_stage") or d.get("progress")) if d else e
        print(f"  installing {pid}… {stage}", file=sys.stderr)
        return False

    _wait(done, timeout, interval=5, what=f"{pid} download/install")
    deadline = time.time() + APPEAR_TIMEOUT
    while True:
        pk = _packages(s)
        if pid in pk:
            return pk[pid]
        if time.time() > deadline:
            break
        time.sleep(3)
    deps = (entry or {}).get("deppkgs") or {}
    deps = deps if isinstance(deps, dict) else {}
    missing = [d for d, c in deps.items() if d not in pk or not _matches(pk[d]["version"], c)]
    if missing:
        why = (f"{clean(pid, 64)} needs {', '.join(_cond(d, deps[d]) for d in missing)}, which is not installed "
               f"(nas pkg install {clean(missing[0], 64)})")
    elif entry is None:
        why = ("the likely cause is a dependency that is not installed or a conflicting package: Package Center "
               "drops such an install without an error (MailPlus-Server needs Perl, for example); Package Center "
               "in DSM names it")
    else:
        why = "Package Center in DSM shows why"
    raise NasError(f"the install task of {pid} finished, but {pid} is not in the package list after "
                   f"{APPEAR_TIMEOUT} s: {why}")


def _default_volume(s):
    """DSM's default package install volume, or None when none is set.

    DSM answers code 4501 when it has no default, e.g. after the volume it
    pointed at was removed; that is a state to report, not a failure.
    """
    r = s.call("SYNO.Core.Package.Setting.Volume", "get", version=1)
    if not r.get("ok") and (r.get("error") or {}).get("code") == 4501:
        return None
    return need("SYNO.Core.Package.Setting.Volume", r).get("default_vol")


def pkg(s, args):
    act = args.action
    if getattr(args, "dry_run", False) and act != "install":
        raise NasError("--dry-run goes with nas pkg install")
    if act == "list":
        pk = _packages(s)
        lines = [f"{'id':<20} {'version':<18} {'status':<8} {'volume':<9} startable"]
        for p in sorted(pk.values(), key=lambda p: p["id"].lower()):
            lines.append(f"{_t(p['id']):<20} {_t(p['version']):<18} {_t(p['status']):<8} {_t(p['volume']):<9} "
                         f"{'yes' if p['startable'] else 'no'}")
        try:
            dv = _default_volume(s)
            lines.append(f"default install volume: {dv}" if dv else
                         "default install volume: none set (DSM 4501); set one with `nas pkg default-volume /volumeN`")
        except NasError as e:  # the package list still stands
            dv = None
            lines.append(f"default install volume: unavailable ({e})")
        return lines, {"packages": list(pk.values()), "default_volume": dv}

    if act == "default-volume":
        if args.pkg_id:
            vol = "/" + args.pkg_id.strip("/")
            vols = {v["path"]: v for v in _volumes(s) if v["path"]}
            if vol not in vols:
                raise NasError(f"{vol} is not a volume (have: {', '.join(sorted(vols)) or 'none'})")
            r = s.call("SYNO.Core.Package.Setting.Volume", "set", version=1, params={"default_vol": vol})
            if not r.get("ok") and (r.get("error") or {}).get("code") == 4502:
                # Package Center's "space not ready" (pkgmgr_space_not_ready). Root (synowebapi) gets the same
                # answer, so it is not a permission. Seen on a single-volume DS920+ while the volume was
                # background_optimizing; the cause is not confirmed (the Settings dialog hides the field when
                # there is one volume). Storage Manager's status is the clue to print.
                st = vols[vol]["status"]
                raise NasError(f"DSM refused {vol} as the default install volume: code 4502, Package Center's "
                               f"\"space not ready\" (also as root, so not a permission). Storage Manager reports "
                               f"{vol} as {st}" + ("; try again when `nas storage` shows it normal" if st != "normal"
                                                  else "")
                               + (" (with one volume, Package Center may not use a default volume at all)"
                                  if len(vols) == 1 else "")
                               + f". Installs still work with `nas pkg install ID --volume {vol}`.")
            need("SYNO.Core.Package.Setting.Volume", r)
        cur = _default_volume(s)
        return [f"default install volume: {cur}" if cur else
                "default install volume: none set (DSM 4501); set one with `nas pkg default-volume /volumeN`"], \
            {"default_volume": cur}

    if not args.pkg_id:
        raise NasError(f"`nas pkg {act}` needs a package ID (see `nas pkg list`)")
    pid = args.pkg_id

    if act in ("start", "stop"):
        pk = _packages(s)
        if pid not in pk:
            raise NasError(f"{pid} is not installed")
        need("SYNO.Core.Package.Control", s.call("SYNO.Core.Package.Control", act, version=1, params={"id": pid}))
        want = "running" if act == "start" else "stop"
        st = _wait(lambda: (_packages(s).get(pid) or {}).get("status") == want and want,
                   args.timeout, what=f"{pid} to be {want}")
        return [f"{pid}: {st}"], {"id": pid, "status": st}

    if act == "install":
        installed = _packages(s)
        if pid in installed:
            raise NasError(f"{pid} is already installed")
        vol = args.volume or _default_volume(s)
        if not vol:  # no default (DSM 4501): the only volume, else ask
            paths = [v["path"] for v in _volumes(s) if v["path"]]
            if len(paths) != 1:
                raise NasError("no default install volume is set: pass --volume /volumeN")
            vol = paths[0]
        # Package Center installs dependencies (deppkgs) first; the install task of a package whose dependency is
        # missing "finishes" without an error and without the package. An unreadable store list (offline NAS) or a
        # package that is not in it (another source) goes straight to the install, as before.
        store = _store(s)
        if store and pid not in store and _named(store, pid):
            raise NasError(f"no package with the ID {clean(pid, 64)!r} in Package Center; IDs whose name matches: "
                           + ", ".join(f"{clean(i, 64)} ({clean(store[i].get('dname') or '-', 80)})"
                                       for i in _named(store, pid)[:8])
                           + " (nas pkg install ID); nothing was installed")
        kept = []
        order = _install_plan(pid, store, installed, kept) if store and pid in store else [pid]
        have = [{"id": k, "version": installed[k]["version"]} for k in kept]
        plan = (f"plan: install {', '.join(order)}" + (" (dependencies first)" if len(order) > 1 else "")
                + ("; installed already: " + ", ".join(f"{x['id']} {x['version']}" for x in have) if have else ""))
        if getattr(args, "dry_run", False):
            return ([f"{plan}; volume {vol}", "Dry run: nothing was installed."],
                    {"id": pid, "planned": order, "installed_already": have, "volume": vol, "dry_run": True})
        print(f"  {plan}", file=sys.stderr)
        lines, deps = [], []
        for x in order:
            if x != pid:
                print(f"  {pid} needs {x}: installing it first", file=sys.stderr)
            try:
                p = _install_one(s, x, vol, args.timeout, (store or {}).get(x))
            except NasError as e:
                if not deps or type(e) is not NasError:
                    raise
                raise NasError(f"{e} (installed before it: "
                               + ", ".join(f"{d['id']} {d['version']}" for d in deps) + ")")
            if x != pid:
                deps.append({"id": x, "version": p["version"]})
                lines.append(f"dependency {x} {p['version']} installed at {p['path']} ({p['status']})")
        lines.append(f"{pid} {p['version']} installed at {p['path']} ({p['status']})")
        return lines, dict(p, dependencies_installed=deps, planned=order, installed_already=have)

    if act == "uninstall":
        pk = _packages(s)
        if pid not in pk:
            raise NasError(f"{pid} is not installed")
        g = need("SYNO.Core.Package", s.call("SYNO.Core.Package", "get", version=1,
                                              params={"id": pid, "additional": ["uninstall_pages"]}))
        pages = (g.get("additional") or {}).get("uninstall_pages")
        if isinstance(pages, str):
            try:
                pages = json.loads(urllib.parse.unquote(pages))
            except ValueError:
                pages = None
        keys = [sub["key"] for page in (pages or []) for item in page.get("items", [])
                if item.get("type") == "multiselect" for sub in item.get("subitems", []) if sub.get("key")]
        params = {"id": pid, "dsm_apps": pk[pid]["dsm_apps"]}
        if pages:
            # The wizard sends extra_values as Ext.encode(obj); with the JSON
            # request format that becomes a JSON string containing JSON.
            params["extra_values"] = json.dumps(json.dumps({k: bool(args.remove_data) for k in keys}))
        need("SYNO.Core.Package.Uninstallation",
             s.call("SYNO.Core.Package.Uninstallation", "uninstall", version=1, params=params, timeout=600))
        _wait(lambda: pid not in _packages(s), args.timeout, what=f"{pid} to disappear from the package list")
        note = f" (wizard options {', '.join(keys)} = {bool(args.remove_data)})" if keys else ""
        return [f"{pid} uninstalled{note}"], {"id": pid, "uninstalled": True, "wizard_keys": keys,
                                              "remove_data": bool(args.remove_data)}

    raise NasError(f"unknown pkg action {act!r}")


# --- volume ---------------------------------------------------------------

def _volumes(s) -> list[dict]:
    st = need("SYNO.Storage.CGI.Storage", s.call("SYNO.Storage.CGI.Storage", "load_info", version=1))
    out = []
    for v in st.get("volumes", []):
        out.append({"id": v.get("id"), "path": v.get("vol_path"), "status": v.get("status"),
                    "fs": v.get("fs_type"), "atime": v.get("atime_opt"), "desc": v.get("vol_desc") or "",
                    "pool": v.get("pool_path")})
    return out


def _capacity_warn(s, vol_path: str | None):
    if not vol_path:  # a crashed volume has no mount path to ask about
        return None
    d, _ = part("SYNO.Core.Storage.Volume", s.call("SYNO.Core.Storage.Volume", "conf_get", version=1,
                                                   params={"volume_path": vol_path}))
    return (d or {}).get("capacity_warn_percent")


def volume(s, args):
    vols = _volumes(s)
    if args.action == "list":
        lines = []
        for v in vols:
            v["capacity_warn_percent"] = _capacity_warn(s, v["path"])
            lines.append(f"{_t(v['id']):<10} {_t(v['path']):<9} {_t(v['status']):<10} {_t(v['fs']):<6} "
                         f"atime {_t(v['atime']):<9} capacity warning "
                         + (f"{v['capacity_warn_percent']}%" if v["capacity_warn_percent"] is not None else "-"))
        return lines, {"volumes": vols}

    if args.action == "atime":
        if not args.volume_id or not args.mode:
            raise NasError("usage: nas volume atime VOLUME_ID {noatime|relatime}")
        v = next((x for x in vols if args.volume_id in (x["id"], x["path"])), None)
        if not v:
            raise NasError(f"no volume {args.volume_id!r} (have: {', '.join(x['id'] for x in vols)})")
        warn = _capacity_warn(s, v["path"])
        if warn is None:
            raise NasError(f"could not read capacity_warn_percent of {v['path']}; not changing anything")
        need("SYNO.Storage.CGI.Volume", s.call("SYNO.Storage.CGI.Volume", "set_setting", version=1, params={
            "space_id": v["id"], "desc": v["desc"], "atime_opt": args.mode, "capacity_warn_percent": int(warn)}))
        now = next(x for x in _volumes(s) if x["id"] == v["id"])
        return ([f"{v['id']}: atime {v['atime']} → {now['atime']} (capacity warning kept at {warn}%)"],
                {"id": v["id"], "before": v["atime"], "after": now["atime"], "capacity_warn_percent": warn})

    raise NasError(f"unknown volume action {args.action!r}")


# --- beep -----------------------------------------------------------------

def beep(s, args):
    """status: why the NAS beeps. off: what Control Panel's "Beep off" button sends (admin_center.js onBeepOff):
    stop_beep v1 without parameters. It silences the current beep; the alarm settings stay as they are.
    stop_beep is not a read method (`api` / MCP `api_read` refuse it); this command sends it on purpose."""
    before = beep_state(need(BEEP_API, s.call(BEEP_API, "get", version=1)))
    if args.action == "status":
        lines = [f"Beep         {beep_line(before)}",
                 "Alarms on    " + (", ".join(before["alarms_on"]) or "none")]
        return lines, before
    need(BEEP_API, s.call(BEEP_API, "stop_beep", version=1))
    after = beep_state(need(BEEP_API, s.call(BEEP_API, "get", version=1)))
    was = f"{before['text']} ({before['reason']})" if before["beeping"] else "no beep reason was reported"
    lines = [f"Beep stopped; it was: {was}. Alarm settings unchanged."]
    if after["beeping"]:
        lines.append(f"DSM still reports a beep reason: {after['reason']} (it beeps again on the next event)")
    if before["storage"]:
        lines.append("The cause is still there: nas storage")
    return lines, dict(after, stopped=True, before=before)


# --- tailscale ------------------------------------------------------------

_TS = "/webman/3rdparty/Tailscale/index.cgi"


def _ts_data(s, timeout: float = 30):
    st, hdr, body, cookies = s.http_raw(_TS + "/api/data", timeout=timeout)
    if st == 404:
        raise NasError("Tailscale web UI not found (package not installed or not running? `nas pkg list`)")
    if st != 200:
        raise NasError(f"Tailscale /api/data: HTTP {st}")
    try:
        data = json.loads(body)
    except ValueError:
        raise NasError("Tailscale /api/data: not JSON (DSM session not accepted?)")
    return data, hdr, cookies


def tailscale(s, args):
    data, hdr, cookies = _ts_data(s)
    summary = {k: data.get(k) for k in ("Status", "DeviceName", "TailnetName", "DomainName", "IPv4", "IPv6",
                                        "TUNMode", "KeyExpiry", "KeyExpired", "IPNVersion", "RunningSSHServer")}
    summary["LoginName"] = (data.get("Profile") or {}).get("LoginName")
    if args.action == "status":
        lines = [
            f"Status       {summary['Status']}  (Tailscale {summary['IPNVersion']}, "
            f"{'TUN' if summary['TUNMode'] else 'userspace networking'})",
            f"Device       {summary['DeviceName'] or '-'}  tailnet {summary['TailnetName'] or '-'}  "
            f"login {summary['LoginName'] or '-'}",
            f"Addresses    {summary['IPv4']}  {summary['IPv6']}",
            f"Key expiry   {summary['KeyExpiry'] or '-'}" + ("  (EXPIRED)" if summary["KeyExpired"] else ""),
        ]
        return lines, summary

    if args.action == "login-url":
        if summary["Status"] == "Running" and not args.force:
            return [f"Already logged in as {summary['LoginName']} ({summary['IPv4']}); pass --force to reauthenticate"], summary
        csrf = hdr.get("X-Csrf-Token") or hdr.get("X-CSRF-Token")
        if not csrf:
            raise NasError("Tailscale /api/data did not send an X-Csrf-Token header")
        # Reauthenticate=false waits on the backend and never answers here;
        # true returns {"url": ...} within seconds. Each call replaces the
        # previous login link.
        body = json.dumps({"Reauthenticate": True, "ForceLogout": False}).encode()
        st, _, text, _ = s.http_raw(_TS + "/api/up", data=body, cookies=cookies, timeout=args.timeout,
                                    headers={"X-Csrf-Token": csrf, "Content-Type": "application/json"})
        if st != 200:
            raise NasError(f"Tailscale /api/up: HTTP {st}: {text[:120]}")
        try:
            url = json.loads(text).get("url")
        except ValueError:
            url = None
        if not url:
            raise NasError(f"Tailscale /api/up answered without a url: {text[:200]}")
        return [url, "Open it in a browser and approve the device; `nas tailscale status` shows Running afterwards."], \
            {"url": url}

    raise NasError(f"unknown tailscale action {args.action!r}")


# --- time -----------------------------------------------------------------

NTP = "SYNO.Core.Region.NTP"


def _time_state(d: dict) -> dict:
    ts = d.get("timestamp")
    return {"timezone": d.get("timezone"), "ntp": d.get("enable_ntp") == "ntp", "enable_ntp": d.get("enable_ntp"),
            "server": d.get("server"), "date_format": d.get("date_format"), "time_format": d.get("time_format"),
            "nas_time": (d.get("now") or "").strip() or None, "timestamp": ts,
            "offset_s": round(ts - time.time()) if isinstance(ts, (int, float)) else None}


def time_cmd(s, args):
    """show: Control Panel > Regional Options > Time. set: what its Apply sends (SYNO.Core.Region.NTP set v3, as the UI, with
    timezone, enable_ntp "ntp", server, date_format, time_format); unchanged fields are sent back as read. With NTP
    off, only --ntp (which turns it on) is accepted: a manual clock needs fields this command does not send."""
    cur = _time_state(need(NTP, s.call(NTP, "get", version=3)))
    data = cur
    if args.action == "set":
        if not args.timezone and not args.ntp:
            raise NasError("usage: nas time set [--timezone ZONE] [--ntp SERVER] (zones: Control Panel names, e.g. "
                           "Taipei, Pacific, Amsterdam)")
        if not args.ntp and not cur["ntp"]:
            raise NasError(f"NTP is off on the NAS ({cur['enable_ntp']}): pass --ntp SERVER to turn it on with the "
                           "time zone (a manual clock is set in Control Panel > Regional Options > Time)")
        if args.timezone:
            zones = [z.get("value") for z in (need(NTP, s.call(NTP, "listzone", version=1)) or {}).get("zonedata") or []]
            if zones and args.timezone not in zones:
                near = [z for z in zones if z and args.timezone.lower() in z.lower()]
                raise NasError(f"unknown time zone {args.timezone!r}" + (f" (did you mean {', '.join(near[:5])}?)"
                                                                         if near else ""))
        need(NTP, s.call(NTP, "set", version=3, params={
            "timezone": args.timezone or cur["timezone"], "enable_ntp": "ntp", "server": args.ntp or cur["server"],
            "date_format": cur["date_format"] or "Y-m-d", "time_format": cur["time_format"] or "H:i"}))
        data = _time_state(need(NTP, s.call(NTP, "get", version=3)))
        data["before"] = {k: cur[k] for k in ("timezone", "enable_ntp", "server")}
    lines = [f"Time zone    {_t(data['timezone'])}",
             "NTP          " + (f"on, server {data['server']}" if data["ntp"] else f"off ({_t(data['enable_ntp'])})"),
             f"NAS time     {_t(data['nas_time'])}"
             + (f"  (clock {data['offset_s']:+d} s from this computer)" if data["offset_s"] is not None else "")]
    if args.action == "set":
        b = data["before"]
        lines.insert(0, ("unchanged: " if (b["timezone"], b["server"], b["enable_ntp"]) ==
                         (data["timezone"], data["server"], data["enable_ntp"]) else "set: ")
                     + f"time zone {b['timezone']} -> {data['timezone']}, NTP {b['enable_ntp']} {b['server']} -> "
                       f"{data['enable_ntp']} {data['server']}")
    return lines, data
