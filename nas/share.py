"""`share`: shared folders (SYNO.Core.Share). `share list` reads; `share create NAME` prints the plan, applies it
after a confirmation and reads it back, including whether the signed-in account can write to the new folder.
Returns (lines, data[, exit]) like the commands in commands.py."""

from __future__ import annotations

import json
import re

from .backends import NasError
from .commands import _t, need, part
from .fs import _int, _size, api_entries, share_records
from .ioc import clean
from .mail import _apply

SHARE = "SYNO.Core.Share"
STORAGE = "SYNO.Storage.CGI.Storage"
LIST_ADDITIONAL = ["encryption", "recyclebin", "hidden", "enable_share_cow"]
# shareinfo key taken for "Enable data checksum for advanced data integrity" (Btrfs only, chosen at creation, cannot
# be changed later). Inferred, not confirmed: the N4S4/synology-api client sends this key and DSM describes the
# option as checksums with copy-on-write; share create exits 1 when the list does not report it back.
CHECKSUM_KEY = "enable_share_cow"
# Names this command creates: letters, digits, `.`, `_`, `-`, at most 32, starting with a letter or digit (DSM
# allows more; such names are created in Control Panel > Shared Folder).
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")


def _core_list(s, version: int):
    """(SYNO.Core.Share list shares, None) or (None, error text): the list needs an administrator."""
    d, e = part(SHARE, s.call(SHARE, "list", version=version, params={"shareType": "all",
                                                                       "additional": LIST_ADDITIONAL}))
    return ((d or {}).get("shares") or [], None) if e is None else (None, e)


def _row(name: str, core: dict | None, fsrec: dict | None) -> dict:
    a = (fsrec or {}).get("additional") or {}
    vs, perm = a.get("volume_status") or {}, a.get("perm") or {}
    vol = (core or {}).get("vol_path")
    if vol is None and re.match(r"/volume\d+/", a.get("real_path") or ""):
        vol = "/" + a["real_path"].strip("/").split("/")[0]
    enc = (core or {}).get("encryption")
    recycle = (core or {}).get("enable_recycle_bin", (core or {}).get("recyclebin"))
    cow = (core or {}).get(CHECKSUM_KEY)
    return {"name": name, "path": "/" + name, "volume": vol,
            "real_path": a.get("real_path") or (f"{vol}/{name}" if vol else None),
            "description": (core or {}).get("desc") if core is not None else None,
            "recycle_bin": recycle if isinstance(recycle, bool) else None,
            "encrypted": bool(enc) if isinstance(enc, (bool, int)) else None, "encryption": enc,
            "checksum": cow if isinstance(cow, bool) else None,
            "access": perm.get("share_right"), "free_bytes": _int(vs.get("freespace")),
            "total_bytes": _int(vs.get("totalspace"))}


def _onoff(v) -> str:
    return "?" if v is None else "on" if v else "off"


def share_list(s, args) -> tuple:
    entry = api_entries(s, [SHARE])[SHARE]
    core, err = (_core_list(s, int(entry.get("minVersion") or 1)) if entry
                 else (None, f"{SHARE} is not registered on this NAS"))
    fsrecs = share_records(s)
    by_name = {x.get("name"): x for x in core or [] if x.get("name")}
    rows = [_row(n, by_name.get(n), fsrecs.get(n)) for n in sorted(set(by_name) | set(fsrecs), key=str.lower)]
    lines = [f"{'NAME':<20} {'VOLUME':<9} {'ACCESS':<6} {'RECYCLE':<7} {'CHECKSUM':<8} {'ENCRYPTED':<9} "
             f"{'FREE':>10}  DESCRIPTION"]
    for r in rows:
        enc = "?" if r["encrypted"] is None else "yes" if r["encrypted"] else "no"
        lines.append(f"{clean(r['name'], 64):<20} {_t(r['volume']):<9} {_t(r['access']):<6} "
                     f"{_onoff(r['recycle_bin']):<7} {_onoff(r['checksum']):<8} {enc:<9} {_size(r['free_bytes']):>10}  "
                     f"{clean(r['description'] or '', 200)}")
    if not rows:
        lines = ["no shared folders the signed-in account can see"]
    data = {"shares": rows, "errors": []}
    if err:
        data["errors"].append(f"{SHARE} list: {err}")
        lines.append(f"{SHARE} list: {err}; description, recycle bin and encryption are unknown (an administrator "
                     "account reads them)")
    return lines, data


def _volumes(s) -> list:
    st = need(STORAGE, s.call(STORAGE, "load_info", version=1)) or {}
    out = []
    for v in st.get("volumes") or []:
        size = v.get("size") or {}
        t, u = _int(size.get("total")), _int(size.get("used"))
        out.append({"path": v.get("vol_path"), "status": v.get("status"), "fs": v.get("fs_type"),
                    "writable": v.get("is_writable"), "free_bytes": t - u if t is not None and u is not None else None})
    return out


def share_create(s, args) -> tuple:
    name = args.name or ""
    if not NAME_RE.fullmatch(name):
        raise NasError(f"share name {name!r}: letters, digits, '.', '_' and '-', at most 32, starting with a letter or "
                       "digit (other names: Control Panel > Shared Folder)")
    entry = api_entries(s, [SHARE])[SHARE]
    if not entry:
        raise NasError(f"{SHARE} is not registered on this NAS; nothing was sent")
    # as the client the shareinfo shape comes from: list with the lowest version, create with the highest
    v, v_create = int(entry.get("minVersion") or 1), int(entry.get("maxVersion") or 1)
    core, err = _core_list(s, v)
    if err:
        raise NasError(f"{SHARE} list: {err} (creating a shared folder needs an administrator); nothing was sent")
    if any(str(x.get("name", "")).lower() == name.lower() for x in core):
        raise NasError(f"shared folder {name} exists (nas share list); nothing was sent")
    vols = [x for x in _volumes(s) if x["path"]]
    usable = [x for x in vols if x["writable"] is not False and x["status"] not in ("crashed",)]
    if args.vol:
        if not re.fullmatch(r"/volume\d+", args.vol):
            raise NasError(f"--vol {args.vol!r}: a volume path such as /volume1")
        vol = next((x for x in vols if x["path"] == args.vol), None)
        if vol is None:
            raise NasError(f"no volume {args.vol} (have: {', '.join(x['path'] for x in vols) or 'none'})")
        if vol not in usable:
            raise NasError(f"{args.vol} is {vol['status']}{'' if vol['writable'] is not False else ', read-only'}; "
                           "nothing was sent")
    elif len(usable) == 1:
        vol = usable[0]
    else:
        raise NasError("pick the volume with --vol: " + (", ".join(x["path"] for x in usable) or "no writable volume"))
    desc = args.desc or ""
    btrfs = str(vol["fs"] or "").lower() == "btrfs"
    if args.checksum and not btrfs:
        raise NasError(f"--checksum: data checksums need a Btrfs volume; {vol['path']} is {_t(vol['fs'])}")
    checksum = btrfs if args.checksum is None else bool(args.checksum)
    info = {"name": name, "vol_path": vol["path"], "desc": desc, "name_org": "",
            "enable_recycle_bin": bool(args.recycle_bin), "recycle_bin_admin_only": True}
    if btrfs:
        info[CHECKSUM_KEY] = checksum
    account = getattr(getattr(s, "backend", None), "account", None) or "the signed-in account"
    data = {"name": name, "volume": vol["path"], "description": desc, "recycle_bin": bool(args.recycle_bin),
            "checksum": checksum,
            "call": {"api": SHARE, "method": "create", "version": v_create,
                     "params": {"name": name, "shareinfo": info}},
            "account": account}
    lines = [f"create shared folder /{name} on {vol['path']} ({_t(vol['fs'])}, {_size(vol['free_bytes'])} free)",
             f"  description: {clean(desc, 200) or '-'}",
             "  recycle bin: " + ("on (administrators only)" if args.recycle_bin else "off"),
             "  data checksum: " + ("on" if checksum else "off") + (
                 " (Btrfs: it cannot be changed after the shared folder is created; --no-checksum / --checksum)"
                 if btrfs else f" ({_t(vol['fs'])} volume: Btrfs only)"),
             "  encryption: off (encrypted shared folders: Control Panel > Shared Folder)",
             "  call: " + json.dumps(data["call"]),
             f"  then: read it back, and check that {account} can write to it"]

    def send():
        need(SHARE, s.call(SHARE, "create", version=v_create, params={"name": name, "shareinfo": info}))

    def verify():
        now, e = _core_list(s, v)
        if e:
            raise NasError(f"{SHARE} list: {e}")
        got = next((x for x in now if x.get("name") == name), None)
        if got is None:
            return [f"{SHARE} create answered success, but /{name} is not in the list"], False
        fsrec = share_records(s).get(name)
        row = _row(name, got, fsrec)
        data["read_back"] = row
        checks = [("volume", row["volume"], vol["path"]), ("description", row["description"], desc),
                  ("recycle bin", row["recycle_bin"], bool(args.recycle_bin))]
        if btrfs:
            checks.append(("data checksum", row["checksum"], checksum))
        bad = [f"{k}: {have!r}, asked {want!r}" for k, have, want in checks if have is not None and have != want]
        unread = [k for k, have, _ in checks if have is None]
        out = [f"created /{name} on {row['volume']}" + (f" ({'; '.join(bad)})" if bad else "")
               + (f"; not reported: {', '.join(unread)}" if unread else "")]
        data["access"] = row["access"]
        lost = btrfs and row["checksum"] is None
        if lost:
            out.append(f"data checksum: {SHARE} list does not report {CHECKSUM_KEY}; check it in Control Panel > Shared "
                       f"Folder > {name} > Edit > Advanced (it cannot be changed later)")
        if row["access"] == "RW":
            out.append(f"{account} can read and write /{name}")
        else:
            out.append(f"{account} cannot write to /{name} (File Station reports {row['access'] or 'no access'}): "
                       f"give it Read/Write in Control Panel > Shared Folder > {name} > Edit > Permissions")
        return out, not bad and not lost and row["access"] == "RW"

    return _apply(args, f"Create shared folder /{name} on {vol['path']}", lines, data, send, verify)


def share(s, args):
    if args.action == "list":
        for flag in ("name", "desc", "vol", "recycle_bin", "dry_run", "checksum"):
            v = getattr(args, flag, None)
            if v if flag != "checksum" else v is not None:
                raise NasError(f"--{flag.replace('_', '-')} goes with nas share create" if flag != "name"
                               else "usage: nas share list")
        return share_list(s, args)
    if not args.name:
        raise NasError("usage: nas share create NAME [--desc TEXT] [--vol /volumeN] [--recycle-bin] [--yes]")
    return share_create(s, args)
