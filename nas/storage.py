"""`storage`: pools with their RAID members, volumes and disks from SYNO.Storage.CGI.Storage load_info, and why a
pool is degraded or crashed. Read-only. Returns (lines, data, exit) like the commands in commands.py."""

from __future__ import annotations

from .commands import _space_problem, _t, _tb, need


def _bytes(v):
    """A load_info size (bytes, usually a string) as an int; None when absent or not a number."""
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _sizes(size: dict | None, free: bool = False) -> dict:
    """used/total (and free) as TB text with two decimals plus *_bytes integers (null when DSM leaves them out)."""
    size = size or {}
    used, total = _bytes(size.get("used")), _bytes(size.get("total"))
    out = {"used": _tb(used), "total": _tb(total), "used_bytes": used, "total_bytes": total}
    if free:
        left = total - used if used is not None and total is not None else None
        out.update(free=_tb(left), free_bytes=left)
    return out


def _size_text(x: dict) -> str:
    text = f"used {x['used']} of {x['total']}"
    return text + (f", free {x['free']}" if "free" in x else "")

# Members an array can lose and still be read, by the pool's device_type (DSM's RAID type names).
_TOLERANCE = {"raid_0": 0, "basic": 0, "jbod": 0, "shr_without_disk_protect": 0,
              "raid_5": 1, "shr_with_1_disk_protect": 1, "raid_f1": 1, "raid_10": 1,
              "raid_6": 2, "shr_with_2_disk_protect": 2}


def _tolerance(device_type, designed, has_parity):
    t = (device_type or "").lower()
    if t in ("raid_1", "raid1") and isinstance(designed, int):
        return designed - 1  # every member is a full copy
    if t in _TOLERANCE:
        return _TOLERANCE[t]
    if has_parity:
        return 1  # parity without a known type: assume one parity disk (RAID 5 / SHR-1)
    return None


def _disk_label(disk_id, disks: dict) -> str:
    """'sata4 (Drive 3)': DSM's UI numbers drive bays ("Drive 3", 硬碟 3), which need not match sataN."""
    name = (disks.get(disk_id) or {}).get("name")
    return f"{disk_id} ({name})" if name and name != disk_id else str(disk_id)


def _array(r: dict, device_type, disks: dict) -> dict:
    designed = r.get("designedDiskCount")
    designed = designed if isinstance(designed, int) and designed > 0 else None
    devs = r.get("devices") or []
    members = sorted(({"disk": d.get("id"), "name": (disks.get(d.get("id")) or {}).get("name"), "slot": d.get("slot"),
                       "status": d.get("status")} for d in devs),
                     key=lambda m: (m["slot"] if isinstance(m["slot"], int) else 99, str(m["disk"])))
    working = r.get("normalDevCount")
    if not isinstance(working, int):
        working = sum(1 for m in members if m["status"] == "normal")
    slots = {m["slot"] for m in members if isinstance(m["slot"], int)}
    missing = sorted(set(range(designed)) - slots) if designed else []
    tol = _tolerance(device_type, designed, r.get("hasParity"))
    lost = (designed - working) if designed else None
    if lost is None:
        verdict, readable = "unknown", None
    elif lost <= 0:
        verdict, readable = "complete", True
    elif tol is None:
        verdict, readable = "unknown", None
    elif lost <= tol:
        verdict, readable = "degraded", True
    else:
        verdict, readable = "incomplete", False
    a = {"path": r.get("raidPath"), "designed": designed, "present": len(members), "working": working,
         "missing_slots": missing, "members": members, "has_parity": r.get("hasParity"), "tolerance": tol,
         "readable": readable, "verdict": verdict, "raid_status": r.get("raidStatus"),
         "crashed_reason": r.get("raidCrashedReason")}
    who = ", ".join(f"slot {m['slot']} {_disk_label(m['disk'], disks)}"
                    + ("" if m["status"] in (None, "normal") else f" [{m['status']}]") for m in members) or "none"
    head = f"{len(members)} of {designed if designed else '?'} members: {who}"
    if missing:
        head += f"; slot{'s' if len(missing) > 1 else ''} {', '.join(map(str, missing))} missing"
    if verdict == "degraded":
        tail = f"degraded: the data is readable, {tol - lost} more failure{'s' if tol - lost != 1 else ''} lose it"
        if tol - lost == 0:
            tail = "degraded: the data is readable, with no redundancy left"
    elif verdict == "incomplete":
        tail = f"too few members to read the data (needs {designed - tol} of {designed})"
    elif verdict == "unknown":
        tail = f"redundancy unknown (device_type {device_type or '-'})" if designed else "member count unknown"
    else:
        tail = "complete"
    a["summary"] = f"{head}; {tail}"
    return a


def analyze(st: dict) -> dict:
    """load_info data -> {pools, volumes, disks, findings}. Serial numbers are not copied."""
    disks = {}
    for d in st.get("disks") or []:
        disks[d.get("id")] = {
            "id": d.get("id"), "name": d.get("name") or d.get("longName"), "model": (d.get("model") or "").strip(),
            "status": d.get("status"), "smart": d.get("smart_status"), "temp_c": d.get("temp"),
            "size": _tb(d.get("size_total")), "pool": d.get("used_by") or None, "bad_sectors": d.get("unc")}
    vols = [dict({"id": v.get("id"), "status": v.get("status"), "fs": v.get("fs_type"), "pool": v.get("pool_path"),
                  "path": v.get("vol_path"), "deploy_path": v.get("deploy_path"), "writable": v.get("is_writable")},
                 **_sizes(v.get("size"), free=True))
            for v in st.get("volumes") or []]
    pools = []
    for p in st.get("storagePools") or []:
        pid = p.get("id")
        dtype = p.get("device_type") or p.get("raidType")
        arrays = [_array(r, dtype, disks) for r in p.get("raids") or []]
        order = ("incomplete", "unknown", "degraded", "complete")
        verdict = min((a["verdict"] for a in arrays), key=order.index) if arrays else "unknown"
        space = p.get("space_path") or ""
        children = [c.get("id") for c in p.get("pool_child") or [] if isinstance(c, dict) and c.get("id")]
        pools.append({
            "id": pid, "status": p.get("status"), "raid_type": dtype,
            "lvm": True if space.startswith("/dev/vg") else False if space.startswith("/dev/md") else None,
            "space_path": space or None, "uuid": p.get("uuid"), "reused": str(pid or "").startswith("reuse_"),
            "repair_action": p.get("repair_action"), "can_do": p.get("can_do"),
            "volumes": children or [v["id"] for v in vols if v["pool"] in (pid, p.get("pool_path")) and pid],
            **_sizes(p.get("size")), "verdict": verdict, "arrays": arrays})

    findings = []

    def add(level, code, ids, message):
        findings.append({"level": level, "code": code, "ids": ids, "message": message})

    # a lone member of a larger array that needs more than one member: several of them = disks from different arrays
    lone = [(p, a) for p in pools for a in p["arrays"]
            if a["verdict"] == "incomplete" and a["working"] <= 1 and (a["designed"] or 0) >= 2]
    if len(lone) >= 2:
        sizes = sorted({a["designed"] for _, a in lone})
        of = f"a different {sizes[0]}-disk array" if len(sizes) == 1 else \
            "a different array (" + ", ".join(map(str, sizes)) + " disks)"
        held = ", ".join(f"{p['id']}: {_disk_label(a['members'][0]['disk'], disks) if a['members'] else '-'}"
                         for p, a in lone)
        add("fail", "pool_fragments", [p["id"] for p, _ in lone],
            f"{len(lone)} pools each hold a single member of {of} ({held}): the disks come from different old "
            "arrays, and none of these arrays can be read from the disks present. Each needs the other disks of "
            "its old array to be read; Repair or Delete in Storage Manager writes to these disks.")
    fragment_ids = {p["id"] for p, _ in lone} if len(lone) >= 2 else set()
    for p in pools:
        if p["id"] in fragment_ids:
            continue
        bad = [a for a in p["arrays"] if a["verdict"] in ("incomplete", "degraded")]
        for a in bad:
            code = "pool_incomplete" if a["verdict"] == "incomplete" else "pool_degraded"
            add("fail", code, [p["id"]], f"{p['id']} {a['path'] or ''}: {a['summary']}".replace("  ", " "))
        if not bad and p["status"] not in (None, "normal"):
            prob = _space_problem("pool", p)
            add(prob["level"], "pool_status", [p["id"]],
                f"{p['id']}: {prob['message']}" + (f" ({p['arrays'][0]['summary']})" if p["arrays"] else ""))
    for v in vols:
        prob = _space_problem("volume", v)
        if prob:
            on = next((p for p in pools if p["id"] == v["pool"]), None)
            add(prob["level"], "volume_status", [v["id"]],
                f"{v['id']} {prob['message']}" + (f" (on {on['id']}: {on['verdict']})" if on else ""))
    in_arrays = {m["disk"] for p in pools for a in p["arrays"] for m in a["members"]}
    for d in disks.values():
        label = _disk_label(d["id"], disks)
        if d["status"] not in (None, "normal"):
            add("warn", "disk_status", [d["id"]], f"{label}: status {d['status']}")
        if d["smart"] not in (None, "normal"):
            add("warn", "disk_smart", [d["id"]], f"{label}: SMART {d['smart']}")
        if d["id"] not in in_arrays and not d["pool"]:
            add("info", "disk_unused", [d["id"]], f"{label}: not in any pool")
    return {"pools": pools, "volumes": vols, "disks": list(disks.values()), "findings": findings}


def storage(s, args):
    st = need("SYNO.Storage.CGI.Storage", s.call("SYNO.Storage.CGI.Storage", "load_info", version=1)) or {}
    data = analyze(st)
    lines = ["Pools" + ("" if data["pools"] else "        none")]
    for p in data["pools"]:
        lvm = {True: f"LVM {p['space_path']}", False: f"no LVM ({p['space_path']})", None: _t(p["space_path"])}[p["lvm"]]
        extra = [f"volumes {', '.join(p['volumes'])}" if p["volumes"] else "no volume"]
        if p["repair_action"]:
            extra.append(f"DSM repair action: {p['repair_action']}")
        if p["reused"]:
            extra.append("reuse_N: found on the disks after a reinstall")
        lines.append(f"  {_t(p['id']):<9} {_t(p['status']):<9} {_t(p['raid_type'])}  {lvm}  {_size_text(p)}; "
                     + "; ".join(extra))
        for a in p["arrays"]:
            lines.append(f"    {_t(a['path']):<9} {a['summary']}")
        if not p["arrays"]:
            lines.append("    (no RAID information)")
    lines.append("Volumes" + ("" if data["volumes"] else "      none"))
    for v in data["volumes"]:
        lines.append(f"  {_t(v['id']):<9} {_t(v['status']):<9} {_t(v['fs']):<6} {_t(v['path']):<9} on {_t(v['pool'])}  "
                     + _size_text(v))
    lines.append("Disks" + ("" if data["disks"] else "        none"))
    for d in data["disks"]:
        lines.append(f"  {_t(d['id']):<6} {_t(d['name']):<8} {d['model']:<20} {d['size']:<9} {_t(d['status']):<8} "
                     f"SMART {_t(d['smart']):<7} {d['temp_c']}°C  bad sectors {d['bad_sectors']}  "
                     + (f"in {d['pool']}" if d["pool"] else "no pool"))
    lines.append("Findings" + ("" if data["findings"] else "     none"))
    for f in data["findings"]:
        lines.append(f"  {f['level'].upper():<4} {f['code']}: {f['message']}")
    return lines, data, (1 if any(f["level"] == "fail" for f in data["findings"]) else 0)
