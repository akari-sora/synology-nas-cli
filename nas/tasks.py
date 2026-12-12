"""`task`: DSM Task Scheduler (Control Panel > Task Scheduler): list, create-root, run, enable, disable, delete.

The calls are the Task Scheduler UI's (admin_center.js): list v3, get v4, run v2, set_enable v2, delete v2, and
SYNO.Core.TaskScheduler.Root create v4 (selfmon._create_root_task; needs the account password,
SYNO.Core.User.PasswordConfirm). A task's script stays in the task: every DSM administrator can read it."""

from __future__ import annotations

import re

from .backends import NasError
from .commands import _t, need
from .errors import InputRequired
from .ioc import clean
from .selfmon import _create_root_task, _delete_task, _schedule, _tasks

API = "SYNO.Core.TaskScheduler"
EVERY_MIN = (1, 5, 10, 15, 20, 30)


def daily(hhmm: str) -> dict:
    """Every day at HH:MM (the encoding DSM's UI sends; next_trigger_time checked on a DS920+)."""
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", hhmm or "")
    if not m:
        raise NasError(f"--daily wants HH:MM (24 h), not {hhmm!r}")
    h, mi = int(m.group(1)), int(m.group(2))
    return {"date_type": 0, "week_day": "0,1,2,3,4,5,6", "hour": h, "minute": mi, "repeat_hour": 0, "repeat_min": 0,
            "last_work_hour": h, "repeat_date": 1001, "monthly_week": "[]"}


def _find(s, ref: str) -> dict:
    """The task whose id or exact name is `ref`."""
    tasks = _tasks(s)
    hit = [t for t in tasks if str(t.get("id")) == ref] or [t for t in tasks if t.get("name") == ref]
    if not hit:
        raise NasError(f"no task with id or name {ref!r} (nas task list)")
    if len(hit) > 1:
        raise NasError(f"{len(hit)} tasks are named {ref!r}: use the id ({', '.join(str(t['id']) for t in hit)})")
    return hit[0]


def _owner(t: dict) -> str:
    return t.get("real_owner") or t.get("owner") or "root"


def task_list(s, show: bool = False):
    from .rootexec import secret_hits
    tasks = _tasks(s)
    gets = s.call_many([{"api": API, "method": "get", "version": 4, "params": {"id": t["id"], "real_owner": _owner(t)}}
                        for t in tasks if t.get("type") == "script"]) if tasks else []
    scripts, firsts = {}, {}
    for t, g in zip([t for t in tasks if t.get("type") == "script"], gets):
        text = (((g.get("data") or {}).get("extra") or {}).get("script") or "") if g.get("ok") else ""
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        if secret_hits(first) and not show:
            first = "[redacted: it looks like it holds a secret; --show-script shows it]"
        scripts[t["id"]], firsts[t["id"]] = text, first
    rows = []
    for t in tasks:
        row = {"id": t.get("id"), "name": t.get("name"), "owner": t.get("owner"), "enabled": bool(t.get("enable")),
               "type": t.get("type"), "next_run": t.get("next_trigger_time") or None,
               "script_first_line": firsts.get(t.get("id"))}
        if show and t.get("id") in scripts:
            row["script"] = scripts[t["id"]]
        rows.append(row)
    lines = [f"{'ID':>4}  {'NAME':<24} {'OWNER':<8} {'STATE':<8} {'NEXT RUN':<16}  SCRIPT (first line)"]
    for r in rows:
        first = r["script_first_line"] if r["script_first_line"] is not None else f"({_t(r['type'])})"
        lines.append(f"{_t(r['id']):>4}  {clean(_t(r['name']), 64):<24} {clean(_t(r['owner']), 32):<8} "
                     f"{'enabled' if r['enabled'] else 'disabled':<8} {clean(_t(r['next_run']), 32):<16}  "
                     f"{clean(first, 70)}")
    for r in rows:
        if "script" in r:
            lines += [f"--- task {r['id']} {clean(_t(r['name']), 64)} ---"] + [clean(l, 2000) for l in
                                                                              r["script"].rstrip("\n").split("\n")]
    if not rows:
        lines.append("(no scheduled tasks)")
    return lines, {"tasks": rows}


def create_root(s, args):
    from .rootexec import _read_script, check_secrets
    if s.backend_name != "password":
        raise NasError("creating a root task needs --backend password (DSM asks for the account password)")
    if not args.name:
        raise NasError("usage: nas task create-root NAME --script FILE (--daily HH:MM | --every-min N)")
    if args.name.lower().startswith("nas-"):
        raise NasError(f"task names starting with nas- are reserved for the temporary tasks nas makes and deletes: "
                       f"pick another name than {args.name!r}")
    if bool(args.daily) == bool(args.every_min):
        raise NasError("give one schedule: --daily HH:MM or --every-min N")
    if not args.script:
        raise NasError("--script FILE is required (- reads it from stdin)")
    body = _read_script(args.script).decode("utf-8", "replace")
    if not body.strip():
        raise NasError("the script is empty")
    check_secrets(body, args.force, "The script stays in the task: every DSM administrator can read it in Task "
                                    "Scheduler")
    same = [t for t in _tasks(s) if t.get("name") == args.name]
    if same:
        raise NasError(f"a task named {args.name!r} exists (id {same[0]['id']}): pick another name, or delete it first")
    schedule = daily(args.daily) if args.daily else _schedule(args.every_min)
    tid = _create_root_task(s, args.name, body, not args.disabled, schedule)
    now = next((t for t in _tasks(s) if t.get("id") == tid), {})
    when = f"daily at {args.daily}" if args.daily else f"every {args.every_min} min"
    return [f"created root task {args.name} (id {tid}), {when}, {'enabled' if now.get('enable') else 'disabled'}, "
            f"next run {now.get('next_trigger_time') or '-'}"], \
        {"id": tid, "name": args.name, "owner": "root", "enabled": bool(now.get("enable")),
         "schedule": {"daily": args.daily} if args.daily else {"every_min": args.every_min},
         "next_run": now.get("next_trigger_time") or None}


def task(s, args):
    act = args.action
    if act == "list":
        return task_list(s, bool(getattr(args, "show_script", False)))
    if act == "create-root":
        return create_root(s, args)
    if not args.name:
        raise NasError(f"usage: nas task {act} NAME|ID")
    t = _find(s, args.name)
    ref = {"id": t["id"], "real_owner": _owner(t)}
    label = f"{clean(t.get('name'), 64)} (id {t['id']})"
    if act == "run":
        need(API, s.call(API, "run", version=2, params={"tasks": [ref]}))
        return [f"started task {label}"], {"id": t["id"], "name": t.get("name"), "started": True}
    if act in ("enable", "disable"):
        on = act == "enable"
        need(API, s.call(API, "set_enable", version=2, params={"status": [dict(ref, enable=on)]}))
        now = next((x for x in _tasks(s) if x.get("id") == t["id"]), {})
        if bool(now.get("enable")) != on:
            raise NasError(f"DSM accepted the change, but task {label} is still {'disabled' if on else 'enabled'}")
        return [f"task {label}: {act}d (was {'enabled' if t.get('enable') else 'disabled'})"], \
            {"id": t["id"], "name": t.get("name"), "enabled": on, "was_enabled": bool(t.get("enable"))}
    if act == "delete":
        if not args.yes:
            raise InputRequired(f"`nas task delete` deletes task {label}: add --yes (or NAS_YES=1)")
        _delete_task(s, t["id"], _owner(t))
        if any(x.get("id") == t["id"] for x in _tasks(s)):
            raise NasError(f"DSM accepted the delete, but task {label} is still listed")
        return [f"deleted task {label}"], {"id": t["id"], "name": t.get("name"), "deleted": True}
    raise NasError(f"unknown task action {act!r}")
