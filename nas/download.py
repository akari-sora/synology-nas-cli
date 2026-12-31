"""Download Station tasks: have the NAS fetch a public HTTP(S) file into a shared folder."""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import time
import urllib.parse

from .backends import NasError
from .commands import need
from .fs import api_entries, api_version
from .ioc import clean
from .mail import _apply

TASK = "SYNO.DownloadStation.Task"
POLL_SECONDS = 2


def _api(s):
    entry = api_entries(s, [TASK])[TASK]
    if not entry:
        raise NasError("Download Station is not registered on this NAS; install or enable the package first")
    return api_version(entry, 1)


def _destination(value):
    if not isinstance(value, str) or not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise NasError("--dest must name a shared folder, e.g. /Download/archive")
    parts = value.strip("/").split("/")
    if not parts[0] or any(p in ("", ".", "..") for p in parts):
        raise NasError("--dest must name a shared folder without empty, . or .. path segments")
    return "/".join(parts)


def _url(value):
    if not isinstance(value, str) or len(value) > 4096 or any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise NasError("URL must be one public HTTP(S) link without whitespace or control characters")
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise NasError("URL has an invalid host or port") from None
    if (parsed.scheme not in ("http", "https") or not host or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment or "," in value):
        raise NasError("URL must be one public HTTP(S) link without credentials, query, fragment or comma")
    if port is not None and port < 1:
        raise NasError("URL has an invalid port")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if "." not in host or host.lower().endswith((".local", ".internal", ".localhost", ".test")):
            raise NasError("URL needs a public DNS name or address") from None
    else:
        if not address.is_global:
            raise NasError("URL address must be public")
    return host, hashlib.sha256(value.encode("utf-8")).hexdigest()


def _tasks(s, version):
    data = need(TASK, s.call(TASK, "list", version=version,
                             params={"additional": "detail,transfer"})) or {}
    tasks = data.get("tasks")
    if not isinstance(tasks, list) or any(not isinstance(task, dict) for task in tasks):
        raise NasError("Download Station returned no task list")
    return tasks


def _detail(task):
    extra = task.get("additional") or {}
    detail = extra.get("detail") if isinstance(extra, dict) else None
    return detail if isinstance(detail, dict) else {}


def _row(task):
    detail = _detail(task)
    extra = task.get("additional") or {}
    transfer = extra.get("transfer") if isinstance(extra, dict) else None
    transfer = transfer if isinstance(transfer, dict) else {}
    source = detail.get("uri") or ""
    try:
        host = urllib.parse.urlsplit(source).hostname if isinstance(source, str) else None
    except ValueError:
        host = None
    return {"id": task.get("id"), "title": task.get("title"), "status": task.get("status"),
            "size": task.get("size"), "downloaded": transfer.get("size_downloaded"),
            "destination": detail.get("destination"), "source_host": host,
            "url_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest() if source else None}


def _wait(s, version, task_id, timeout):
    started = time.monotonic()
    polls = 0
    while True:
        data = need(TASK, s.call(TASK, "getinfo", version=version,
                                 params={"id": task_id, "additional": "detail,transfer"})) or {}
        tasks = data.get("tasks")
        if (not isinstance(tasks, list) or len(tasks) != 1 or not isinstance(tasks[0], dict)
                or tasks[0].get("id") != task_id):
            raise NasError("Download Station did not return the requested task; check 'nas download list'")
        row = _row(tasks[0])
        polls += 1
        elapsed = max(0.0, time.monotonic() - started)
        status = row["status"]
        success = status in ("finished", "seeding")
        timed_out = not success and status != "error" and elapsed >= timeout
        if success or status == "error" or timed_out:
            result = {"action": "wait", "task_id": task_id, "task": row, "success": success,
                      "timed_out": timed_out, "polls": polls, "elapsed_seconds": round(elapsed, 1)}
            state = "finished" if success else "failed" if status == "error" else "still running"
            line = f"Task {clean(task_id, 64)}: {state} ({clean(str(status or 'unknown'), 32)})"
            return [line], result, 0 if success else 1
        time.sleep(min(POLL_SECONDS, max(0.0, timeout - elapsed)))


def _fetch(s, args):
    """Reuse or create one task, then wait without submitting the URL twice."""
    if args.timeout is not None and not 0 <= args.timeout <= 86400:
        raise NasError("download fetch --timeout must be 0..86400 seconds")
    add_args = copy.copy(args)
    add_args.action = "add"
    add_args.timeout = None
    result = download(s, add_args)
    lines, add_data = result[:2]
    code = result[2] if len(result) > 2 else 0
    data = {"action": "fetch", "add": add_data, "wait": None}
    if code or args.dry_run:
        return lines, data, code
    task_id = add_data.get("task_id") or add_data.get("existing_task")
    if not task_id:
        return lines + ["Task ID was not confirmed; check 'nas download list' before trying again"], data, 1
    waited, data["wait"], code = _wait(s, _api(s), task_id, 600 if args.timeout is None else args.timeout)
    return lines + waited, data, code


def download(s, args):
    if args.action == "fetch":
        return _fetch(s, args)
    if args.action == "add":
        if args.timeout is not None or not args.url or not args.dest:
            raise NasError("download add needs URL and --dest /SHARE/folder")
        host, digest = _url(args.url)
        dest = _destination(args.dest)
    elif args.action == "wait":
        if (not args.url or len(args.url) > 128 or any(ord(c) < 33 or ord(c) == 127 for c in args.url)
                or args.dest or args.dry_run or (args.timeout is not None and not 0 <= args.timeout <= 86400)):
            raise NasError("download wait needs one task ID and optional --timeout 0..86400 (no --dest or --dry-run)")
    else:
        if args.url or args.dest or args.dry_run or args.timeout is not None:
            raise NasError("download list takes no URL, --dest, --dry-run or --timeout")
    version = _api(s)
    if args.action == "wait":
        return _wait(s, version, args.url, 600 if args.timeout is None else args.timeout)
    before = _tasks(s, version)
    if args.action == "list":
        rows = [_row(task) for task in before]
        lines = [f"{clean(str(r['id'] or ''), 64):<18} {clean(str(r['status'] or ''), 24):<15} "
                 f"{clean(str(r['title'] or ''), 100)}  ({clean(str(r['destination'] or ''), 150)})"
                 for r in rows]
        return lines or ["no Download Station tasks"], {"tasks": rows, "count": len(rows)}
    match = next((t for t in before if _detail(t).get("uri") == args.url
                  and str(_detail(t).get("destination") or "").strip("/") == dest), None)
    data = {"action": "add", "destination": dest, "source_host": host, "url_sha256": digest,
            "existing_task": match.get("id") if match else None, "applied": False, "dry_run": bool(args.dry_run)}
    if match:
        return [f"Already queued: {clean(str(match.get('id') or ''), 64)} (same URL and destination); no new task"], data
    lines = [f"Download Station: fetch from {clean(host, 255)} into /{clean(dest, 512)}",
             f"URL SHA-256: {digest} (the URL is hidden from output)"]

    def send():
        need(TASK, s.call(TASK, "create", version=version, params={"uri": args.url, "destination": dest}))

    def verify():
        after = _tasks(s, version)
        found = next((t for t in after if _detail(t).get("uri") == args.url
                      and str(_detail(t).get("destination") or "").strip("/") == dest), None)
        data["task_id"] = found.get("id") if found else None
        data["verified"] = bool(found)
        if found:
            return [f"Created task {clean(str(found.get('id') or ''), 64)}; status "
                    f"{clean(str(found.get('status') or ''), 32)}"], True
        return ["Create returned success, but the new task was not in the list; check 'nas download list' "
                "before trying again"], False

    return _apply(args, "Start this Download Station task?", lines, data, send, verify)
