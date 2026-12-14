"""`fs`: File Station helpers (ls, mkdir, get, put, put -r, rm) on File Station paths (/SHARE/dir/file).

Each returns (lines, data) like the commands in commands.py; `fs get` without -o writes the file to stdout
and returns lines None (nothing else is printed). `put -r` prints one progress line per file on stderr while it
runs (stdout carries the result, or the JSON)."""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import sys
import tempfile
import threading
import time

from .backends import NasError, describe_error
from .commands import _t, need
from .errors import AuthFailed, Blocked, CertificateChanged, InputRequired, Unreachable
from .ioc import clean

LIST = "SYNO.FileStation.List"
UPLOAD = "SYNO.FileStation.Upload"
MD5 = "SYNO.FileStation.MD5"
MKDIR = "SYNO.FileStation.CreateFolder"
DELETE = "SYNO.FileStation.Delete"
MANIFEST = ".nas-put-symlinks.json"  # symbolic links of a `put -r` tree, for a restore to recreate them
MAX_JOBS = 8
BATCH = 100  # paths per getinfo / CreateFolder call
RESERVE = 0.05  # share of the volume's total size `put -r` leaves free
MD5_POLL = 1.0  # seconds between SYNO.FileStation.MD5 status calls
MD5_WAIT = 120  # seconds the NAS gets for an MD5, plus one second per MD5_RATE bytes
MD5_RATE = 20e6
RENEW_CODES = (106, 107, 119)  # session dropped: one new sign-in happens in the next call (backends.call_many)
FATAL = (AuthFailed, Blocked, CertificateChanged, Unreachable)  # stop the whole run
_ADDITIONAL = ["size", "owner", "time", "perm"]


def fs_path(path: str | None) -> str:
    """A File Station path: /SHARE[/sub...], no `.` or `..` parts."""
    if not path or not path.startswith("/"):
        raise NasError(f"{path!r} is not a File Station path: it starts with /SHARE, e.g. /docker/app")
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise NasError(f"{path!r}: `.` and `..` are not allowed in a File Station path")
    return "/" + "/".join(parts)


def info(s, paths: list) -> dict:
    """{path: File Station getinfo record, or None when it does not exist (code 408)}."""
    d = need(LIST, s.call(LIST, "getinfo", version=2, params={"path": list(paths), "additional": _ADDITIONAL}))
    out = {p: None for p in paths}
    for f in (d or {}).get("files") or []:
        if f.get("path") in out and not f.get("code"):
            out[f["path"]] = f
    return out


def _row(f: dict) -> dict:
    a = f.get("additional") or {}
    perm, owner = a.get("perm") or {}, a.get("owner") or {}
    return {"name": f.get("name"), "path": f.get("path"), "isdir": bool(f.get("isdir")), "size": a.get("size"),
            "mtime": (a.get("time") or {}).get("mtime"), "owner": owner.get("user"), "group": owner.get("group"),
            "posix": perm.get("posix"), "acl": perm.get("is_acl_mode")}


def _line(r: dict) -> str:
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["mtime"])) if isinstance(r["mtime"], int) else "-"
    mode = f"{_t(r['posix'])}{'+acl' if r['acl'] else ''}"
    size = "" if r["isdir"] else _t(r["size"])
    return (f"{'d' if r['isdir'] else '-'} {mode:<7} {clean(_t(r['owner']), 32):<10} {clean(_t(r['group']), 32):<10} "
            f"{size:>12}  {when}  {clean(_t(r['name']), 400)}{'/' if r['isdir'] else ''}")


def ls(s, path: str) -> tuple:
    if path == "/":
        d = need(LIST, s.call(LIST, "list_share", version=2, params={"additional": _ADDITIONAL}))
        rows = [_row(dict(x, isdir=True)) for x in (d or {}).get("shares") or []]
    else:
        rows, offset = [], 0
        while True:
            r = s.call(LIST, "list", version=2, params={"folder_path": path, "offset": offset, "limit": 1000,
                                                        "additional": _ADDITIONAL})
            if not r.get("ok"):
                one = info(s, [path])[path]
                if one is None:
                    raise NasError(f"{path}: no such file or folder ({describe_error(LIST, r)})")
                if one.get("isdir"):
                    raise NasError(f"list {path}: {describe_error(LIST, r)}")
                rows = [_row(one)]  # a file: show it alone, like `ls FILE`
                break
            files = (r.get("data") or {}).get("files") or []
            rows += [_row(f) for f in files]
            offset += len(files)
            if not files or offset >= (r.get("data") or {}).get("total", 0):
                break
    rows.sort(key=lambda r: (not r["isdir"], (r["name"] or "").lower()))
    return [_line(r) for r in rows] or [f"{path}: empty"], {"path": path, "entries": rows}


def mkdir(s, path: str) -> tuple:
    parent, name = path.rsplit("/", 1)
    if not parent:
        raise NasError(f"{path} would be a shared folder: nas share create {name} (or Control Panel > Shared Folder)")
    cur = info(s, [path])[path]
    if cur is not None:
        if not cur.get("isdir"):
            raise NasError(f"{path} exists and is a file")
        return [f"{path} already exists"], {"path": path, "created": False}
    need("SYNO.FileStation.CreateFolder", s.call("SYNO.FileStation.CreateFolder", "create", version=2, params={
        "folder_path": [parent], "name": [name], "force_parent": True}))
    return [f"created {path}"], {"path": path, "created": True}


def _fetch(s, path: str, dest: str) -> int:
    from .rescue import NasFiles
    if s.backend_name not in ("password", "local"):
        raise NasError(f"the {s.backend_name} backend cannot download files; use --backend password")
    return NasFiles(s).fetch(path, None, dest)


def get(s, path: str, output: str | None, force: bool, as_json: bool, secret: bool = False,
        no_follow: bool = False) -> tuple:
    """Download one file. The local file gets the usual mode for a new file (0666 minus the umask); secret: mode 600
    and stdout is refused. Without force an existing LOCAL is never replaced, also when it appears during the
    download (the file is linked into place, which fails when the name exists). no_follow: LOCAL is the file
    itself; an existing folder or symbolic link there is refused instead of written into or through."""
    import stat
    if output is not None and not output.strip():
        raise NasError("LOCAL / -o is empty: give a local file or folder (leave both out for standard output)")
    if secret and not output:
        raise NasError("--secret writes the file with mode 600 and prints nothing: give LOCAL (or -o FILE)")
    cur = info(s, [path])[path]
    if cur is None:
        raise NasError(f"{path}: no such file")
    if cur.get("isdir"):
        raise NasError(f"{path} is a folder: `nas fs get` downloads one file (list it with `nas fs ls {path}`)")
    tmpdir = None
    try:
        if output:
            out = os.path.abspath(os.path.expanduser(output))
            if no_follow and os.path.lexists(out) and not stat.S_ISREG(os.lstat(out).st_mode):
                raise NasError(f"{out} exists and is not a regular file (a folder or a link); nothing was written")
            if not no_follow and os.path.isdir(out):
                name = posixpath.basename(path)  # the requested path, not the name the NAS reports
                if name in ("", ".", "..") or "/" in name:
                    raise NasError(f"{path}: no file name to save under in {out}; give -o a file path")
                out = os.path.join(out, name)
            if not os.path.isdir(os.path.dirname(out)):
                raise NasError(f"{os.path.dirname(out)}: no such local folder")
            if os.path.lexists(out) and not force:
                raise NasError(f"{out} exists (use --force to overwrite)")
            tmpdir = tempfile.mkdtemp(prefix=".nas-get-", dir=os.path.dirname(out))  # mode 700
            tmp = os.path.join(tmpdir, "file")
            n = _fetch(s, path, tmp)  # created O_EXCL with mode 600 inside the mode-700 temporary folder
            mode = 0o600 if secret else 0o666 & ~_umask()
            os.chmod(tmp, mode)
            if force:
                os.replace(tmp, out)
            else:
                _place_new(tmp, out, mode)
            data = {"path": path, "output": out, "bytes": n, "mode": format(mode, "03o")}
            return [f"{path} -> {out} ({n} bytes, mode {data['mode']})"], data
        if as_json:
            raise NasError("--json prints the result as JSON: give the file a place with -o FILE")
        tmpdir = tempfile.mkdtemp(prefix="nas-get-")
        n = _fetch(s, path, os.path.join(tmpdir, "file"))
        with open(os.path.join(tmpdir, "file"), "rb") as f:
            shutil.copyfileobj(f, sys.stdout.buffer)
        sys.stdout.buffer.flush()
        return None, {"path": path, "output": "-", "bytes": n}
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)


def _umask() -> int:
    um = os.umask(0o077)
    os.umask(um)
    return um


def _place_new(tmp: str, out: str, mode: int) -> None:
    """Move tmp to out only if out does not exist: a hard link fails with EEXIST; where links are not supported,
    an O_EXCL|O_NOFOLLOW create and a copy."""
    import errno
    try:
        os.link(tmp, out)
        return
    except FileExistsError:
        raise NasError(f"{out} exists (use --force to overwrite)")
    except OSError as e:
        if e.errno not in (errno.EPERM, errno.EXDEV, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EMLINK):
            raise NasError(f"{out}: {e.strerror}")
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    except FileExistsError:
        raise NasError(f"{out} exists (use --force to overwrite)")
    with os.fdopen(fd, "wb") as f, open(tmp, "rb") as src:
        os.fchmod(f.fileno(), mode)
        shutil.copyfileobj(src, f)


def api_entries(s, names) -> dict:
    """{name: SYNO.API.Info entry ({minVersion, maxVersion, path, requestFormat}) or None when not registered}."""
    d = need("SYNO.API.Info", s.call("SYNO.API.Info", "query", version=1, params={"query": ",".join(names)})) or {}
    return {n: d.get(n) if isinstance(d.get(n), dict) else None for n in names}


def api_version(entry: dict, prefer: int) -> int:
    """`prefer` when the NAS registers it for the API, else its highest version."""
    lo, hi = int(entry.get("minVersion") or 1), int(entry.get("maxVersion") or 1)
    return prefer if lo <= prefer <= hi else hi


def _text_param(entry: dict, value: str) -> str:
    """A string field for an API whose requestFormat is JSON, sent as a JSON string: a task id made of digits only
    would otherwise go out as a number."""
    return json.dumps(value) if (entry or {}).get("requestFormat") == "JSON" else value


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _size(n) -> str:
    if n is None:
        return "?"
    if n >= 1e12:
        return f"{n / 1e12:.2f} TB"
    if n >= 1e9:
        return f"{n / 1e9:.2f} GB"
    if n >= 1e6:
        return f"{n / 1e6:.1f} MB"
    return f"{n} bytes"


class _Stopped(NasError):
    """Ctrl-C or a fatal error elsewhere: the upload in progress is abandoned."""


def nas_md5(s, entry: dict, path: str, size: int, stop: threading.Event | None = None) -> str:
    """MD5 of a file on the NAS: SYNO.FileStation.MD5 start {file_path} -> {taskid}, status {taskid} until
    {finished: true, md5}; stop {taskid} when it is abandoned. The wait grows with the file size."""
    v = api_version(entry, 2)
    tid = (need(MD5, s.call(MD5, "start", version=v, params={"file_path": path})) or {}).get("taskid")
    if not tid:
        raise NasError(f"{MD5} start answered no taskid for {path}")
    wait = MD5_WAIT + size / MD5_RATE
    deadline, done = time.time() + wait, False
    try:
        while True:
            st = need(MD5, s.call(MD5, "status", version=v, params={"taskid": _text_param(entry, tid)})) or {}
            if st.get("finished"):
                done = True
                md5 = st.get("md5")
                if not (isinstance(md5, str) and re.fullmatch(r"[0-9a-fA-F]{32}", md5)):
                    raise NasError(f"{MD5} status finished without an MD5 for {path} (fields: "
                                   f"{', '.join(sorted(map(str, st))) or 'none'})")
                return md5.lower()
            if time.time() > deadline:
                raise NasError(f"the NAS did not finish the MD5 of {path} within {wait:.0f} s")
            if stop is None:
                time.sleep(MD5_POLL)
            elif stop.wait(MD5_POLL):
                raise _Stopped("stopped")
    finally:
        if not done:
            try:
                s.call(MD5, "stop", version=v, params={"taskid": _text_param(entry, tid)})
            except NasError:
                pass


def put(s, local: str, dest: str, force: bool, verify: str = "size", dry_run: bool = False) -> tuple:
    if not os.path.isfile(local):
        raise NasError(f"{local}: no such local file")
    name = os.path.basename(local)
    target = dest.rstrip("/") + "/" + name
    have = info(s, [dest, target])
    if have[dest] is not None and not have[dest].get("isdir"):
        raise NasError(f"{dest} is a file; DEST_DIR is the folder the file goes into")
    if have[target] is not None and not force:
        raise NasError(f"{target} exists (use --force to overwrite)")
    size = os.path.getsize(local)
    data = {"local": os.path.abspath(local), "path": target, "bytes": size}
    if dry_run:
        return [f"would send {local} -> {target} ({size} bytes" + (", replacing the file there)" if have[target]
                                                                    else ")") + f", verify {verify}",
                "Dry run: nothing was sent."], dict(data, dry_run=True)
    md5_entry = api_entries(s, [MD5])[MD5] if verify == "md5" else None
    if verify == "md5" and not md5_entry:
        raise NasError(f"{MD5} is not registered on this NAS: --verify size checks the size only; nothing was sent")
    h = hashlib.md5()
    up = s.upload(UPLOAD, "upload", 2,
                  {"path": dest, "create_parents": "true", "overwrite": "true" if force else "false"}, local,
                  on_chunk=h.update)
    if not up.get("ok"):
        raise NasError(f"upload to {dest} failed: {describe_error(UPLOAD, up)}")
    now = info(s, [target])[target]
    got = ((now or {}).get("additional") or {}).get("size")
    if now is None or got != size:
        raise NasError(f"uploaded {local}, but {target} " + ("is not there" if now is None else f"has {got} bytes, "
                                                              f"not {size}"))
    if md5_entry:
        theirs, ours = nas_md5(s, md5_entry, target, size), h.hexdigest()
        if theirs != ours:
            raise NasError(f"uploaded {local}, but the MD5 of {target} on the NAS is {theirs}, not {ours} (sent): "
                           "send it again with --force")
        data["md5"] = ours
    return [f"{local} -> {target} ({size} bytes" + (", MD5 checked)" if md5_entry else ")")], data


# --- put -r -------------------------------------------------------------------------------------------------

def _bad_name(name: str) -> bool:
    """Names upload() cannot put in the multipart file name: a double quote or a control character."""
    return any(ord(c) < 32 or c in ('"', "\x7f") for c in name)


def _walk(root: str, follow: bool) -> dict:
    """The local tree: dirs, files [{rel, path, size, link}], links [{path, target}] (not followed; target
    relative), other (not uploaded), problems (refuse the run). Links are never followed unless `follow`;
    unfollowed ones must point inside root, followed folders must not lead back to one above them."""
    real_root = os.path.realpath(root)

    def inside(p: str) -> bool:
        rp = os.path.realpath(p)
        return rp == real_root or rp.startswith(real_root.rstrip(os.sep) + os.sep)

    out = {"dirs": [], "files": [], "links": [], "other": [], "problems": []}
    st = os.stat(root)
    stack = [("", root, ((st.st_dev, st.st_ino),))]
    while stack:
        rel, path, chain = stack.pop()
        try:
            entries = sorted(os.scandir(path), key=lambda e: e.name)
        except OSError as e:
            out["problems"].append(f"{rel or '.'}: cannot be read ({e.strerror})")
            continue
        for e in entries:
            r = f"{rel}/{e.name}" if rel else e.name
            if _bad_name(e.name):
                out["problems"].append(f"{r!r}: a name with a double quote or a control character cannot be sent")
                continue
            try:
                link = e.is_symlink()
                if link and not follow:
                    target = os.readlink(e.path)
                    if not inside(e.path):
                        out["problems"].append(f"{r} -> {target}: points outside {root} (--follow-symlinks sends "
                                               "the content it points at instead)")
                        continue
                    if os.path.isabs(target):
                        target = os.path.relpath(os.path.realpath(e.path), os.path.realpath(os.path.dirname(e.path)))
                    out["links"].append({"path": r, "target": target})
                elif e.is_dir():
                    est = e.stat()
                    if (est.st_dev, est.st_ino) in chain:
                        out["problems"].append(f"{r}: a link back to a folder above it (a loop)")
                        continue
                    out["dirs"].append(r)
                    stack.append((r, e.path, chain + ((est.st_dev, est.st_ino),)))
                elif e.is_file():
                    out["files"].append({"rel": r, "path": e.path, "size": e.stat().st_size, "link": link})
                elif link:
                    out["problems"].append(f"{r} -> {os.readlink(e.path)}: the link's target does not exist")
                else:
                    out["other"].append({"path": r, "reason": "not a regular file or folder"})
            except OSError as ex:
                out["problems"].append(f"{r}: {ex.strerror}")
    for k, key in (("dirs", None), ("files", "rel"), ("links", "path"), ("other", "path")):
        out[k].sort(key=(lambda x: x) if key is None else (lambda x, key=key: x[key]))
    return out


def share_records(s, additional=("real_path", "perm", "volume_status")) -> dict:
    """{name: list_share record} of the shared folders the signed-in account can see."""
    d = need(LIST, s.call(LIST, "list_share", version=2, params={"additional": list(additional)})) or {}
    return {x.get("name"): x for x in d.get("shares") or [] if x.get("name")}


def volume_space(s, rec: dict) -> dict:
    """{free, total, volume, source} of a shared folder's volume: list_share volume_status, else load_info."""
    a = rec.get("additional") or {}
    real = a.get("real_path") or ""
    vol = "/" + real.strip("/").split("/")[0] if re.match(r"/volume\d+(/|$)", real) else None
    vs = a.get("volume_status") or {}
    free, total = _int(vs.get("freespace")), _int(vs.get("totalspace"))
    if free is not None:
        return {"free": free, "total": total, "volume": vol, "source": "volume_status"}
    r = s.call("SYNO.Storage.CGI.Storage", "load_info", version=1)
    for v in ((r.get("data") or {}).get("volumes") or []) if r.get("ok") and vol else []:
        size = v.get("size") or {}
        t, u = _int(size.get("total")), _int(size.get("used"))
        if v.get("vol_path") == vol and t is not None and u is not None:
            return {"free": t - u, "total": t, "volume": vol, "source": "load_info"}
    return {"free": None, "total": total, "volume": vol, "source": None}


def _listing(s, folder: str) -> dict:
    """{name: List.list record} of one NAS folder."""
    out, offset = {}, 0
    while True:
        d = need(LIST, s.call(LIST, "list", version=2, params={"folder_path": folder, "offset": offset, "limit": 1000,
                                                               "additional": ["size"]})) or {}
        files = d.get("files") or []
        out.update({f.get("name"): f for f in files})
        offset += len(files)
        if not files or offset >= (d.get("total") or 0):
            return out


class _Serial:
    """The session as worker threads use it: DSM calls one at a time (a dropped session is renewed once, by the
    call that finds it), uploads in parallel, each in its own HTTP connection."""

    def __init__(self, s):
        self.s, self.lock = s, threading.Lock()

    def call(self, *a, **kw):
        with self.lock:
            return self.s.call(*a, **kw)

    def upload(self, *a, **kw):
        return self.s.upload(*a, **kw)


class _Run:
    def __init__(self, s, apis: dict, verify: str, total: int):
        self.ls, self.apis, self.verify, self.total = _Serial(s), apis, verify, total
        self.upload_v = api_version(apis[UPLOAD], 2)
        self.stop, self.out, self.done = threading.Event(), threading.Lock(), 0

    def say(self, line: str, count: bool = False) -> None:
        with self.out:
            if count:
                self.done += 1
                line = f"[{self.done}/{self.total}] {line}"
            sys.stderr.write(line + "\n")
            sys.stderr.flush()


def _remove(run: _Run, path: str) -> str | None:
    """Delete one file this run sent (its NAS copy failed the check); None, or why it could not be deleted."""
    try:
        e = run.apis.get(DELETE) or {}
        tid = (need(DELETE, run.ls.call(DELETE, "start", version=2, params={"path": [path], "recursive": False}))
               or {}).get("taskid")
        deadline = time.time() + 60
        while tid:
            st = need(DELETE, run.ls.call(DELETE, "status", version=2, params={"taskid": _text_param(e, tid)})) or {}
            if st.get("finished"):
                break
            if time.time() > deadline:
                return "the delete did not finish within 60 s"
            time.sleep(0.5)
        if info(run.ls, [path])[path] is not None:
            return "it is still there"
    except FATAL:
        raise
    except NasError as ex:
        return str(ex)
    return None


def _send_one(run: _Run, item: dict) -> dict:
    """Upload one file (overwrite when it replaces a copy from this tree), check its size (and MD5) on the NAS;
    a connection error, HTTP error, non-JSON answer or dropped session is retried once."""
    rec = {"path": item["remote"], "local": item["rel"], "bytes": item["size"], "action": item["action"]}
    for attempt in (1, 2):
        if run.stop.is_set():
            return dict(rec, status="cancelled")
        if item["size"] >= 64 << 20:
            run.say(f"  sending {item['rel']} ({_size(item['size'])})" + (" again" if attempt > 1 else ""))
        h, sent = hashlib.md5(), [0]

        def chunk(b, h=h, sent=sent):
            if run.stop.is_set():
                raise _Stopped("stopped")
            h.update(b)
            sent[0] += len(b)

        overwrite = item["action"] == "resend" or attempt > 1  # a retry replaces what the first try left
        t0, error, retry = time.time(), None, False
        try:
            up = run.ls.upload(UPLOAD, "upload", run.upload_v, {"path": item["parent"], "create_parents": "true",
                                                                "overwrite": "true" if overwrite else "false"},
                               item["local_path"], on_chunk=chunk)
        except FATAL:
            run.stop.set()
            raise
        except NasError as e:  # connection error, HTTP error status
            error, retry = str(e), True
        else:
            if not up.get("ok"):
                error = describe_error(UPLOAD, up)
                retry = bool(up.get("raw")) or (up.get("error") or {}).get("code") in RENEW_CODES
        secs = max(time.time() - t0, 1e-6)
        if run.stop.is_set():
            return dict(rec, status="cancelled")
        if error is not None:
            if retry and attempt == 1:
                run.say(f"  {item['rel']}: {error}; sending it once more")
                continue
            run.say(f"FAILED {item['rel']}: {error}", count=True)
            return dict(rec, status="failed", error=error)
        return _check(run, item, rec, h.hexdigest(), sent[0], secs)
    return dict(rec, status="failed", error="not sent")  # not reached


def _check(run: _Run, item: dict, rec: dict, ours: str, sent: int, secs: float) -> dict:
    """After an upload: the size on the NAS, then the MD5 (verify md5). A failed MD5 check deletes the NAS copy,
    so the next run sends the file again instead of skipping it as the same size."""
    rel, size = item["rel"], item["size"]
    try:
        if sent != size:
            raise NasError(f"the local file changed while it was sent ({sent} bytes sent, {size} expected)")
        now = info(run.ls, [item["remote"]])[item["remote"]]
        got = ((now or {}).get("additional") or {}).get("size")
        if now is None or got != size:
            raise NasError("not on the NAS after the upload" if now is None else f"{got} bytes on the NAS, not {size}")
        rec.update(status="sent", seconds=round(secs, 1), mb_per_s=round(size / secs / 1e6, 1))
        if run.verify != "md5":
            run.say(f"sent {rel}  {_size(size)}  {secs:.1f} s  {size / secs / 1e6:.1f} MB/s  size ok", count=True)
            return rec
        try:
            theirs = nas_md5(run.ls, run.apis[MD5], item["remote"], size, run.stop)
        except _Stopped:
            return dict(rec, status="cancelled")
        except FATAL:
            raise
        except NasError as e:
            theirs, why = None, f"MD5 check failed: {e}"
        else:
            why = None if theirs == ours else f"MD5 differs (NAS {theirs}, sent {ours})"
        if why:
            gone = _remove(run, item["remote"])
            why += "; the NAS copy was removed" if gone is None else f"; removing the NAS copy failed ({gone})"
            raise NasError(why)
        rec["md5"] = ours
        run.say(f"sent {rel}  {_size(size)}  {secs:.1f} s  {size / secs / 1e6:.1f} MB/s  md5 ok", count=True)
        return rec
    except FATAL:
        run.stop.set()
        raise
    except _Stopped:
        return dict(rec, status="cancelled")
    except NasError as e:
        run.say(f"FAILED {rel}: {e}", count=True)
        return dict(rec, status="failed", error=str(e))


def _plan(s, root: str, dest: str, args) -> tuple:
    """Every read `put -r` makes before it writes anything: the local tree, the APIs, the share, what is on the NAS,
    the free space. Returns (lines, data, items, run context)."""
    follow, force, verify = bool(args.follow_symlinks), bool(args.force), args.verify or "md5"
    name = os.path.basename(root)
    share = dest.split("/")[1]
    tree = _walk(root, follow)
    problems = list(tree["problems"])
    if tree["links"] and any(f["rel"] == MANIFEST for f in tree["files"]):
        problems.append(f"{MANIFEST}: {root} has a file of that name; put -r writes the list of symbolic links there")
    if problems:
        raise NasError(f"{len(problems)} problem(s) in {root}; nothing was sent:\n  " + "\n  ".join(problems[:50])
                       + ("\n  ..." if len(problems) > 50 else ""))
    apis = api_entries(s, [UPLOAD, MKDIR, DELETE, MD5])
    missing = [n for n in (UPLOAD, MKDIR) + ((MD5,) if verify == "md5" else ()) if not apis[n]]
    if missing:
        raise NasError(f"{', '.join(missing)} not registered on this NAS (SYNO.API.Info); nothing was sent"
                       + ("; --verify size checks sizes only" if MD5 in missing else ""))
    account = getattr(getattr(s, "backend", None), "account", None) or "the signed-in account"
    rec = share_records(s).get(share)
    if rec is None:
        raise NasError(f"no shared folder {share!r} that {account} can see (nas share list; nas share create {share})")
    right = ((rec.get("additional") or {}).get("perm") or {}).get("share_right")
    if right == "RO":
        raise NasError(f"{account} can only read /{share}; give it read/write in Control Panel > Shared Folder > "
                       f"{share} > Edit > Permissions; nothing was sent")
    top = dest + "/" + name
    have = info(s, [dest, top])
    for p, what in ((dest, "DEST_DIR is the folder the tree goes into"), (top, f"the folder {name} goes there")):
        if have[p] is not None and not have[p].get("isdir"):
            raise NasError(f"{p} is a file on the NAS; {what}; nothing was sent")
    rdirs = [top] + [f"{top}/{d}" for d in tree["dirs"]]
    found = {}
    if have[top] is not None:
        for i in range(0, len(rdirs), BATCH):
            found.update(info(s, rdirs[i:i + BATCH]))
    clash = [p for p in rdirs if found.get(p) is not None and not found[p].get("isdir")]
    present = {p: _listing(s, p) for p in rdirs if found.get(p) is not None and found[p].get("isdir")}
    items = []
    for f in tree["files"]:
        sub = posixpath.dirname(f["rel"])
        parent = f"{top}/{sub}" if sub else top
        base = posixpath.basename(f["rel"])
        there = present.get(parent, {}).get(base)
        size_there = ((there or {}).get("additional") or {}).get("size") if there else None
        if there is not None and there.get("isdir"):
            clash.append(f"{parent}/{base}")
            continue
        action = "new" if there is None else "skip" if size_there == f["size"] and not force else "resend"
        items.append({"rel": f["rel"], "local_path": f["path"], "size": f["size"], "parent": parent,
                      "remote": f"{parent}/{base}", "action": action, "nas_bytes": size_there, "link": f["link"]})
    if clash:
        raise NasError(f"{len(clash)} path(s) are a file on the NAS where the tree has a folder, or a folder where it "
                       "has a file; nothing was sent:\n  " + "\n  ".join(clash[:50]))
    manifest = None
    if tree["links"]:
        body = json.dumps({"version": 1, "written_by": "nas fs put -r", "root": name, "symlinks": tree["links"]},
                          indent=2) + "\n"
        manifest = {"path": f"{top}/{MANIFEST}", "body": body}
    send = [i for i in items if i["action"] != "skip"]
    to_send = sum(i["size"] for i in send) + (len(manifest["body"]) if manifest else 0)
    space = volume_space(s, rec)
    free, total = space["free"], space["total"]
    reserve = int(RESERVE * (total if total else free or 0))
    space.update(reserve=reserve, to_send=to_send,
                 ok=free is not None and to_send <= free - reserve)
    new_dirs = [p for p in rdirs if found.get(p) is None]
    data = {"local": root, "dest": dest, "root": top, "dry_run": bool(args.dry_run), "verify": verify,
            "jobs": 2 if args.jobs is None else args.jobs, "follow_symlinks": follow, "force": force, "space": space,
            "folders_to_create": new_dirs, "symlinks": tree["links"], "manifest": manifest and manifest["path"],
            "not_sent": tree["other"]}
    n = {a: sum(1 for i in items if i["action"] == a) for a in ("new", "resend", "skip")}
    lines = [f"{root} -> {top}",
             f"{len(items)} files, {_size(sum(i['size'] for i in items))}: {n['new']} new, {n['resend']} to send "
             f"again ({'--force' if force else 'size differs on the NAS'}), {n['skip']} already there with the same "
             "size (skipped)",
             f"{len(new_dirs)} folder(s) to create; verify {verify}; {data['jobs']} upload(s) at a time"]
    if tree["links"]:
        lines.append(f"{len(tree['links'])} symbolic link(s) not followed, listed in {manifest['path']}:")
        lines += [f"  {clean(x['path'], 400)} -> {clean(x['target'], 400)}" for x in tree["links"]]
    if tree["other"]:
        lines.append(f"{len(tree['other'])} entr(ies) not sent: " + ", ".join(clean(x["path"], 200)
                                                                          for x in tree["other"][:20]))
    vol = space["volume"] or "the volume"
    if free is None:
        lines.append(f"free space on {vol} of /{share}: unknown (list_share volume_status and load_info)")
    else:
        lines.append(f"free space on {vol}: {_size(free)}, {_size(reserve)} kept free ({RESERVE:.0%} of "
                     f"{_size(total if total else free)}); {_size(to_send)} to send: "
                     + ("ok" if space["ok"] else "NOT ENOUGH"))
    return lines, data, items, (apis, manifest, share)


def put_tree(s, local: str, dest: str, args) -> tuple:
    """`put -r LOCAL_DIR DEST_DIR`: LOCAL_DIR's folder goes into DEST_DIR (DEST_DIR/NAME). Every read first, then
    folders, then the files (--jobs at a time), then the list of symbolic links."""
    root = os.path.abspath(os.path.expanduser(local))
    if not os.path.isdir(root):
        raise NasError(f"{local}: no such local folder")
    if not os.path.basename(root) or _bad_name(os.path.basename(root)):
        raise NasError(f"{local}: no folder name to create in {dest}")
    if dest.count("/") < 1 or dest == "/":
        raise NasError("DEST_DIR is a folder in a shared folder: /SHARE or /SHARE/dir")
    jobs = 2 if args.jobs is None else args.jobs
    if not 1 <= jobs <= MAX_JOBS:
        raise NasError(f"--jobs {jobs}: 1 to {MAX_JOBS}")
    t0 = time.time()
    lines, data, items, (apis, manifest, share) = _plan(s, root, dest, args)
    data["files"] = [{"path": i["remote"], "local": i["rel"], "bytes": i["size"], "action": i["action"],
                      "status": "planned" if i["action"] != "skip" else "skipped"} for i in items]
    space = data["space"]
    if args.dry_run:
        for i in items:
            lines.append({"new": "  send   ", "resend": "  resend ", "skip": "  skip   "}[i["action"]]
                         + clean(i["rel"], 400) + f" ({_size(i['size'])}"
                         + (f"; {i['nas_bytes']} bytes on the NAS" if i["action"] == "resend" and i["nas_bytes"]
                            is not None else "") + ")")
        if manifest:
            lines.append(f"  write  {MANIFEST} ({len(manifest['body'])} bytes)")
        verified = sum(1 for i in items if i["action"] != "skip") if data["verify"] == "md5" else 0
        lines.append(f"Dry run: nothing was sent. {verified} file(s) would be checked by MD5 on the NAS."
                     + ("" if space["ok"] else " The free-space check would refuse this run."))
        return lines, data, 0 if space["ok"] else 1
    if not space["ok"]:
        if space["free"] is None:
            raise NasError(f"could not read the free space of /{share}'s volume (list_share volume_status, "
                           "load_info); nothing was sent")
        raise NasError(f"not enough space: {_size(space['to_send'])} to send, {_size(space['free'])} free on "
                       f"{space['volume'] or 'the volume'} and {_size(space['reserve'])} ({RESERVE:.0%}) kept free; "
                       "nothing was sent")
    for i in range(0, len(data["folders_to_create"]), BATCH):
        part_ = data["folders_to_create"][i:i + BATCH]
        need(MKDIR, s.call(MKDIR, "create", version=api_version(apis[MKDIR], 2), params={
            "folder_path": [p.rsplit("/", 1)[0] for p in part_], "name": [p.rsplit("/", 1)[1] for p in part_],
            "force_parent": True}))
    todo = [i for i in items if i["action"] != "skip"]
    run = _Run(s, apis, data["verify"], len(todo) + (1 if manifest else 0))
    results = {}
    if todo:
        results = _parallel(run, todo, jobs, data)
    tmpdir = None
    try:
        if manifest:
            tmpdir = tempfile.mkdtemp(prefix="nas-put-")
            path = os.path.join(tmpdir, MANIFEST)
            with open(path, "w", encoding="utf-8") as f:
                f.write(manifest["body"])
            m = {"rel": MANIFEST, "local_path": path, "size": os.path.getsize(path), "parent": data["root"],
                 "remote": manifest["path"], "action": "resend"}
            data["manifest_status"] = _send_one(run, m)["status"]
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)
    for f in data["files"]:
        f.update(results.get(f["path"], {}))
    done = [f for f in data["files"] if f["status"] == "sent"]
    bad = [f for f in data["files"] if f["status"] in ("failed", "cancelled")]
    if manifest and data["manifest_status"] != "sent":
        bad.append({"local": MANIFEST, "status": data["manifest_status"], "error": "the list of symbolic links"})
    secs = time.time() - t0
    sent_bytes = sum(f["bytes"] for f in done)
    data["summary"] = {"files": len(items), "sent": len(done), "bytes": sent_bytes,
                       "skipped": sum(1 for f in data["files"] if f["status"] == "skipped"),
                       "failed": len(bad), "seconds": round(secs, 1),
                       "mb_per_s": round(sent_bytes / secs / 1e6, 1) if secs > 0 else 0.0,
                       "md5_checked": sum(1 for f in done if f.get("md5"))}
    data["retry"] = [f["local"] for f in bad]
    sm = data["summary"]
    lines.append(f"{sm['files']} files: {sm['sent']} sent ({_size(sent_bytes)}), {sm['skipped']} skipped (the same "
                 f"size was there; not checked by MD5 in this run), {sm['failed']} failed; {sm['seconds']} s, "
                 f"{sm['mb_per_s']} MB/s" + (f"; {sm['md5_checked']} checked by MD5" if data["verify"] == "md5"
                                             else ""))
    if bad:
        lines.append("Not sent or not verified (run the same command again to send them):")
        lines += [f"  {clean(f['local'], 400)}: {clean(f.get('error') or f['status'], 400)}" for f in bad]
    return lines, data, 1 if bad else 0


def _parallel(run: _Run, todo: list, jobs: int, data: dict) -> dict:
    """{remote path: result} of the uploads, `jobs` at a time. Ctrl-C or a sign-in / certificate / reachability
    error stops every upload at its next block."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    results = {}
    pool = ThreadPoolExecutor(max_workers=min(jobs, len(todo)))
    try:
        futs = [pool.submit(_send_one, run, i) for i in todo]
        for f in as_completed(futs):
            r = f.result()
            results[r["path"]] = r
    except FATAL as e:
        run.stop.set()
        pool.shutdown(wait=True)
        raise type(e)(f"{e} (stopped; the same command resumes: files already on the NAS with the same size are "
                      "skipped)")
    except BaseException:
        run.stop.set()
        raise
    finally:
        pool.shutdown(wait=True)
    return results


def rm(s, path: str, yes: bool, timeout: float) -> tuple:
    if path.count("/") < 2:
        raise NasError(f"{path} is a shared folder: `nas fs rm` deletes files and folders inside shared folders")
    cur = info(s, [path])[path]
    if cur is None:
        raise NasError(f"{path}: no such file or folder")
    what = f"{path} and everything in it" if cur.get("isdir") else path
    if not yes:
        raise InputRequired(f"`nas fs rm` deletes {what}: add --yes (or NAS_YES=1)")
    api = "SYNO.FileStation.Delete"
    task = (need(api, s.call(api, "start", version=2, params={"path": [path], "recursive": True})) or {}).get("taskid")
    deadline = time.time() + timeout
    while task:
        st = need(api, s.call(api, "status", version=2, params={"taskid": task})) or {}
        if st.get("finished"):
            break
        if time.time() > deadline:
            raise NasError(f"deleting {path} did not finish within {int(timeout)} s (File Station keeps going)")
        time.sleep(1)
    if info(s, [path])[path] is not None:
        raise NasError(f"File Station finished, but {path} is still there (permissions?)")
    return [f"deleted {what}"], {"path": path, "deleted": True, "isdir": bool(cur.get("isdir"))}


PUT_FLAGS = ("recursive", "jobs", "verify", "follow_symlinks", "dry_run")


def fs(s, args):
    act, paths = args.action, list(args.paths or [])
    for flag in ("secret", "no_follow"):
        if getattr(args, flag, False) and act != "get":
            raise NasError(f"--{flag.replace('_', '-')} goes with nas fs get")
    for flag in PUT_FLAGS:
        if getattr(args, flag, None) not in (None, False) and act != "put":
            raise NasError(f"--{flag.replace('_', '-')} goes with nas fs put")
    want = {"ls": (0, 1), "mkdir": (1, 1), "get": (1, 2), "rm": (1, 1), "put": (2, 2)}[act]
    if not want[0] <= len(paths) <= want[1]:
        usage = {"ls": "nas fs ls [PATH]", "mkdir": "nas fs mkdir PATH",
                 "get": "nas fs get PATH [LOCAL | -o FILE] [--secret]",
                 "rm": "nas fs rm PATH --yes", "put": "nas fs put LOCAL_FILE DEST_DIR | put -r LOCAL_DIR DEST_DIR"}[act]
        raise NasError(f"usage: {usage}")
    if act == "ls":
        return ls(s, fs_path(paths[0]) if paths else "/")
    if act == "mkdir":
        return mkdir(s, fs_path(paths[0]))
    if act == "get":
        if len(paths) == 2 and args.output:
            raise NasError("give the local file once: LOCAL or -o FILE")
        return get(s, fs_path(paths[0]), paths[1] if len(paths) == 2 else args.output, args.force, args.json,
                   bool(getattr(args, "secret", False)), bool(getattr(args, "no_follow", False)))
    if act == "put":
        dest = fs_path(paths[1])
        if os.path.isdir(paths[0]):
            if not getattr(args, "recursive", False):
                raise NasError(f"{paths[0]} is a folder: nas fs put -r {paths[0]} {paths[1]} sends it and everything "
                               "in it")
            return put_tree(s, paths[0], dest, args)
        for flag in ("jobs", "follow_symlinks"):
            if getattr(args, flag, None) not in (None, False):
                raise NasError(f"--{flag.replace('_', '-')} goes with nas fs put -r LOCAL_DIR")
        return put(s, paths[0], dest, args.force, getattr(args, "verify", None) or "size",
                   bool(getattr(args, "dry_run", False)))
    return rm(s, fs_path(paths[0]), args.yes, args.timeout)
