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
import shlex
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
VERIFY_MANIFEST = ".nas-verify-manifest.json"  # what `verify -r` checked: path, size, MD5, links
SKIP_NAMES = ("@eaDir", "#recycle", "#snapshot")  # DSM's own folders, left out of NAS trees
MAX_JOBS = 8
BATCH = 100  # paths per getinfo / CreateFolder call
RESERVE = 0.05  # share of the volume's total size `put -r` leaves free
MD5_POLL = 1.0  # seconds between SYNO.FileStation.MD5 status calls
MD5_WAIT = 120  # seconds the NAS gets for an MD5, plus one second per MD5_RATE bytes
MD5_RATE = 20e6
MD5_MAX_WAIT = 7200  # the time for MD5s at once stops at 2 h; one MD5 alone still gets MD5_WAIT + size / MD5_RATE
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


class _MD5Late(NasError):
    """The NAS did not finish an MD5 within `wait` seconds: that says nothing about the file."""

    def __init__(self, msg: str, wait: float):
        super().__init__(msg)
        self.wait = wait


def nas_md5(s, entry: dict, path: str, size: int, stop: threading.Event | None = None, meanwhile=None,
            at_once: int = 1) -> str:
    """MD5 of a file on the NAS: SYNO.FileStation.MD5 start {file_path} -> {taskid}, status {taskid} until
    {finished: true, md5}; stop {taskid} when it is abandoned. The wait grows with the file size, times `at_once`
    (the MD5s the NAS may compute at the same time share its read rate); that share stops at MD5_MAX_WAIT, but never
    below the wait of one MD5 alone. meanwhile() runs after the start, while the NAS computes (e.g. the local MD5)."""
    v = api_version(entry, 2)
    if stop is not None and stop.is_set():
        raise _Stopped("stopped")
    tid = (need(MD5, s.call(MD5, "start", version=v, params={"file_path": path})) or {}).get("taskid")
    if not tid:
        raise NasError(f"{MD5} start answered no taskid for {path}")
    wait = min(MD5_WAIT + size * at_once / MD5_RATE, max(MD5_MAX_WAIT, MD5_WAIT + size / MD5_RATE))
    deadline, done = time.time() + wait, False
    try:
        if meanwhile is not None:
            meanwhile()
            deadline = max(deadline, time.time() + MD5_WAIT)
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
                raise _MD5Late(f"the NAS did not finish the MD5 of {path} within {wait:.1f} s", wait)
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
    """The local tree: dirs, files [{rel, path, size, link}], links [{path, target[, outside]}] (not sent; target
    relative when it points inside root), other (not sent), problems (stop the run: names that cannot be sent,
    folders that cannot be read). Links are not followed unless `follow`; a link that points outside root, or (with
    `follow`) one whose target is missing or a folder above it, is recorded as a link."""
    real_root = os.path.realpath(root)

    def inside(p: str) -> bool:
        rp = os.path.realpath(p)
        return rp == real_root or rp.startswith(real_root.rstrip(os.sep) + os.sep)

    def as_link(r: str, path: str) -> dict:
        target = os.readlink(path)
        if not inside(path):
            return {"path": r, "target": target, "outside": True}
        if os.path.isabs(target):
            target = os.path.relpath(os.path.realpath(path), os.path.realpath(os.path.dirname(path)))
        return {"path": r, "target": target}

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
                    out["links"].append(as_link(r, e.path))
                elif e.is_dir():
                    est = e.stat()
                    if (est.st_dev, est.st_ino) in chain:  # only links lead back up
                        out["links"].append(dict(as_link(r, e.path), reason="a folder above it (a loop)"))
                        continue
                    out["dirs"].append(r)
                    stack.append((r, e.path, chain + ((est.st_dev, est.st_ino),)))
                elif e.is_file():
                    out["files"].append({"rel": r, "path": e.path, "size": e.stat().st_size, "link": link})
                elif link:
                    out["links"].append(dict(as_link(r, e.path), reason="its target does not exist"))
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
    call that finds it), uploads in parallel, each in its own HTTP connection. Once `stop` is set, a call that
    waited for the lock is not sent (_Stopped); only `stop` calls (an MD5 or delete task abandoned) still go out."""

    def __init__(self, s, stop: threading.Event | None = None):
        self.s, self.lock, self.stop = s, threading.Lock(), stop

    def call(self, *a, **kw):
        with self.lock:
            if self.stop is not None and self.stop.is_set() and (a[1] if len(a) > 1 else kw.get("method")) != "stop":
                raise _Stopped("stopped")
            return self.s.call(*a, **kw)

    def upload(self, *a, **kw):
        return self.s.upload(*a, **kw)


class _Run:
    def __init__(self, s, apis: dict, verify: str, total: int):
        self.stop, self.out, self.done = threading.Event(), threading.Lock(), 0
        self.ls, self.apis, self.verify, self.total = _Serial(s, self.stop), apis, verify, total
        self.upload_v = api_version(apis[UPLOAD], 2) if apis.get(UPLOAD) else 2
        self.at_once = 1  # MD5s the NAS may compute at the same time (nas_md5 at_once)
        self.unchecked = set()  # remote paths left at full size without a matching MD5: the next run skips them

    def say(self, line: str, count: bool = False) -> None:
        with self.out:
            if count:
                self.done += 1
                line = f"[{self.done}/{self.total}] {line}"
            sys.stderr.write(line + "\n")
            sys.stderr.flush()


def _touch(run: _Run, path: str) -> None:
    """One read through the serialized session before a retry: a dropped session is renewed there, once."""
    try:
        info(run.ls, [path])
    except FATAL:
        run.stop.set()
        raise
    except NasError:
        pass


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


def _cancelled(run: _Run, rec: dict, sent: int | None = None) -> dict:
    """A cancelled file; with `sent` equal to its size (verify md5) it reached the NAS whole without its MD5 check,
    so the next run skips it by size: put_tree lists it apart (nas fs verify -r checks it)."""
    if run.verify == "md5" and sent == rec["bytes"]:
        run.unchecked.add(rec["path"])
    return dict(rec, status="cancelled")


def _send_one(run: _Run, item: dict, check=None) -> dict:
    """Upload one file (overwrite when it replaces a copy from this tree), check its size (and MD5) on the NAS;
    a connection error, HTTP error, non-JSON answer or dropped session is retried once. check(run, item, rec, md5,
    sent, secs) takes the sent file instead of `_check` here (`_parallel` hands it to its check pool: a Future)."""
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
            # put -r created every parent before starting workers. Asking each parallel upload to create
            # it again can make DSM answer 414 (already exists) for one of the new files.
            up = run.ls.upload(UPLOAD, "upload", run.upload_v, {"path": item["parent"], "create_parents": "false",
                                                                "overwrite": "true" if overwrite else "false"},
                               item["local_path"], on_chunk=chunk)
        except FATAL:
            run.stop.set()
            raise
        except NasError as e:  # connection error, HTTP error status
            error, retry = str(e), True
        except OSError as e:  # the local file went away or cannot be read
            error = f"{item['local_path']}: {e.strerror or e}"
        else:
            if not up.get("ok"):
                error = describe_error(UPLOAD, up)
                retry = bool(up.get("raw")) or (up.get("error") or {}).get("code") in RENEW_CODES
        secs = max(time.time() - t0, 1e-6)
        if run.stop.is_set():
            return _cancelled(run, rec, sent[0] if error is None else None)
        if error is not None:
            if retry and attempt == 1:
                run.say(f"  {item['rel']}: {error}; sending it once more")
                _touch(run, item["parent"])
                continue
            run.say(f"FAILED {item['rel']}: {error}", count=True)
            return dict(rec, status="failed", error=error)
        return (check or _check)(run, item, rec, h.hexdigest(), sent[0], secs)
    return dict(rec, status="failed", error="not sent")  # not reached


def _check(run: _Run, item: dict, rec: dict, ours: str, sent: int, secs: float) -> dict:
    """After an upload: the size on the NAS, then the MD5 (verify md5). An MD5 that differs deletes the NAS copy, so
    the next run sends the file again instead of skipping it as the same size; an MD5 the NAS did not give (in time
    or at all) keeps it: that is no sign of a bad copy."""
    rel, size = item["rel"], item["size"]
    try:
        if run.stop.is_set():  # no MD5 task starts after a stop (nas_md5 looks again before its start)
            return _cancelled(run, rec, sent)
        if sent != size:
            raise NasError(f"the local file changed while it was sent ({sent} bytes sent, {size} expected)")
        try:
            now = info(run.ls, [item["remote"]])[item["remote"]]
        except NasError:
            if run.verify == "md5":  # sent whole, size not read: the next run skips it by size, so it is listed apart
                run.unchecked.add(item["remote"])
            raise
        got = ((now or {}).get("additional") or {}).get("size")
        if now is None or got != size:
            raise NasError("not on the NAS after the upload" if now is None else f"{got} bytes on the NAS, not {size}")
        rec.update(status="sent", seconds=round(secs, 1), mb_per_s=round(size / secs / 1e6, 1))
        if run.verify != "md5":
            run.say(f"sent {rel}  {_size(size)}  {secs:.1f} s  {size / secs / 1e6:.1f} MB/s  size ok", count=True)
            return rec
        try:
            theirs = nas_md5(run.ls, run.apis[MD5], item["remote"], size, run.stop, at_once=run.at_once)
        except _Stopped:
            return _cancelled(run, rec, sent)
        except FATAL:
            raise
        except NasError as e:
            run.unchecked.add(item["remote"])
            raise NasError((f"MD5 not finished within {e.wait:.1f} s" if isinstance(e, _MD5Late) else
                            f"MD5 check failed: {e}") + "; the NAS copy was kept (the same command skips it as the "
                           "same size): run nas fs verify -r with the same arguments")
        if theirs != ours:
            why = f"MD5 differs (NAS {theirs}, sent {ours})"
            gone = _remove(run, item["remote"])
            if gone is None:
                why += "; the NAS copy was removed"
            else:
                run.unchecked.add(item["remote"])
                why += (f"; removing the NAS copy failed ({gone}): the same command skips it as the same size, so "
                        "delete it with nas fs rm, or send the tree again with --force")
            raise NasError(why)
        rec["md5"] = ours
        run.say(f"sent {rel}  {_size(size)}  {secs:.1f} s  {size / secs / 1e6:.1f} MB/s  md5 ok", count=True)
        return rec
    except FATAL:
        run.stop.set()
        raise
    except _Stopped:
        return _cancelled(run, rec, sent)
    except NasError as e:
        run.say(f"FAILED {rel}: {e}", count=True)
        return dict(rec, status="failed", error=str(e))


def _plan(s, root: str, dest: str, args) -> tuple:
    """Every read `put -r` makes before it writes anything: the local tree, the APIs, the share, what is on the NAS,
    the free space. Returns (lines, data, items, run context)."""
    follow, force, verify = bool(args.follow_symlinks), bool(args.force), args.verify or "md5"
    check_skipped = bool(args.check_skipped)
    if check_skipped and verify != "md5":
        raise NasError("--check-skipped needs --verify md5; nothing was sent")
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
    checked_skipped = 0
    if check_skipped:
        stop = threading.Event()
        for item in items:
            if item["action"] != "skip":
                continue
            local = {}

            def read_local():
                local["md5"], local["bytes"] = _local_md5(item["local_path"], stop)

            try:
                remote_md5 = nas_md5(s, apis[MD5], item["remote"], item["size"], meanwhile=read_local)
            except OSError as e:
                raise NasError(f"could not read {clean(item['rel'], 400)} for --check-skipped: {e}; "
                               "nothing was sent") from e
            if local["bytes"] != item["size"]:
                raise NasError(f"{clean(item['rel'], 400)} changed size during --check-skipped; nothing was sent")
            if local["md5"] != remote_md5:
                raise NasError(f"{clean(item['rel'], 400)} has the same size but MD5 differs on the NAS; "
                               "nothing was sent (use --force to replace existing copies)")
            checked_skipped += 1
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
            "check_skipped": check_skipped, "skipped_md5_checked": checked_skipped,
            "folders_to_create": new_dirs, "symlinks": tree["links"], "manifest": manifest and manifest["path"],
            "not_sent": tree["other"]}
    n = {a: sum(1 for i in items if i["action"] == a) for a in ("new", "resend", "skip")}
    skip_note = "size and MD5 (skipped)" if check_skipped else "size (skipped; not checked by MD5)"
    lines = [f"{root} -> {top}",
             f"{len(items)} files, {_size(sum(i['size'] for i in items))}: {n['new']} new, {n['resend']} to send "
             f"again ({'--force' if force else 'size differs on the NAS'}), {n['skip']} already there with the same "
             + skip_note,
             f"{len(new_dirs)} folder(s) to create; verify {verify}; {data['jobs']} upload(s) at a time"]
    if tree["links"]:
        lines.append(f"{len(tree['links'])} symbolic link(s) not followed, listed in {manifest['path']}:")
        lines += [f"  {clean(x['path'], 400)} -> {clean(x['target'], 400)}"
                  + (" (outside LOCAL_DIR: nothing sent for it)" if x.get("outside") else "")
                  + (f" (not followed: {x['reason']})" if x.get("reason") else "") for x in tree["links"]]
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
    results, tmpdir = {}, None
    try:
        if todo:
            results = _parallel(run, todo, jobs, data)
        if manifest:
            tmpdir = tempfile.mkdtemp(prefix="nas-put-")
            path = os.path.join(tmpdir, MANIFEST)
            with open(path, "w", encoding="utf-8") as f:
                f.write(manifest["body"])
            m = {"rel": MANIFEST, "local_path": path, "size": os.path.getsize(path), "parent": data["root"],
                 "remote": manifest["path"], "action": "resend"}
            data["manifest_status"] = _send_one(run, m)["status"]
    except KeyboardInterrupt:  # Ctrl-C: no summary, so name the files the next run would skip unchecked (exit 130)
        if run.unchecked:
            rels = {i["remote"]: i["rel"] for i in todo}
            names = sorted(clean(rels.get(p, p), 200) for p in run.unchecked)
            run.say(f"stopped: {len(names)} file(s) on the NAS at full size without a matching MD5: "
                    + ", ".join(names[:10]) + (f" ... and {len(names) - 10} more" if len(names) > 10 else ""))
            run.say(f"the same command skips them by size: run nas fs verify -r {shlex.quote(root)} "
                    f"{shlex.quote(dest)} to check them")
        raise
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
                       "skipped_md5_checked": data["skipped_md5_checked"], "failed": len(bad), "seconds": round(secs, 1),
                       "mb_per_s": round(sent_bytes / secs / 1e6, 1) if secs > 0 else 0.0,
                       "md5_checked": sum(1 for f in done if f.get("md5"))}
    data["retry"] = [f["local"] for f in bad]
    sm = data["summary"]
    skip_note = "same size and MD5 checked" if data["check_skipped"] else "same size; not checked by MD5 in this run"
    lines.append(f"{sm['files']} files: {sm['sent']} sent ({_size(sent_bytes)}), {sm['skipped']} skipped ("
                 + skip_note + f"), {sm['failed']} failed; {sm['seconds']} s, "
                 f"{sm['mb_per_s']} MB/s" + (f"; {sm['md5_checked']} checked by MD5" if data["verify"] == "md5"
                                             else ""))
    links = data["symlinks"]
    sm["symlinks"], sm["symlinks_outside"] = len(links), sum(1 for x in links if x.get("outside"))
    if links:
        lines.append(f"{len(links)} symbolic link(s) recorded in {MANIFEST}, nothing sent for them"
                     + (f"; {sm['symlinks_outside']} point outside LOCAL_DIR" if sm["symlinks_outside"] else ""))
    kept = [f for f in bad if f.get("path") in run.unchecked]
    again = [f for f in bad if f.get("path") not in run.unchecked]
    for group, head in ((again, "Not sent or not verified (run the same command again to send them):"),
                        (kept, "On the NAS at full size without a matching MD5 (the same command skips them as the "
                               "same size; nas fs verify -r with the same arguments checks them):")):
        if group:
            lines.append(head)
            lines += [f"  {clean(f['local'], 400)}: {clean(f.get('error') or f['status'], 400)}" for f in group]
    return lines, data, 1 if bad else 0


def _parallel(run: _Run, todo: list, jobs: int, data: dict) -> dict:
    """{remote path: result} of the uploads, `jobs` at a time. With --verify md5 a sent file's check (size, then the
    NAS's MD5) runs in a pool of its own and the upload worker takes the next file, so the next upload goes on while
    the NAS reads the previous file back. At most `jobs` checks at a time: a worker whose file is sent waits for a
    free one before it takes the next file. Ctrl-C or a sign-in / certificate / reachability error stops every upload
    and check at its next block (MD5 tasks started on the NAS are stopped while the session is still usable)."""
    import queue
    from concurrent.futures import Future, ThreadPoolExecutor
    results, n, ended = {}, min(jobs, len(todo)), queue.Queue()  # futures as they end, from both pools
    sends = ThreadPoolExecutor(max_workers=n)
    checks = ThreadPoolExecutor(max_workers=n) if run.verify == "md5" else None
    slots = threading.Semaphore(n)
    if checks:
        # Up to n MD5s read on the NAS at once, also ones that start after this one: each waits for n times one.
        run.at_once = n

    def hand_off(run, item, rec, ours, sent, secs):
        while not slots.acquire(timeout=0.2):
            if run.stop.is_set():
                return _cancelled(run, rec, sent)
        if run.stop.is_set():
            slots.release()
            return _cancelled(run, rec, sent)

        def check():
            try:
                return _check(run, item, rec, ours, sent, secs)
            finally:
                slots.release()
        return checks.submit(check)

    try:
        for i in todo:
            sends.submit(_send_one, run, i, hand_off if checks else None).add_done_callback(ended.put)
        left = len(todo)
        while left:
            r = ended.get().result()
            if isinstance(r, Future):  # sent; its check is running
                r.add_done_callback(ended.put)
            else:
                results[r["path"]] = r
                left -= 1
    except FATAL as e:
        run.stop.set()
        raise type(e)(f"{e} (stopped; the same command resumes: files already on the NAS with the same size are "
                      "skipped" + (", also those sent whose MD5 check had not ended: nas fs verify -r with the same "
                                   "arguments checks them" if checks else "") + ")")
    except BaseException:
        run.stop.set()
        raise
    finally:
        sends.shutdown(wait=True)  # first: a worker may still hand a file to the check pool
        if checks:
            checks.shutdown(wait=True)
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


# --- verify -r, get -r ------------------------------------------------------------------------------------

def _safe_name(name: str) -> bool:
    """A NAS file name that can be a local name: no '/', not '.' or '..', no control characters."""
    return bool(name) and name not in (".", "..") and "/" not in name and not any(ord(c) < 32 for c in name)


def _nas_tree(s, top: str) -> dict:
    """{dirs: [rel], files: {rel: {path, size}}, odd: [rel]} below a NAS folder; DSM's own @eaDir, #recycle and
    #snapshot are left out; odd: names that cannot be local names."""
    out = {"dirs": [], "files": {}, "odd": []}
    stack = [(top, "")]
    while stack:
        folder, rel = stack.pop()
        for name, f in sorted(_listing(s, folder).items(), key=lambda x: str(x[0])):
            name = str(name)
            if name in SKIP_NAMES:
                continue
            r = f"{rel}/{name}" if rel else name
            if not _safe_name(name):
                out["odd"].append(r)
            elif f.get("isdir"):
                out["dirs"].append(r)
                stack.append((f"{folder}/{name}", r))
            else:
                out["files"][r] = {"path": f"{folder}/{name}", "size": _int((f.get("additional") or {}).get("size"))}
    out["dirs"].sort()
    return out


def _fetch_json(s, path: str, limit: int = 16 << 20):
    """A small JSON file from the NAS (a manifest), through a temporary local file."""
    if s.backend_name != "password":
        raise NasError(f"the {s.backend_name} backend cannot download files; use --backend password")
    tmpdir = tempfile.mkdtemp(prefix="nas-json-")
    try:
        tmp = os.path.join(tmpdir, "f")
        n = s.backend.download_to(path, tmp)
        if n > limit:
            raise NasError(f"{path}: {n} bytes, more than a manifest")
        with open(tmp, encoding="utf-8") as f:
            return json.load(f)
    except ValueError as e:
        raise NasError(f"{path}: not JSON ({e})")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _local_md5(path: str, stop: threading.Event) -> tuple:
    """(MD5, bytes) of a local file, read in 1 MB blocks."""
    h, n = hashlib.md5(), 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            if stop.is_set():
                raise _Stopped("stopped")
            h.update(block)
            n += len(block)
    return h.hexdigest(), n


def _verify_one(run: _Run, rel: str, lf: dict, nf: dict) -> dict:
    """Local MD5 (read while the NAS computes its own) against SYNO.FileStation.MD5."""
    rec = {"path": rel, "size": lf["size"], "nas_path": nf["path"]}
    got = {}

    def local():
        got["md5"], got["n"] = _local_md5(lf["path"], run.stop)

    try:
        theirs = nas_md5(run.ls, run.apis[MD5], nf["path"], lf["size"], run.stop, meanwhile=local,
                         at_once=run.at_once)
    except FATAL:
        run.stop.set()
        raise
    except _Stopped:
        return dict(rec, status="cancelled")
    except (NasError, OSError) as e:
        run.say(f"FAILED {rel}: {e}", count=True)
        return dict(rec, status="error", error=str(e))
    rec.update(md5=got["md5"], nas_md5=theirs)
    if got["n"] != lf["size"]:
        rec.update(status="error", error=f"the local file changed while it was read ({got['n']} bytes)")
    elif theirs != got["md5"]:
        rec.update(status="differs", error=f"MD5 differs (NAS {theirs}, local {got['md5']})")
    else:
        rec["status"] = "ok"
    run.say(("ok     " if rec["status"] == "ok" else "FAILED ") + f"{rel}  {_size(lf['size'])}"
            + (f"  {rec['error']}" if rec.get("error") else "  md5 ok"), count=True)
    return rec


def _pool(run: _Run, fn, items: list, jobs: int) -> list:
    """fn(run, item) for every item, `jobs` at a time; Ctrl-C or a fatal error stops the others at their next block."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    out = []
    if not items:
        return out
    pool = ThreadPoolExecutor(max_workers=min(jobs, len(items)))
    try:
        for f in as_completed([pool.submit(fn, run, i) for i in items]):
            out.append(f.result())
    except FATAL as e:
        run.stop.set()
        pool.shutdown(wait=True)
        raise type(e)(f"{e} (stopped; run the same command again)")
    except BaseException:
        run.stop.set()
        raise
    finally:
        pool.shutdown(wait=True)
    return out


def _write_local_manifest(path: str, doc: dict) -> str:
    """--manifest FILE: written next to it and moved into place (mode 644); never through a link or into a folder."""
    import stat
    out = os.path.abspath(os.path.expanduser(path))
    if os.path.lexists(out) and not stat.S_ISREG(os.lstat(out).st_mode):
        raise NasError(f"--manifest {out} exists and is not a regular file (a folder or a link)")
    if not os.path.isdir(os.path.dirname(out)):
        raise NasError(f"--manifest: {os.path.dirname(out)}: no such local folder")
    fd, tmp = tempfile.mkstemp(prefix=".nas-verify-", dir=os.path.dirname(out))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, out)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return out


def verify_tree(s, local: str, dest: str, args) -> tuple:
    """`verify -r LOCAL_DIR DEST_DIR`: DEST_DIR/NAME against LOCAL_DIR, every file by MD5 on both sides (also the
    ones put -r skipped by size), the folders, the symbolic links against .nas-put-symlinks.json, the counts and the
    bytes. Writes the manifest locally (--manifest) and as DEST_DIR/NAME/.nas-verify-manifest.json. Exit 0 only when
    everything matches."""
    root = os.path.abspath(os.path.expanduser(local))
    if not os.path.isdir(root):
        raise NasError(f"{local}: no such local folder")
    name = os.path.basename(root)
    jobs = 2 if args.jobs is None else args.jobs
    if not 1 <= jobs <= MAX_JOBS:
        raise NasError(f"--jobs {jobs}: 1 to {MAX_JOBS}")
    t0, top = time.time(), dest.rstrip("/") + "/" + name
    apis = api_entries(s, [MD5, UPLOAD, DELETE])
    if not apis[MD5]:
        raise NasError(f"{MD5} is not registered on this NAS: verify compares MD5s; nothing was checked")
    cur = info(s, [top])[top]
    if cur is None or not cur.get("isdir"):
        hint = (f"; verify takes the DEST_DIR given to put -r ({posixpath.dirname(dest) or '/'}) and checks its "
                f"folder {name}" if posixpath.basename(dest) == name else "")
        raise NasError(f"{top}: no such folder on the NAS{hint}")
    tree = _walk(root, bool(args.follow_symlinks))
    nas = _nas_tree(s, top)
    nas_files = {r: v for r, v in nas["files"].items()
                 if r != MANIFEST and posixpath.basename(r) != VERIFY_MANIFEST}
    local_files = {f["rel"]: f for f in tree["files"]}
    problems = [{"path": "", "problem": p} for p in tree["problems"]]
    problems += [{"path": r, "problem": "a name on the NAS that cannot be a local file"} for r in nas["odd"]]
    problems += [{"path": r, "problem": "missing on the NAS"} for r in sorted(set(local_files) - set(nas_files))]
    problems += [{"path": r, "problem": "on the NAS, not here"} for r in sorted(set(nas_files) - set(local_files))]
    problems += [{"path": d, "problem": "folder missing on the NAS"} for d in sorted(set(tree["dirs"]) - set(nas["dirs"]))]
    problems += [{"path": d, "problem": "folder on the NAS, not here"}
                 for d in sorted(set(nas["dirs"]) - set(tree["dirs"]))]
    same = []
    for r in sorted(set(local_files) & set(nas_files)):
        if nas_files[r]["size"] != local_files[r]["size"]:
            problems.append({"path": r, "problem": f"{nas_files[r]['size']} bytes on the NAS, {local_files[r]['size']} "
                                                  "here"})
        else:
            same.append(r)
    want = {(x["path"], x["target"]) for x in tree["links"]}
    have = set()
    if MANIFEST in nas["files"]:
        doc = _fetch_json(s, nas["files"][MANIFEST]["path"])
        have = {(x.get("path"), x.get("target")) for x in (doc.get("symlinks") if isinstance(doc, dict) else None) or []
                if isinstance(x, dict)}
    problems += [{"path": p, "problem": f"symbolic link -> {t} not in {MANIFEST} on the NAS"}
                 for p, t in sorted(want - have)]
    problems += [{"path": str(p), "problem": f"symbolic link -> {t} in {MANIFEST} on the NAS, not here"}
                 for p, t in sorted(have - want, key=str)]
    run = _Run(s, apis, "md5", len(same))
    run.at_once = max(1, min(jobs, len(same)))  # MD5s at once on the NAS (nas_md5 at_once)
    checked = sorted(_pool(run, lambda rn, r: _verify_one(rn, r, local_files[r], nas_files[r]), same, jobs),
                     key=lambda x: x["path"])
    problems += [{"path": c["path"], "problem": c.get("error") or c["status"]} for c in checked if c["status"] != "ok"]
    md5s = {c["path"]: c.get("md5") for c in checked}
    totals = {"local_files": len(local_files), "local_bytes": sum(f["size"] for f in local_files.values()),
              "nas_files": len(nas_files), "nas_bytes": sum(f["size"] or 0 for f in nas_files.values()),
              "md5_matched": sum(1 for c in checked if c["status"] == "ok"), "symlinks": len(tree["links"])}
    result = "match" if not problems else "mismatch"
    doc = {"version": 1, "written_by": "nas fs verify -r", "root": name, "local": root, "nas_root": top,
           "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "result": result, "totals": totals,
           "files": [{"path": r, "size": local_files[r]["size"], "md5": md5s.get(r)} for r in sorted(local_files)],
           "symlinks": tree["links"], "folders": tree["dirs"]}
    data = {"local": root, "dest": dest, "root": top, "result": result, "totals": totals, "problems": problems,
            "files": checked, "manifest_local": None, "manifest_nas": None}
    tmpdir = tempfile.mkdtemp(prefix="nas-verify-")
    try:
        path = os.path.join(tmpdir, VERIFY_MANIFEST)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
        try:
            up = s.upload(UPLOAD, "upload", api_version(apis[UPLOAD], 2) if apis[UPLOAD] else 2,
                          {"path": top, "create_parents": "false", "overwrite": "true"}, path)
            why = None if up.get("ok") else describe_error(UPLOAD, up)
        except FATAL:
            raise
        except NasError as e:
            why = str(e)
        if why is None:
            data["manifest_nas"] = f"{top}/{VERIFY_MANIFEST}"
        else:
            problems.append({"path": VERIFY_MANIFEST, "problem": f"not written on the NAS: {why}"})
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    if args.manifest:  # last, with the final result
        doc["result"] = "match" if not problems else "mismatch"
        data["manifest_local"] = _write_local_manifest(args.manifest, doc)
    secs = time.time() - t0
    lines = [f"{root} <-> {top}",
             f"here: {totals['local_files']} files, {totals['local_bytes']} bytes; NAS: {totals['nas_files']} files, "
             f"{totals['nas_bytes']} bytes; {totals['md5_matched']} MD5s match; {len(tree['links'])} symbolic "
             f"link(s); {secs:.0f} s"]
    if data["manifest_local"]:
        lines.append(f"manifest: {data['manifest_local']}")
    if data["manifest_nas"]:
        lines.append(f"manifest on the NAS: {data['manifest_nas']}")
    if problems:
        data["result"] = "mismatch"
        lines.append(f"MISMATCH: {len(problems)} difference(s); the NAS copy is not a verified copy of {root}:")
        lines += [f"  {clean(p['path'], 400) or '.'}: {clean(p['problem'], 400)}" for p in problems[:200]]
        if len(problems) > 200:
            lines.append(f"  ... {len(problems) - 200} more (--json lists all)")
        return lines, data, 1
    lines.append(f"MATCH: every file, folder and symbolic link of {root} is on the NAS with the same MD5")
    return lines, data, 0


def _inside(base: str, p: str) -> bool:
    return p == base or p.startswith(base.rstrip(os.sep) + os.sep)


def _link_target_ok(base: str, link_abs: str, target: str) -> bool:
    """A restored link's target stays inside base (LOCAL_DIR), also through links that exist already."""
    joined = target if os.path.isabs(target) else os.path.join(os.path.dirname(link_abs), target)
    for p in (os.path.normpath(joined), os.path.realpath(joined)):  # realpath before `..` folds: through links
        if not (p == base or p.startswith(base.rstrip(os.sep) + os.sep)):
            return False
    return True


def _get_one(run: _Run, item: dict) -> dict:
    """Download one file to `.NAME.nas-get-part` next to it, check size (and MD5), then move it into place: a new
    name is linked (an existing one is never replaced), --force replaces a regular file. Retried once."""
    import stat
    rec = {"path": item["rel"], "nas_path": item["remote"], "bytes": item["size"], "action": item["action"]}
    final = item["local"]
    tmp = os.path.join(os.path.dirname(final), "." + os.path.basename(final) + ".nas-get-part")
    for attempt in (1, 2):
        if run.stop.is_set():
            return dict(rec, status="cancelled")
        h, got = hashlib.md5(), [0]

        def chunk(b, h=h, got=got):
            if run.stop.is_set():
                raise _Stopped("stopped")
            h.update(b)
            got[0] += len(b)

        t0, error = time.time(), None
        try:
            if os.path.lexists(tmp):
                if stat.S_ISDIR(os.lstat(tmp).st_mode):
                    raise NasError(f"{tmp} is a folder")
                os.unlink(tmp)
            run.download(item["remote"], tmp, on_chunk=chunk)
        except FATAL:
            run.stop.set()
            raise
        except (NasError, OSError) as e:
            error = str(e)
        secs = max(time.time() - t0, 1e-6)
        if run.stop.is_set():
            _unlink(tmp)
            return dict(rec, status="cancelled")
        if error is not None:
            _unlink(tmp)
            if attempt == 1:
                run.say(f"  {item['rel']}: {error}; fetching it once more")
                _touch(run, item["remote"])
                continue
            run.say(f"FAILED {item['rel']}: {error}", count=True)
            return dict(rec, status="failed", error=error)
        try:
            if got[0] != item["size"]:
                raise NasError(f"{got[0]} bytes received, {item['size']} on the NAS")
            if run.verify == "md5":
                theirs = nas_md5(run.ls, run.apis[MD5], item["remote"], item["size"], run.stop,
                                 at_once=run.at_once)
                if theirs != h.hexdigest():
                    raise NasError(f"MD5 differs (NAS {theirs}, received {h.hexdigest()})")
                rec["md5"] = theirs
            os.chmod(tmp, run.mode)
            if item["action"] == "replace":
                if os.path.lexists(final) and not stat.S_ISREG(os.lstat(final).st_mode):
                    raise NasError(f"{final} is no longer a regular file; not replaced")
                os.replace(tmp, final)
            else:
                _place_new(tmp, final, run.mode)
        except FATAL:
            run.stop.set()
            raise
        except _Stopped:
            return dict(rec, status="cancelled")
        except (NasError, OSError) as e:
            run.say(f"FAILED {item['rel']}: {e}", count=True)
            return dict(rec, status="failed", error=str(e))
        finally:
            _unlink(tmp)
        rec.update(status="received", seconds=round(secs, 1), mb_per_s=round(item["size"] / secs / 1e6, 1))
        run.say(f"got {item['rel']}  {_size(item['size'])}  {secs:.1f} s  {item['size'] / secs / 1e6:.1f} MB/s  "
                + ("md5 ok" if run.verify == "md5" else "size ok"), count=True)
        return rec
    return dict(rec, status="failed", error="not received")  # not reached


def _unlink(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def get_tree(s, nas_dir: str, local: str, args) -> tuple:
    """`get -r NAS_DIR LOCAL_DIR`: NAS_DIR's folder into LOCAL_DIR/NAME. Same size here: skipped (the resume);
    another size or a folder or link in the way: not touched (--force replaces regular files); every download goes
    to a temporary name and is moved into place after the size (and MD5) check. Then the symbolic links from
    .nas-put-symlinks.json, each only when its target stays inside LOCAL_DIR."""
    import stat
    if s.backend_name != "password":
        raise NasError(f"the {s.backend_name} backend cannot download files; use --backend password")
    base_in = os.path.abspath(os.path.expanduser(local))
    if not os.path.isdir(base_in):
        raise NasError(f"{local}: no such local folder (LOCAL_DIR is the folder the NAS folder goes into)")
    base = os.path.realpath(base_in)
    name = posixpath.basename(nas_dir)
    if not _safe_name(name):
        raise NasError(f"{nas_dir}: no folder name to create in {local}")
    jobs, verify, force = 2 if args.jobs is None else args.jobs, args.verify or "md5", bool(args.force)
    if not 1 <= jobs <= MAX_JOBS:
        raise NasError(f"--jobs {jobs}: 1 to {MAX_JOBS}")
    root = os.path.join(base, name)
    t0 = time.time()
    cur = info(s, [nas_dir])[nas_dir]
    if cur is None or not cur.get("isdir"):
        raise NasError(f"{nas_dir}: no such folder on the NAS (one file: nas fs get PATH LOCAL)")
    apis = api_entries(s, [MD5]) if verify == "md5" else {MD5: None}
    if verify == "md5" and not apis[MD5]:
        raise NasError(f"{MD5} is not registered on this NAS: --verify size checks sizes only; nothing was fetched")
    nas = _nas_tree(s, nas_dir)
    links = []
    if MANIFEST in nas["files"]:
        doc = _fetch_json(s, nas["files"][MANIFEST]["path"])
        raw = doc.get("symlinks") if isinstance(doc, dict) else None
        if not isinstance(raw, list):
            raise NasError(f"{nas_dir}/{MANIFEST}: no symlinks list; nothing was fetched")
        for x in raw:
            p, t = (x.get("path"), x.get("target")) if isinstance(x, dict) else (None, None)
            ok_ = (isinstance(p, str) and isinstance(t, str) and t and "\0" not in t
                   and all(_safe_name(c) for c in p.split("/")))
            link_abs = os.path.join(root, *p.split("/")) if ok_ else None
            if not ok_:
                links.append({"path": str(p), "target": str(t), "status": "refused", "error": "not a relative path "
                              "and a target"})
            elif not _link_target_ok(base, link_abs, t):
                links.append({"path": p, "target": t, "status": "refused",
                              "error": f"the target leaves {base}; create it yourself if you trust it"})
            else:
                links.append({"path": p, "target": t, "local": link_abs, "status": "planned"})
    problems = [f"{r}: a name that cannot be a local file" for r in nas["odd"]]
    if os.path.lexists(root) and not stat.S_ISDIR(os.lstat(root).st_mode):
        problems.append(f"{root} exists and is not a folder")
    new_dirs = []
    for d in [""] + nas["dirs"]:
        p = os.path.join(root, *d.split("/")) if d else root
        if not os.path.lexists(p):
            new_dirs.append(p)
        elif not stat.S_ISDIR(os.lstat(p).st_mode):
            problems.append(f"{p} exists and is not a folder (a file or a link): nothing is written through it")
    if problems:
        raise NasError(f"{len(problems)} problem(s); nothing was fetched:\n  " + "\n  ".join(problems[:50]))
    items = []
    for r, f in sorted(nas["files"].items()):
        if r == MANIFEST or posixpath.basename(r) == VERIFY_MANIFEST:
            continue
        p = os.path.join(root, *r.split("/"))
        it = {"rel": r, "remote": f["path"], "size": f["size"], "local": p, "action": "new", "local_bytes": None}
        if os.path.lexists(p):
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                it.update(action="conflict", error="a folder or a link is there: not replaced")
            elif st.st_size == f["size"] and not force:
                it["action"] = "skip"
            elif force:
                it["action"] = "replace"
            else:
                it.update(action="conflict", local_bytes=st.st_size,
                          error=f"exists with {st.st_size} bytes (NAS {f['size']}): --force replaces it")
        items.append(it)
    for x in links:
        if x["status"] == "planned" and os.path.lexists(x["local"]):
            if os.path.islink(x["local"]) and os.readlink(x["local"]) == x["target"]:
                x["status"] = "exists"
            elif not (force and os.path.islink(x["local"])):
                x.update(status="conflict", error="something else is there (--force replaces a link)")
    to_get = sum(i["size"] or 0 for i in items if i["action"] in ("new", "replace"))
    du = shutil.disk_usage(base)
    reserve = int(RESERVE * du.total)
    space = {"free": du.free, "total": du.total, "reserve": reserve, "to_get": to_get,
             "ok": to_get <= du.free - reserve}
    n = {a: sum(1 for i in items if i["action"] == a) for a in ("new", "replace", "skip", "conflict")}
    data = {"nas": nas_dir, "local": base, "root": root, "dry_run": bool(args.dry_run), "verify": verify,
            "jobs": jobs, "force": force, "space": space, "folders_to_create": new_dirs,
            "files": [{"path": i["rel"], "nas_path": i["remote"], "bytes": i["size"], "action": i["action"],
                       "status": {"skip": "skipped", "conflict": "failed"}.get(i["action"], "planned"),
                       **({"error": i["error"]} if i.get("error") else {})} for i in items],
            "symlinks": [{k: v for k, v in x.items() if k != "local"} for x in links]}
    lines = [f"{nas_dir} -> {root}",
             f"{len(items)} files, {_size(sum(i['size'] or 0 for i in items))}: {n['new']} new, {n['replace']} to "
             f"replace (--force), {n['skip']} already here with the same size (skipped), {n['conflict']} in the way",
             f"{len(new_dirs)} folder(s) to create; {len(links)} symbolic link(s); verify {verify}; {jobs} at a time",
             f"free space here: {_size(du.free)}, {_size(reserve)} kept free ({RESERVE:.0%} of {_size(du.total)}); "
             f"{_size(to_get)} to fetch: " + ("ok" if space["ok"] else "NOT ENOUGH")]
    if args.dry_run:
        for i in items:
            lines.append(f"  {i['action']:<8} {clean(i['rel'], 400)} ({_size(i['size'])})"
                         + (f": {i['error']}" if i.get("error") else ""))
        for x in links:
            lines.append(f"  link     {clean(x['path'], 400)} -> {clean(x['target'], 400)}: {x['status']}"
                         + (f" ({x['error']})" if x.get("error") else ""))
        lines.append("Dry run: nothing was fetched or written."
                     + ("" if space["ok"] else " The free-space check would refuse this run."))
        return lines, data, 0 if space["ok"] else 1
    if not space["ok"]:
        raise NasError(f"not enough space here: {_size(to_get)} to fetch, {_size(du.free)} free and "
                       f"{_size(reserve)} ({RESERVE:.0%}) kept free; nothing was fetched")
    for p in new_dirs:
        os.mkdir(p)
        if not stat.S_ISDIR(os.lstat(p).st_mode):
            raise NasError(f"{p} is not a folder after mkdir")
    todo = [i for i in items if i["action"] in ("new", "replace")]
    run = _Run(s, apis, verify, len(todo))
    run.download, run.mode = s.backend.download_to, 0o666 & ~_umask()
    run.at_once = max(1, min(jobs, len(todo)))  # MD5s at once on the NAS (nas_md5 at_once)
    results = {r["path"]: r for r in _pool(run, _get_one, todo, jobs)}
    for f in data["files"]:
        f.update(results.get(f["path"], {}))
    for x in links:
        if x["status"] != "planned":
            continue
        try:
            if os.path.lexists(x["local"]):
                if not os.path.islink(x["local"]):
                    raise NasError("something else is there now; not replaced")
                os.unlink(x["local"])  # --force replaces a link, nothing else
            if not os.path.isdir(os.path.dirname(x["local"])) or os.path.islink(os.path.dirname(x["local"])):
                raise NasError("its folder is not here")
            if not _link_target_ok(base, x["local"], x["target"]):  # again: links made before it count now
                x.update(status="refused", error=f"the target leaves {base} through another link")
                continue
            os.symlink(x["target"], x["local"])
            x["status"] = "created"
        except (NasError, OSError) as e:
            x.update(status="failed", error=str(e))
    for _ in range(len(links) + 1):  # a link made later can redirect one made earlier: check them all again
        out = [x for x in links if x["status"] == "created" and not _inside(base, os.path.realpath(x["local"]))]
        for x in out:
            _unlink(x["local"])
            x.update(status="refused", error=f"the target leaves {base} through another link; removed")
        if not out:
            break
    data["symlinks"] = [{k: v for k, v in x.items() if k != "local"} for x in links]
    got = [f for f in data["files"] if f["status"] == "received"]
    bad = [f for f in data["files"] if f["status"] in ("failed", "cancelled")]
    bad_links = [x for x in data["symlinks"] if x["status"] in ("refused", "conflict", "failed")]
    secs = time.time() - t0
    nbytes = sum(f["bytes"] or 0 for f in got)
    data["summary"] = {"files": len(items), "received": len(got), "bytes": nbytes,
                       "skipped": sum(1 for f in data["files"] if f["status"] == "skipped"), "failed": len(bad),
                       "symlinks_created": sum(1 for x in data["symlinks"] if x["status"] == "created"),
                       "symlinks_refused": len(bad_links), "seconds": round(secs, 1),
                       "mb_per_s": round(nbytes / secs / 1e6, 1) if secs > 0 else 0.0}
    data["retry"] = [f["path"] for f in bad]
    sm = data["summary"]
    lines.append(f"{sm['files']} files: {sm['received']} fetched ({_size(nbytes)}), {sm['skipped']} skipped (same "
                 f"size here), {sm['failed']} failed; {sm['symlinks_created']} link(s) created, "
                 f"{sm['symlinks_refused']} not; {sm['seconds']} s, {sm['mb_per_s']} MB/s")
    if bad:
        lines.append("Not fetched (run the same command again; files in the way need --force):")
        lines += [f"  {clean(f['path'], 400)}: {clean(f.get('error') or f['status'], 400)}" for f in bad]
    if bad_links:
        lines.append("Symbolic links not created:")
        lines += [f"  {clean(x['path'], 400)} -> {clean(x['target'], 400)}: {clean(x.get('error') or '', 400)}"
                  for x in bad_links]
    return lines, data, 1 if bad or bad_links else 0


# which options each action takes (the others stop the command)
ACTION_FLAGS = {"put": ("recursive", "jobs", "verify", "follow_symlinks", "check_skipped", "dry_run"),
                "get": ("recursive", "jobs", "verify", "dry_run"),
                "verify": ("recursive", "jobs", "follow_symlinks", "manifest")}


def fs(s, args):
    act, paths = args.action, list(args.paths or [])
    for flag in ("secret", "no_follow"):
        if getattr(args, flag, False) and act != "get":
            raise NasError(f"--{flag.replace('_', '-')} goes with nas fs get")
    for flag in sorted({f for fl in ACTION_FLAGS.values() for f in fl}):
        if getattr(args, flag, None) not in (None, False) and flag not in ACTION_FLAGS.get(act, ()):
            takes = [a for a, fl in ACTION_FLAGS.items() if flag in fl]
            raise NasError(f"--{flag.replace('_', '-')} goes with nas fs {' / '.join(takes)}")
    want = {"ls": (0, 1), "mkdir": (1, 1), "get": (1, 2), "rm": (1, 1), "put": (2, 2), "verify": (2, 2)}[act]
    if not want[0] <= len(paths) <= want[1]:
        usage = {"ls": "nas fs ls [PATH]", "mkdir": "nas fs mkdir PATH",
                 "get": "nas fs get PATH [LOCAL | -o FILE] [--secret] | get -r NAS_DIR LOCAL_DIR",
                 "rm": "nas fs rm PATH --yes", "put": "nas fs put LOCAL_FILE DEST_DIR | put -r LOCAL_DIR DEST_DIR",
                 "verify": "nas fs verify -r LOCAL_DIR DEST_DIR [--manifest FILE]"}[act]
        raise NasError(f"usage: {usage}")
    if act == "ls":
        return ls(s, fs_path(paths[0]) if paths else "/")
    if act == "mkdir":
        return mkdir(s, fs_path(paths[0]))
    if act == "verify":
        if not args.recursive:
            raise NasError("usage: nas fs verify -r LOCAL_DIR DEST_DIR (the folder tree put -r sent)")
        return verify_tree(s, paths[0], fs_path(paths[1]), args)
    if act == "get":
        if getattr(args, "recursive", False):
            if len(paths) != 2 or args.output or getattr(args, "secret", False) or getattr(args, "no_follow", False):
                raise NasError("usage: nas fs get -r NAS_DIR LOCAL_DIR [--jobs N] [--verify md5|size] [--dry-run]")
            return get_tree(s, fs_path(paths[0]), paths[1], args)
        for flag in ("jobs", "verify", "dry_run"):
            if getattr(args, flag, None) not in (None, False):
                raise NasError(f"--{flag.replace('_', '-')} goes with nas fs get -r NAS_DIR LOCAL_DIR")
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
        for flag in ("jobs", "follow_symlinks", "check_skipped"):
            if getattr(args, flag, None) not in (None, False):
                raise NasError(f"--{flag.replace('_', '-')} goes with nas fs put -r LOCAL_DIR")
        return put(s, paths[0], dest, args.force, getattr(args, "verify", None) or "size",
                   bool(getattr(args, "dry_run", False)))
    return rm(s, fs_path(paths[0]), args.yes, args.timeout)
