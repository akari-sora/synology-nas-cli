"""`fs`: File Station helpers (ls, mkdir, get, put, rm) on File Station paths (/SHARE/dir/file).

Each returns (lines, data) like the commands in commands.py; `fs get` without -o writes the file to stdout
and returns lines None (nothing else is printed)."""

from __future__ import annotations

import os
import posixpath
import shutil
import sys
import tempfile
import time

from .backends import NasError, describe_error
from .commands import _t, need
from .errors import InputRequired
from .ioc import clean

LIST = "SYNO.FileStation.List"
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
        raise NasError(f"{path} would be a shared folder: create shared folders in Control Panel > Shared Folder")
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


def put(s, local: str, dest: str, force: bool) -> tuple:
    if not os.path.isfile(local):
        raise NasError(f"{local}: no such local file")
    name = os.path.basename(local)
    target = dest.rstrip("/") + "/" + name
    have = info(s, [dest, target])
    if have[dest] is not None and not have[dest].get("isdir"):
        raise NasError(f"{dest} is a file; DEST_DIR is the folder the file goes into")
    if have[target] is not None and not force:
        raise NasError(f"{target} exists (use --force to overwrite)")
    up = s.upload("SYNO.FileStation.Upload", "upload", 2,
                  {"path": dest, "create_parents": "true", "overwrite": "true" if force else "false"}, local)
    if not up.get("ok"):
        raise NasError(f"upload to {dest} failed: {describe_error('SYNO.FileStation.Upload', up)}")
    size = os.path.getsize(local)
    now = info(s, [target])[target]
    got = ((now or {}).get("additional") or {}).get("size")
    if now is None or got != size:
        raise NasError(f"uploaded {local}, but {target} " + ("is not there" if now is None else f"has {got} bytes, "
                                                              f"not {size}"))
    return [f"{local} -> {target} ({size} bytes)"], {"local": os.path.abspath(local), "path": target, "bytes": size}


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


def fs(s, args):
    act, paths = args.action, list(args.paths or [])
    for flag in ("secret", "no_follow"):
        if getattr(args, flag, False) and act != "get":
            raise NasError(f"--{flag.replace('_', '-')} goes with nas fs get")
    want = {"ls": (0, 1), "mkdir": (1, 1), "get": (1, 2), "rm": (1, 1), "put": (2, 2)}[act]
    if not want[0] <= len(paths) <= want[1]:
        usage = {"ls": "nas fs ls [PATH]", "mkdir": "nas fs mkdir PATH",
                 "get": "nas fs get PATH [LOCAL | -o FILE] [--secret]",
                 "rm": "nas fs rm PATH --yes", "put": "nas fs put LOCAL_FILE DEST_DIR"}[act]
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
        return put(s, paths[0], fs_path(paths[1]), args.force)
    return rm(s, fs_path(paths[0]), args.yes, args.timeout)
