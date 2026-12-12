"""`root-exec`: run a shell script once as root on the NAS; print its output and exit with its exit code.

--backend password: the script is uploaded to deploy.stage_dir (`--stage-dir` for one run) and a temporary
disabled root Task Scheduler task (ioc.run_root_python -> selfmon.run_root_script: create, run, delete) runs
ROOT_EXEC, which runs the script with /bin/sh only if its SHA-256 matches the upload, from a private copy in a
mode-700 folder under /tmp. stdout and stderr together, and the exit code, go into one result file in the staging
folder: created O_EXCL|O_NOFOLLOW, the inherited shared-folder ACL removed (synoacltool -del), mode 600, owned by
the signed-in account (File Station reads it as that account), then renamed into place. The result file and the
uploaded script are deleted afterwards, as is the task.
--backend local (on the NAS, as root): ROOT_EXEC runs here.

While it runs, the script text can be read by every DSM administrator and every account that can read the
staging folder's shared folder: it must never contain secrets. `secret_hits` refuses obvious ones (--force).
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
import sys

from . import config
from .backends import NasError
from .ioc import run_root_python

TASK = "nas-root-exec"
MAX_OUTPUT = 1 << 20  # the last 1 MiB of output comes back

ROOT_EXEC = r'''
import base64, hashlib, json, os, pwd, shutil, signal, subprocess, sys, tempfile
OUT, TOKEN, CFG = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
res = {"marker": TOKEN, "rc": None, "output": "", "truncated": False, "timed_out": False, "error": None}


def owner_uid(name):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        p = subprocess.run(["id", "-u", name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return int(p.stdout) if p.returncode == 0 and p.stdout.strip().isdigit() else None


def finish():
    data = json.dumps(res).encode()
    if OUT == "-":
        sys.stdout.write(data.decode())
        return
    tmp = OUT + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        # a new file inherits the shared folder's ACL: remove it before writing, so mode 600 applies
        try:
            subprocess.run(["/usr/syno/bin/synoacltool", "-del", tmp], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        except OSError:  # not a DSM box (tests)
            pass
        os.fchmod(fd, 0o600)
        uid = owner_uid(CFG["owner"]) if CFG.get("owner") else None
        if uid is not None:
            os.fchown(fd, uid, -1)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
    except BaseException:
        os.close(fd)
        os.unlink(tmp)
        raise
    os.close(fd)
    os.rename(tmp, OUT)


def run():
    if "script_b64" in CFG:
        body = base64.b64decode(CFG["script_b64"])
    else:
        fd = os.open(CFG["script_path"], os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            body = f.read()
        if hashlib.sha256(body).hexdigest() != CFG["script_sha256"]:
            res["error"] = "the uploaded script changed after the upload (sha256 mismatch); nothing was run"
            return
    work = tempfile.mkdtemp(prefix="nas-root-exec-")
    try:
        path = os.path.join(work, "script.sh")
        with open(path, "wb") as f:
            f.write(body)
        p = subprocess.Popen(["/bin/sh", path], cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True)
        try:
            out, _ = p.communicate(timeout=CFG["timeout"])
        except subprocess.TimeoutExpired:
            res["timed_out"] = True
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                out, _ = p.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                out = b""
        rc = p.wait()
        res["rc"] = 124 if res["timed_out"] else (128 - rc if rc < 0 else rc)
        if len(out) > CFG["max_output"]:
            out, res["truncated"] = out[-CFG["max_output"]:], True
        res["output"] = out.decode("utf-8", "replace")
    finally:
        shutil.rmtree(work, ignore_errors=True)


try:
    run()
except Exception as e:
    res["error"] = "%s: %s" % (type(e).__name__, e)
finish()
'''

# Obvious secrets in a script that every administrator can read while it runs. The value has to be a literal:
# `PASSWORD="$X"` or `token=$(cat FILE)` pass. Matches are reported by line number, never echoed.
_SECRETS = (
    (re.compile(r"(?i)[\w.-]*(?:passw(?:or)?d|secret|token|api[_-]?key)[\w.-]*['\"\]]*\s*[=:]\s*['\"]?(?![$'\"\s/])\S{3,}"),
     "a password, token, secret or API key with a literal value"),
    (re.compile(r"(?i)private-token"), "a PRIVATE-TOKEN header"),
    (re.compile(r"(?i)authorization:\s*(?:bearer|basic|token)\s"), "an Authorization header"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "a private key"),
    (re.compile(r"\b(?:glpat|ghp|gho|github_pat|xox[abp])[-_][0-9A-Za-z_-]{10,}"), "an access token"),
)


def secret_hits(text: str) -> list:
    """[(line number, what)] for lines that look like they hold a secret."""
    return [(n, what) for n, line in enumerate(text.splitlines(), 1) for rx, what in _SECRETS if rx.search(line)]


def _read_script(src: str) -> bytes:
    if src == "-":
        return sys.stdin.buffer.read()
    try:
        with open(os.path.expanduser(src), "rb") as f:
            return f.read()
    except OSError as e:
        raise NasError(f"--script {src}: {e.strerror}")


def check_secrets(text: str, force: bool, where_visible: str) -> None:
    """Refuse a script with lines that look like literal secrets unless `force` (then warn on stderr)."""
    hits = secret_hits(text)
    if not hits:
        return
    where = "; ".join(f"line {n}: {what}" for n, what in hits[:5])
    if not force:
        raise NasError(f"the script looks like it holds a secret ({where}). {where_visible}: pass the secret "
                       "another way (a root-only file on the NAS), or --force if it is not one")
    print(f"nas: WARNING: using a script that looks like it holds a secret ({where}) because of --force",
          file=sys.stderr)


def run_as_root(s, body: bytes, timeout: int, task: str = TASK, tolerate_errors: bool = False) -> dict:
    """Run a /bin/sh script once as root (see the module docstring): {"rc", "output", "truncated", "timed_out",
    "backend"}. tolerate_errors: keep polling for the result through connection errors (network changes)."""
    if s.backend_name not in ("password", "local"):
        raise NasError("running a script as root needs --backend password (a temporary root Task Scheduler task) "
                       "or --backend local (on the NAS as root)")
    cfg = {"timeout": timeout, "max_output": MAX_OUTPUT}
    staged = None
    if s.backend_name == "local":
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            raise NasError("--backend local runs the script directly: run nas as root on the NAS")
        cfg["script_b64"] = base64.b64encode(body).decode()
    else:
        from .rescue import _stage_file
        if not config.get()["deploy"]["stage_dir"]:
            raise NasError("running a script as root needs a staging folder in a shared folder the account can "
                           "write: --stage-dir /SHARE/.nas-cli-deploy, or deploy.stage_dir (nas setup --stage-dir "
                           "PATH)")
        staged, cfg["script_path"] = _stage_file(s, f"{task}-{secrets.token_hex(6)}.sh", body)
        cfg["script_sha256"] = hashlib.sha256(body).hexdigest()
        cfg["owner"] = getattr(s.backend, "account", None)
    try:
        d = run_root_python(s, ROOT_EXEC, cfg, task, "root script", timeout=timeout + 120,
                            tolerate_errors=tolerate_errors)
    finally:
        if staged:
            try:
                s.call("SYNO.FileStation.Delete", "start", version=2, params={"path": [staged], "recursive": False})
            except NasError as e:
                print(f"nas: WARNING: could not delete the uploaded script {staged}: {e}", file=sys.stderr)
    if d.get("error") or not isinstance(d.get("rc"), int):
        raise NasError(f"root script: {d.get('error') or 'no exit code in the result'}")
    return {"rc": d["rc"], "output": d.get("output") or "", "truncated": bool(d.get("truncated")),
            "timed_out": bool(d.get("timed_out")), "backend": s.backend_name}


def root_exec(s, args):
    if s.backend_name not in ("password", "local"):
        raise NasError("root-exec runs with --backend password (a temporary root Task Scheduler task) or "
                       "--backend local (on the NAS as root)")
    body = _read_script(args.script)
    if not body.strip():
        raise NasError("the script is empty")
    check_secrets(body.decode("utf-8", "replace"), args.force, "While it runs, every DSM administrator (and every "
                  "account that can read the staging folder) can read it")
    if args.stage_dir:
        config.get()["deploy"]["stage_dir"] = args.stage_dir  # this run only
    data = run_as_root(s, body, args.timeout)
    notes = ([f"timed out after {args.timeout} s, killed"] if data["timed_out"] else []) + \
        (["output truncated to the last 1 MiB"] if data["truncated"] else [])
    if data["rc"] != 0 or notes:
        print(f"nas: root-exec: exit {data['rc']}" + (f" ({'; '.join(notes)})" if notes else ""), file=sys.stderr)
    out = data["output"].rstrip("\n")
    return (out.split("\n") if out else None), data, data["rc"]
