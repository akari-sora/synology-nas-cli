"""Offline checks of `nas root-exec`: the secret heuristic, and the round trip through a fake DSM whose root Task
Scheduler task really runs here (fakenas.FileStationSession): output and exit code, the private result file,
timeout, a script changed after the upload, cleanup of task, upload and result; --backend local."""
import json
import os
import re
import sys
import tempfile

import _env

from nas import cli, rootexec, selfmon
from nas.errors import NasError
from fakenas import FileStationSession, ok

selfmon.time.sleep = lambda s: None
_env.use_config({"deploy": {"stage_dir": "/docker/.nas-cli-deploy"}})
ROOT = tempfile.mkdtemp(dir=_env.TMP)

# the heuristic: literal secrets are found by line, variables and file paths are not
hits = rootexec.secret_hits("\n".join([
    "PASSWORD='hunter22'",                                       # 1
    'PASSWORD="$X"',
    "token=$(cat /root/token)",
    "TOKEN_FILE=/root/t",
    'curl -H "PRIVATE-TOKEN: $T" http://x',                       # 5
    "gitlab_rails['initial_root_password'] = 'abc123'",           # 6
    "-----BEGIN OPENSSH PRIVATE KEY-----",                        # 7
    "git clone https://oauth2:glpat-abcdefghij0123456789@gitlab.example/x.git",  # 8
    'read -p "Password: " pw',
    "echo done",
]))
assert sorted({n for n, _ in hits}) == [1, 5, 6, 7, 8], hits


def script(text):
    path = os.path.join(ROOT, "s%d.sh" % len(os.listdir(ROOT)))
    with open(path, "w") as f:
        f.write(text)
    return path


def run(s, *argv):
    return rootexec.root_exec(s, cli.parse_args(["root-exec", *argv]))


def stage_files(s):
    d = s.real("/docker/.nas-cli-deploy")
    return sorted(os.listdir(d)) if os.path.isdir(d) else []


s = FileStationSession(os.path.join(ROOT, "nas"))
lines, data, rc = run(s, "--script", script("echo marker-out\necho marker-err >&2\nid -u >/dev/null\nexit 3\n"))
assert (rc, data["rc"], lines) == (3, 3, ["marker-out", "marker-err"]), (rc, data, lines)
assert data == {"rc": 3, "output": "marker-out\nmarker-err\n", "truncated": False, "timed_out": False,
                "backend": "password"}
assert s.tasks == {} and len(s.ran) == 1 and stage_files(s) == [], (s.tasks, stage_files(s))
task = s.ran[0]
assert "marker-" not in task and '[ -L "$S" ]' in task, "the script itself is not in the task"
result = [(p, mode) for p, mode in s.deleted if re.search(r"/nas-root-exec-[0-9a-f]{8}-[0-9a-f]{16}$", p)]
assert result and result[0][1] == 0o700, s.deleted  # the private result folder, deleted after reading
uploaded = [f for api, m, f in s.sent if api == "SYNO.FileStation.Upload"]
assert uploaded and uploaded[0]["path"] == "/docker/.nas-cli-deploy", uploaded
assert any(p.endswith(".sh") for p, _ in s.deleted), "the uploaded script is deleted"

# empty output: nothing to print; exit 0
lines, data, rc = run(s, "--script", script("true\n"))
assert lines is None and rc == 0 and data["output"] == ""

# killed at --timeout: exit 124
lines, data, rc = run(s, "--script", script("echo start\nsleep 30\n"), "--timeout", "1")
assert rc == 124 and data["timed_out"] and lines == ["start"], data

# secrets: refused (line named, value never echoed) unless --force
e = None
try:
    run(s, "--script", script("export PASSWORD=hunter22\necho hi\n"))
except NasError as x:
    e = str(x)
assert e and "line 1" in e and "hunter22" not in e and "--force" in e, e
assert run(s, "--script", script("export PASSWORD=hunter22\necho hi\n"), "--force")[0] == ["hi"]

# a script changed in the staging folder after the upload does not run
s2 = FileStationSession(os.path.join(ROOT, "nas2"))


def tamper(path):  # same size, other content: only the hash tells
    size = os.path.getsize(path)
    with open(path, "w") as f:
        f.write(("touch %s\n" % os.path.join(ROOT, "pwned")).ljust(size - 1) + "\n")


s2.on_upload = tamper
try:
    run(s2, "--script", script("echo fine" + " " * 400 + "\n"))
    raise AssertionError("a changed script ran")
except NasError as x:
    assert "sha256 mismatch" in str(x), x
assert not os.path.exists(os.path.join(ROOT, "pwned")) and s2.tasks == {} and stage_files(s2) == []

# --stage-dir for one run; without any staging folder the message names both ways
_env.use_config({})
s3 = FileStationSession(os.path.join(ROOT, "nas3"), shares=("files",))
try:
    run(s3, "--script", script("echo x\n"))
    raise AssertionError("ran without a staging folder")
except NasError as x:
    assert "--stage-dir" in str(x) and "deploy.stage_dir" in str(x), x
assert run(s3, "--script", script("echo x\n"), "--stage-dir", "/files/.stage")[0] == ["x"]
assert any(f.get("path") == "/files/.stage" for api, m, f in s3.sent if api == "SYNO.FileStation.Upload")

# chrome refused; local runs the wrapper here and needs root
class Chrome:
    backend_name = "chrome"


try:
    run(Chrome(), "--script", script("echo x\n"))
    raise AssertionError("chrome backend accepted")
except NasError as x:
    assert "--backend password" in str(x)


class Local:
    backend_name = "local"


real_euid = rootexec.os.geteuid
rootexec.os.geteuid = lambda: 1000
try:
    run(Local(), "--script", script("echo x\n"))
    raise AssertionError("local backend ran as non-root")
except NasError as x:
    assert "as root" in str(x)
rootexec.os.geteuid = lambda: 0
try:
    lines, data, rc = run(Local(), "--script", script("echo local; exit 7\n"))
finally:
    rootexec.os.geteuid = real_euid
assert (lines, rc, data["backend"]) == (["local"], 7, "local"), (lines, rc, data)
assert json.loads(json.dumps(data)) == data
# A cached session whose file predates the account field: the owner comes from DSM (Initdata), as `nas whoami` does,
# instead of stopping with "the signed-in account is unknown".
from nas import incident
s4 = FileStationSession(os.path.join(ROOT, "nas4"), extra=lambda api, method, p: (
    ok({"Session": {"user": "ops", "is_admin": True}})
    if (api, method) == ("SYNO.Core.Desktop.Initdata", "get") else None))
s4.backend.account = None
assert incident.current_account(s4) == "ops" and s4.backend.account == "ops", s4.backend.account
assert ("SYNO.Core.Desktop.Initdata", "get", {}) in s4.sent, s4.sent
s5 = FileStationSession(os.path.join(ROOT, "nas5"), extra=lambda api, method, p: (
    ok({"Session": {}}) if (api, method) == ("SYNO.Core.Desktop.Initdata", "get") else None))
s5.backend.account = None
try:
    from nas import ioc
    ioc.run_root_python(s5, "print(1)", {}, "nas-t", "the test", timeout=5)
    raise AssertionError("an account DSM cannot name must still stop the run")
except NasError as e:
    assert "signed-in account is unknown" in str(e), e
# the account current_account() returns is the result folder's owner, also when the backend keeps no account field
s6 = FileStationSession(os.path.join(ROOT, "nas6"), shares=("files",), extra=lambda api, method, p: (
    ok({"Session": {"user": "ops", "is_admin": True}})
    if (api, method) == ("SYNO.Core.Desktop.Initdata", "get") else None))


class _NoAccount:
    origin = s6.backend.origin
    account = property(lambda self: None)  # read-only: current_account() cannot store what DSM answered


s6.backend = _NoAccount()
owners, real_program = [], ioc.root_program


def _spy(code, token, cfg_s, out, owner):
    owners.append(owner)
    raise NasError("stopped after root_program")


ioc.root_program = _spy
try:
    ioc.run_root_python(s6, "print(1)", {}, "nas-t", "the test", timeout=5)
    raise AssertionError("root_program was not reached")
except NasError as e:
    assert "stopped after root_program" in str(e), e
finally:
    ioc.root_program = real_program
assert owners == ["ops"], owners

a = cli.parse_args(["root-exec", "--script", "-", "--force", "--json"])
assert a.script == "-" and a.force and a.json and a.timeout == 300
print(f"root-exec checks ok (python {sys.version.split()[0]})")
