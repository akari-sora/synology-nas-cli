"""Offline checks of `nas fs` (ls, mkdir, get, put, rm) against a File Station backed by a local folder
(fakenas.FileStationSession), including `fs get` to stdout through cli.main (the bytes, nothing added)."""
import io
import os
import sys
import tempfile

import _env

from nas import cli, fs
from nas.errors import InputRequired, NasError
from fakenas import FileStationSession

_env.use_config({})
ROOT = tempfile.mkdtemp(dir=_env.TMP)
s = FileStationSession(os.path.join(ROOT, "nas"), shares=("docker", "photos"))


def run(*argv):
    return fs.fs(s, cli.parse_args(["fs", *argv]))


def raises(exc, fn, *a, want=""):
    try:
        fn(*a)
    except exc as e:
        assert want in str(e), (want, str(e))
        return e
    raise AssertionError(f"{fn.__name__}{a} did not raise {exc.__name__}")


# paths: File Station paths only
assert fs.fs_path("/docker//app/") == "/docker/app" and fs.fs_path("/") == "/"
raises(NasError, fs.fs_path, "docker/app", want="starts with /SHARE")
raises(NasError, fs.fs_path, "/docker/../etc", want="`..`")

# ls / lists the shares; mkdir creates once, then reports it exists
lines, data = run("ls")
assert [e["name"] for e in data["entries"]] == ["docker", "photos"] and all(e["isdir"] for e in data["entries"])
lines, data = run("mkdir", "/docker/nascli-test/sub")
assert data == {"path": "/docker/nascli-test/sub", "created": True} and os.path.isdir(s.real("/docker/nascli-test/sub"))
assert run("mkdir", "/docker/nascli-test/sub")[1]["created"] is False
raises(NasError, run, "mkdir", "/newshare", want="Control Panel > Shared Folder")

# put: upload, size checked; an existing file needs --force
local = os.path.join(ROOT, "hello.txt")
with open(local, "wb") as f:
    f.write(b"hello\x00world\n")
lines, data = run("put", local, "/docker/nascli-test")
assert data["path"] == "/docker/nascli-test/hello.txt" and data["bytes"] == 12, data
raises(NasError, run, "put", local, "/docker/nascli-test", want="exists (use --force")
assert fs.fs(s, cli.parse_args(["fs", "put", local, "/docker/nascli-test", "--force"]))[1]["bytes"] == 12
raises(NasError, run, "put", os.path.join(ROOT, "nope"), "/docker/nascli-test", want="no such local file")
raises(NasError, run, "put", local, "/docker/nascli-test/hello.txt", want="is a file")

# ls of a folder: folders first; ls of a file shows the file
lines, data = run("ls", "/docker/nascli-test")
assert [e["name"] for e in data["entries"]] == ["sub", "hello.txt"], data
assert lines[0].startswith("d ") and lines[0].endswith("sub/") and lines[1].endswith(" hello.txt"), lines
assert run("ls", "/docker/nascli-test/hello.txt")[1]["entries"][0]["size"] == 12
raises(NasError, run, "ls", "/docker/missing", want="no such file or folder")

# get -o: a new file, an existing one only with --force, a folder target keeps the NAS name
out = os.path.join(ROOT, "got.txt")
lines, data = run("get", "/docker/nascli-test/hello.txt", "-o", out)
assert data["bytes"] == 12 and open(out, "rb").read() == b"hello\x00world\n"
raises(NasError, run, "get", "/docker/nascli-test/hello.txt", "-o", out, want="exists (use --force")
assert fs.fs(s, cli.parse_args(["--force", "fs", "get", "/docker/nascli-test/hello.txt", "-o", out]))[1]["bytes"] == 12
os.mkdir(os.path.join(ROOT, "dl"))
assert run("get", "/docker/nascli-test/hello.txt", "-o", os.path.join(ROOT, "dl"))[1]["output"] == os.path.join(
    ROOT, "dl", "hello.txt")
raises(NasError, run, "get", "/docker/nascli-test", "-o", out, want="is a folder")
raises(NasError, run, "get", "/docker/nascli-test/nope", "-o", out, want="no such file")
raises(NasError, run, "get", "/docker/nascli-test/hello.txt", "-o", os.path.join(ROOT, "no", "x"),
       want="no such local folder")
assert not [n for d in (ROOT, os.path.join(ROOT, "dl")) for n in os.listdir(d) if n.startswith(".nas-get-")], "temporary download folders are removed"
raises(NasError, fs.fs, s, cli.parse_args(["--json", "fs", "get", "/docker/nascli-test/hello.txt"]), want="-o FILE")

# get without -o through cli.main: exactly the file's bytes on stdout
cli.open_session = lambda *a, **k: s
s.close = lambda: None
buf = io.BytesIO()
real_stdout = sys.stdout
sys.stdout = wrapper = io.TextIOWrapper(buf, encoding="utf-8")
try:
    rc = cli.main(["fs", "get", "/docker/nascli-test/hello.txt"])
finally:
    sys.stdout = real_stdout
    wrapper.flush()
    wrapper.detach()
assert rc == 0 and buf.getvalue() == b"hello\x00world\n", (rc, buf.getvalue())

# get PATH LOCAL --secret: mode 600 (also when it replaces a wider file), the content never printed
import stat  # noqa: E402
sec = os.path.join(ROOT, "secret.env")
lines, data = run("get", "/docker/nascli-test/hello.txt", sec, "--secret")
assert data == {"path": "/docker/nascli-test/hello.txt", "output": sec, "bytes": 12, "mode": "600"}, data
assert stat.S_IMODE(os.stat(sec).st_mode) == 0o600 and "world" not in "\n".join(lines), lines
os.chmod(sec, 0o644)
fs.fs(s, cli.parse_args(["--force", "fs", "get", "/docker/nascli-test/hello.txt", sec, "--secret"]))
assert stat.S_IMODE(os.stat(sec).st_mode) == 0o600
raises(NasError, run, "get", "/docker/nascli-test/hello.txt", "--secret", want="--secret writes the file with mode 600")
raises(NasError, run, "get", "/docker/nascli-test/hello.txt", sec, "-o", sec, want="LOCAL or -o FILE")
raises(NasError, run, "ls", "/docker", "--secret", want="--secret goes with nas fs get")
assert run("get", "/docker/nascli-test/hello.txt", os.path.join(ROOT, "plain.txt"))[1]["bytes"] == 12

# rm: needs --yes; share roots refused; the folder and everything in it go
raises(InputRequired, run, "rm", "/docker/nascli-test", want="and everything in it: add --yes")
raises(NasError, run, "rm", "/docker", want="is a shared folder")
raises(NasError, run, "rm", "/docker/nope", want="no such file or folder")
lines, data = fs.fs(s, cli.parse_args(["fs", "rm", "/docker/nascli-test", "--yes"]))
assert data == {"path": "/docker/nascli-test", "deleted": True, "isdir": True} and not os.path.exists(
    s.real("/docker/nascli-test")), data
raises(NasError, run, "mkdir", want="usage: nas fs mkdir PATH")
raises(NasError, run, "put", local, want="usage: nas fs put LOCAL_FILE DEST_DIR")
print(f"fs checks ok (python {sys.version.split()[0]})")
