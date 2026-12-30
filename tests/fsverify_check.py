"""Offline checks of `nas fs verify -r` (every file by MD5 on both sides, also files put -r skipped by size; folders,
links, counts, bytes; the manifest here and on the NAS; exit 0 only on a full match) and `nas fs get -r` (restore:
resume by size, nothing replaced or written through a link without --force, MD5 while streaming, links recreated
only inside LOCAL_DIR) against fakenas.FileStationSession."""
import contextlib
import hashlib
import io
import json
import os
import stat
import sys
import tempfile

import _env

from nas import cli, fs
from nas.errors import NasError, set_no_input
from fakenas import FileStationSession, ok

_env.use_config({})
set_no_input(True)
fs.MD5_POLL = 0
BASE = tempfile.mkdtemp(dir=_env.TMP)


def run(s, *argv):
    with contextlib.redirect_stderr(io.StringIO()):
        r = fs.fs(s, cli.parse_args(["fs", *argv]))
    return r[0], r[1], (r[2] if len(r) > 2 else 0)


def raises(exc, fn, *a, want=""):
    try:
        fn(*a)
    except exc as e:
        assert want in str(e), (want, str(e))
        return e
    raise AssertionError(f"{fn.__name__}{a} did not raise {exc.__name__}")


def md5(path):
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


def tree(name="dataset"):
    """NAME/: a, b/c.bin, b/d.json, e/ (empty), b/latest.bin -> c.bin, up -> ../shared/w.bin (outside)"""
    parent = tempfile.mkdtemp(dir=BASE)
    root = os.path.join(parent, name)
    os.makedirs(os.path.join(root, "b"))
    os.makedirs(os.path.join(root, "e"))
    for n, data in (("a", b"alpha\n"), ("b/c.bin", os.urandom(300_000)), ("b/d.json", b'{"k": 1}\n')):
        with open(os.path.join(root, n), "wb") as f:
            f.write(data)
    os.symlink("c.bin", os.path.join(root, "b", "latest.bin"))
    os.symlink("../shared/w.bin", os.path.join(root, "up"))
    return root


s = FileStationSession(tempfile.mkdtemp(dir=BASE), shares=("archive",), account="ops")
src = tree()
assert run(s, "put", "-r", src, "/archive/bk")[2] == 0
top = s.real("/archive/bk/dataset")

# --- verify -r ---------------------------------------------------------------------------------------------------
# 1. a full match: exit 0, both manifests, every MD5 compared on both sides
mf = os.path.join(BASE, "verify.json")
lines, data, rc = run(s, "verify", "-r", src, "/archive/bk", "--manifest", mf)
assert rc == 0 and data["result"] == "match" and lines[-1].startswith("MATCH"), lines
t = data["totals"]
assert (t["local_files"], t["nas_files"], t["md5_matched"], t["symlinks"]) == (3, 3, 3, 2), t
assert t["local_bytes"] == t["nas_bytes"] == 300_000 + 6 + 9, t
doc = json.load(open(mf))
assert stat.S_IMODE(os.stat(mf).st_mode) == 0o644 and doc["result"] == "match", doc
assert {f["path"]: f["md5"] for f in doc["files"]} == {r: md5(os.path.join(src, r)) for r in ("a", "b/c.bin",
                                                                                                "b/d.json")}, doc
assert {"path": "up", "target": "../shared/w.bin", "outside": True} in doc["symlinks"] and doc["folders"] == ["b", "e"]
assert json.load(open(os.path.join(top, ".nas-verify-manifest.json")))["files"] == doc["files"]
starts = [p["file_path"] for a, m, p in s.sent if (a, m) == ("SYNO.FileStation.MD5", "start")]
assert sorted(starts[-3:]) == ["/archive/bk/dataset/a", "/archive/bk/dataset/b/c.bin", "/archive/bk/dataset/b/d.json"]
# the manifest on the NAS is not counted on the next run
assert run(s, "verify", "-r", src, "/archive/bk")[2] == 0
# Verifying a child separately leaves another CLI-owned manifest in that folder. An ancestor verify
# must still compare the user files, while an unrelated extra.txt remains a mismatch below.
nested_manifest = os.path.join(top, "b", ".nas-verify-manifest.json")
with open(nested_manifest, "w") as f:
    f.write("{}\n")
assert run(s, "verify", "-r", src, "/archive/bk")[2] == 0
_, restore_plan, rc = run(s, "get", "-r", "/archive/bk/dataset", tempfile.mkdtemp(dir=BASE), "--dry-run")
assert rc == 0 and [f["path"] for f in restore_plan["files"]] == ["a", "b/c.bin", "b/d.json"]
os.remove(nested_manifest)

# 2. a file put -r skipped by size but different on the NAS (same size, one byte changed): only verify finds it
lines, data, rc = run(s, "put", "-r", src, "/archive/bk")
assert data["summary"]["skipped"] == 3
with open(os.path.join(top, "b", "c.bin"), "r+b") as f:
    first = f.read(1)
    f.seek(0)
    f.write(bytes([first[0] ^ 0xFF]))
lines, data, rc = run(s, "verify", "-r", src, "/archive/bk", "--manifest", mf)
assert rc == 1 and data["result"] == "mismatch" and json.load(open(mf))["result"] == "mismatch", data
assert [p for p in data["problems"] if p["path"] == "b/c.bin"][0]["problem"].startswith("MD5 differs"), data
assert "MISMATCH: 1 difference(s)" in "\n".join(lines), lines
run(s, "put", "-r", src, "/archive/bk", "--force")
assert run(s, "verify", "-r", src, "/archive/bk")[2] == 0

# 3. missing, extra, size, folders, links: each a difference
os.remove(os.path.join(top, "a"))
with open(os.path.join(top, "extra.txt"), "w") as f:
    f.write("x")
os.makedirs(os.path.join(top, "only-nas"))
os.rmdir(os.path.join(top, "e"))
with open(os.path.join(top, "b", "d.json"), "ab") as f:
    f.write(b" ")
os.symlink("a", os.path.join(src, "new-link"))
lines, data, rc = run(s, "verify", "-r", src, "/archive/bk")
got = {(p["path"], p["problem"].split(" (")[0]) for p in data["problems"]}
assert got == {("a", "missing on the NAS"), ("extra.txt", "on the NAS, not here"),
               ("only-nas", "folder on the NAS, not here"), ("e", "folder missing on the NAS"),
               ("b/d.json", "10 bytes on the NAS, 9 here"),
               ("new-link", "symbolic link -> a not in .nas-put-symlinks.json on the NAS")}, got
assert rc == 1 and data["totals"]["md5_matched"] == 1
os.remove(os.path.join(src, "new-link"))
os.remove(os.path.join(top, "extra.txt"))
os.rmdir(os.path.join(top, "only-nas"))
run(s, "put", "-r", src, "/archive/bk")
assert run(s, "verify", "-r", src, "/archive/bk")[2] == 0, "put -r sent the missing and resized files again"
# verify -r and get -r give nas_md5 the number of MD5s that may run at once (--jobs, at most one per file)
seen, real_md5 = [], fs.nas_md5
fs.nas_md5 = lambda *a, **k: (seen.append(k.get("at_once")), real_md5(*a, **k))[1]
try:
    assert run(s, "verify", "-r", src, "/archive/bk", "--jobs", "3")[2] == 0
    assert run(s, "get", "-r", "/archive/bk/dataset", tempfile.mkdtemp(dir=BASE), "--jobs", "2")[2] == 0
finally:
    fs.nas_md5 = real_md5
assert seen == [3, 3, 3, 2, 2, 2], seen

# 4. arguments: the DEST_DIR of put -r (a hint when given the folder itself); --manifest never through a link
raises(NasError, run, s, "verify", "-r", src, "/archive/bk/dataset", want="verify takes the DEST_DIR given to put -r "
                                                                           "(/archive/bk)")
raises(NasError, run, s, "verify", src, "/archive/bk", want="usage: nas fs verify -r")
os.symlink(os.path.join(BASE, "elsewhere.json"), os.path.join(BASE, "link.json"))
raises(NasError, run, s, "verify", "-r", src, "/archive/bk", "--manifest", os.path.join(BASE, "link.json"),
       want="not a regular file")
assert not os.path.exists(os.path.join(BASE, "elsewhere.json"))
raises(NasError, run, s, "ls", "/archive", "--manifest", mf, want="--manifest goes with nas fs verify")
raises(NasError, run, s, "put", "-r", src, "/archive/bk", "--manifest", mf, want="--manifest goes with nas fs verify")
del s.apis["SYNO.FileStation.MD5"]
raises(NasError, run, s, "verify", "-r", src, "/archive/bk", want="SYNO.FileStation.MD5 is not registered")
s.apis["SYNO.FileStation.MD5"] = {"minVersion": 1, "maxVersion": 2, "path": "entry.cgi", "requestFormat": "JSON"}

# the manifest here is written last, with the final result: a failed upload of the NAS manifest makes it mismatch
s.before_upload = lambda fields, path: {"ok": False, "error": {"code": 416}} if path.endswith(
    ".nas-verify-manifest.json") else None
lines, data, rc = run(s, "verify", "-r", src, "/archive/bk", "--manifest", mf)
assert rc == 1 and json.load(open(mf))["result"] == "mismatch" and data["manifest_nas"] is None, data["problems"]
assert data["problems"][0]["path"] == ".nas-verify-manifest.json", data["problems"]
s.before_upload = None

# --- get -r ------------------------------------------------------------------------------------------------------
# 5. dry run: nothing written; the plan lists files and links (the outside one stays inside LOCAL_DIR here)
dst = tempfile.mkdtemp(dir=BASE)
lines, data, rc = run(s, "get", "-r", "/archive/bk/dataset", dst, "--dry-run")
assert rc == 0 and os.listdir(dst) == [] and data["root"] == os.path.join(os.path.realpath(dst), "dataset"), data
assert [(f["path"], f["action"]) for f in data["files"]] == [("a", "new"), ("b/c.bin", "new"), ("b/d.json", "new")]
assert {x["path"]: x["status"] for x in data["symlinks"]} == {"b/latest.bin": "planned", "up": "planned"}, data
assert ".nas-verify-manifest.json" not in str(data["files"]) and "Dry run" in lines[-1]

# 6. the restore: same bytes, mode of a new file, empty folder, links; then verify -r of the copy against the NAS
old_umask = os.umask(0o022)
try:
    lines, data, rc = run(s, "get", "-r", "/archive/bk/dataset", dst)
finally:
    os.umask(old_umask)
out = os.path.join(dst, "dataset")
assert rc == 0 and data["summary"]["received"] == 3 and data["summary"]["symlinks_created"] == 2, (lines, data)
for r in ("a", "b/c.bin", "b/d.json"):
    assert md5(os.path.join(out, r)) == md5(os.path.join(src, r)), r
    assert stat.S_IMODE(os.stat(os.path.join(out, r)).st_mode) == 0o644
assert os.path.isdir(os.path.join(out, "e")) and os.readlink(os.path.join(out, "b", "latest.bin")) == "c.bin"
assert os.readlink(os.path.join(out, "up")) == "../shared/w.bin"  # inside LOCAL_DIR (dst/shared)
assert not [n for _, _, fs_ in os.walk(out) for n in fs_ if n.endswith(".nas-get-part")]
assert not os.path.exists(os.path.join(out, ".nas-put-symlinks.json"))
assert all(f["md5"] == md5(os.path.join(src, f["path"])) for f in data["files"]), data["files"]
assert run(s, "verify", "-r", out, "/archive/bk")[2] == 0, "the restored copy matches the NAS"

# 7. resume: same size skipped; another size and things in the way are left alone (exit 1) until --force
lines, data, rc = run(s, "get", "-r", "/archive/bk/dataset", dst)
assert rc == 0 and data["summary"]["skipped"] == 3 and data["summary"]["received"] == 0, data["summary"]
assert {x["status"] for x in data["symlinks"]} == {"exists"}
with open(os.path.join(out, "b", "c.bin"), "r+b") as f:
    f.truncate(1000)
victim = os.path.join(BASE, "victim.txt")
with open(victim, "w") as f:
    f.write("keep\n")
os.remove(os.path.join(out, "a"))
os.symlink(victim, os.path.join(out, "a"))  # a link where a file goes: never written through
lines, data, rc = run(s, "get", "-r", "/archive/bk/dataset", dst)
rows = {f["path"]: f for f in data["files"]}
assert rc == 1 and rows["b/c.bin"]["action"] == "conflict" and "--force replaces it" in rows["b/c.bin"]["error"]
assert rows["a"]["action"] == "conflict" and os.path.getsize(os.path.join(out, "b", "c.bin")) == 1000
lines, data, rc = run(s, "get", "-r", "/archive/bk/dataset", dst, "--force")
assert rc == 1 and md5(os.path.join(out, "b", "c.bin")) == md5(os.path.join(src, "b", "c.bin")), data
assert open(victim).read() == "keep\n" and os.path.islink(os.path.join(out, "a")), "--force replaces files only"
os.remove(os.path.join(out, "a"))
assert run(s, "get", "-r", "/archive/bk/dataset", dst)[2] == 0
# a link where a folder goes: the whole run is refused before anything is written
os.rename(os.path.join(out, "b"), os.path.join(BASE, "moved-b"))
os.symlink(os.path.join(BASE, "moved-b"), os.path.join(out, "b"))
raises(NasError, run, s, "get", "-r", "/archive/bk/dataset", dst, want="nothing is written through it")
os.remove(os.path.join(out, "b"))
os.rename(os.path.join(BASE, "moved-b"), os.path.join(out, "b"))

# 8. MD5 mismatch while restoring: no file in place, no temporary file; a dropped connection is retried once
dst2 = tempfile.mkdtemp(dir=BASE)
s.md5_override["/archive/bk/dataset/b/d.json"] = "0" * 32
tries = {"n": 0}


def flaky(path, local):
    if path.endswith("/a"):
        tries["n"] += 1
        if tries["n"] == 1:
            raise NasError("HTTP to https://192.0.2.10:5001 failed: ConnectionResetError")


s.before_download = flaky
lines, data, rc = run(s, "get", "-r", "/archive/bk/dataset", dst2, "--jobs", "1")
rows = {f["path"]: f for f in data["files"]}
assert rc == 1 and rows["b/d.json"]["status"] == "failed" and "MD5 differs" in rows["b/d.json"]["error"], rows
assert not os.path.exists(os.path.join(dst2, "dataset", "b", "d.json")) and data["retry"] == ["b/d.json"]
assert not [n for _, _, fs_ in os.walk(dst2) for n in fs_ if n.endswith(".nas-get-part")]
assert tries["n"] == 2 and rows["a"]["status"] == "received", rows
s.md5_override.clear()
s.before_download = None
assert run(s, "get", "-r", "/archive/bk/dataset", dst2)[2] == 0

# 9. links from the manifest: a target that leaves LOCAL_DIR, an absolute one, or a path with .. is not created
evil = {"version": 1, "symlinks": [{"path": "ok", "target": "a"}, {"path": "esc", "target": "../../../x"},
                                   {"path": "abs", "target": "/etc/hosts"}, {"path": "../out", "target": "a"},
                                   {"path": "b/../../out2", "target": "a"}]}
with open(os.path.join(top, ".nas-put-symlinks.json"), "w") as f:
    json.dump(evil, f)
dst3 = tempfile.mkdtemp(dir=BASE)
lines, data, rc = run(s, "get", "-r", "/archive/bk/dataset", dst3)
st_ = {x["path"]: x["status"] for x in data["symlinks"]}
assert st_ == {"ok": "created", "esc": "refused", "abs": "refused", "../out": "refused", "b/../../out2": "refused"}, st_
assert rc == 1 and not os.path.lexists(os.path.join(dst3, "out")) and not os.path.lexists(os.path.join(dst3, "esc"))
assert "Symbolic links not created:" in "\n".join(lines)
assert sorted(os.listdir(os.path.join(dst3, "dataset"))) == ["a", "b", "e", "ok"]
# a chain: `up -> ..` makes `x -> up/../../etc` leave LOCAL_DIR, in either order of the list
for order in ((0, 1), (1, 0)):
    pair = [{"path": "up", "target": ".."}, {"path": "x", "target": "up/../../etc"}]
    with open(os.path.join(top, ".nas-put-symlinks.json"), "w") as f:
        json.dump({"version": 1, "symlinks": [pair[i] for i in order]}, f)
    d4 = tempfile.mkdtemp(dir=BASE)
    lines, data, rc = run(s, "get", "-r", "/archive/bk/dataset", d4)
    st_ = {x["path"]: x["status"] for x in data["symlinks"]}
    assert rc == 1 and st_ == {"up": "created", "x": "refused"}, (order, data["symlinks"])
    assert not os.path.lexists(os.path.join(d4, "dataset", "x")), order
with open(os.path.join(top, ".nas-put-symlinks.json"), "w") as f:
    f.write("not json")
raises(NasError, run, s, "get", "-r", "/archive/bk/dataset", tempfile.mkdtemp(dir=BASE), want="not JSON")
run(s, "put", "-r", src, "/archive/bk")  # writes the real list again

# 10. free space here; a file name the NAS has that cannot be a local name; options; other backends
real_du = fs.shutil.disk_usage
fs.shutil.disk_usage = lambda p: type("du", (), {"total": 10 ** 6, "used": 0, "free": 300_000})()
try:
    raises(NasError, run, s, "get", "-r", "/archive/bk/dataset", tempfile.mkdtemp(dir=BASE), want="not enough space")
finally:
    fs.shutil.disk_usage = real_du
raises(NasError, run, s, "get", "-r", "/archive/bk/nope", dst, want="no such folder on the NAS")
raises(NasError, run, s, "get", "-r", "/archive/bk/dataset", os.path.join(BASE, "nope"), want="no such local folder")
raises(NasError, run, s, "get", "/archive/bk/dataset/a", dst, "--jobs", "2", want="--jobs goes with nas fs get -r")
raises(NasError, run, s, "get", "-r", "/archive/bk/dataset", "-o", dst, want="usage: nas fs get -r")
s.backend_name = "chrome"
raises(NasError, run, s, "get", "-r", "/archive/bk/dataset", dst, want="cannot download files")
s.backend_name = "password"
real_list = s.call


def odd_names(api, method, params=None, version=None, timeout=None):
    r = real_list(api, method, params, version, timeout)
    if (api, method) == ("SYNO.FileStation.List", "list") and params["folder_path"] == "/archive/bk/dataset":
        r = ok(dict(r["data"], files=r["data"]["files"] + [{"name": "..", "isdir": True, "path": "/x"}]))
    return r


s.call = odd_names
raises(NasError, run, s, "get", "-r", "/archive/bk/dataset", tempfile.mkdtemp(dir=BASE),
       want="a name that cannot be a local file")
s.call = real_list
print(f"fs verify / get -r checks ok (python {sys.version.split()[0]})")
