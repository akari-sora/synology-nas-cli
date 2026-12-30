"""Offline checks of `nas fs put -r` and `nas share` against fakenas.FileStationSession (File Station on a local
folder): plan and dry run (reads only), folders, parallel uploads, MD5 while streaming vs the NAS's MD5, resume by
size, partial files sent again, one retry, a mismatch removes the NAS copy, the NAS's MD5 of one file overlapping
the next upload (at most --jobs checks; a stop, a real SIGINT or a sign-in failure while they run; an MD5 not
finished in time keeps the copy), symbolic links and their manifest, the free-space refusal, read-only and missing
shares; `share list|create` with plan, confirm and
read-back; and PasswordBackend.upload's on_chunk against a local HTTP server."""
import contextlib
import hashlib
import io
import json
import os
import signal
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import _env

from nas import cli, fs, share
from nas.errors import AuthFailed, NasError, set_no_input
from fakenas import FileStationSession, err, ok

_env.use_config({})
set_no_input(True)
fs.MD5_POLL = 0
BASE = tempfile.mkdtemp(dir=_env.TMP)
WRITES = {"SYNO.FileStation.CreateFolder", "SYNO.FileStation.Upload", "SYNO.FileStation.Delete", "SYNO.Core.Share"}
LOAD_INFO = {"volumes": [{"id": "volume_1", "vol_path": "/volume1", "status": "normal", "fs_type": "btrfs",
                          "is_writable": True, "size": {"total": "8000000000000", "used": "2000000000000"}}]}


def session():
    s = FileStationSession(tempfile.mkdtemp(dir=BASE), shares=("archive",), account="ops",
                           extra=lambda a, m, p: ok(LOAD_INFO) if m == "load_info" else None)
    return s


def put(s, *argv):
    err_out = io.StringIO()
    with contextlib.redirect_stderr(err_out):
        r = fs.fs(s, cli.parse_args(["fs", "put", *argv]))
    return r[0], r[1], (r[2] if len(r) > 2 else 0), err_out.getvalue()


def raises(exc, fn, *a, want=""):
    try:
        fn(*a)
    except exc as e:
        assert want in str(e), (want, str(e))
        return e
    raise AssertionError(f"{fn.__name__}{a} did not raise {exc.__name__}")


def writes(s):
    return [x for x in s.sent if x[0] in WRITES and x[1] not in ("list", "get")]


def tree():
    """dataset/: a, b/c.bin (2 MB), b/d.json, e/ (empty), links: b/latest.bin -> c.bin, top -> b/d.json (absolute)"""
    root = os.path.join(tempfile.mkdtemp(dir=BASE), "dataset")
    os.makedirs(os.path.join(root, "b"))
    os.makedirs(os.path.join(root, "e"))
    for name, data in (("a", b"alpha\n"), ("b/c.bin", os.urandom(2_000_000)), ("b/d.json", b'{"k": 1}\n')):
        with open(os.path.join(root, name), "wb") as f:
            f.write(data)
    os.symlink("c.bin", os.path.join(root, "b", "latest.bin"))
    os.symlink(os.path.join(root, "b", "d.json"), os.path.join(root, "top"))
    return root


def md5(path):
    with open(path, "rb") as f:
        return hashlib.md5(f.read()).hexdigest()


# 1. dry run: every read, nothing written; the plan lists send / skip / links / folders / space
s, src = session(), tree()
lines, data, rc, _ = put(s, "-r", src, "/archive/backup", "--dry-run")
assert rc == 0 and data["dry_run"] and not writes(s), writes(s)
assert {(a, m) for a, m, _ in s.sent} <= {("SYNO.API.Info", "query"), ("SYNO.FileStation.List", "list_share"),
                                         ("SYNO.FileStation.List", "getinfo"), ("SYNO.FileStation.List", "list")}, s.sent
assert not os.path.exists(s.real("/archive/backup"))
assert data["root"] == "/archive/backup/dataset" and data["verify"] == "md5" and data["jobs"] == 2, data
assert [f["local"] for f in data["files"]] == ["a", "b/c.bin", "b/d.json"], data["files"]
assert {f["action"] for f in data["files"]} == {"new"} and data["folders_to_create"] == [
    "/archive/backup/dataset", "/archive/backup/dataset/b", "/archive/backup/dataset/e"], data["folders_to_create"]
assert data["symlinks"] == [{"path": "b/latest.bin", "target": "c.bin"}, {"path": "top", "target": "b/d.json"}], \
    data["symlinks"]  # an absolute target inside the tree is written relative
assert data["manifest"] == "/archive/backup/dataset/.nas-put-symlinks.json"
sp = data["space"]
assert sp["source"] == "volume_status" and sp["free"] == 4 * 10 ** 12 and sp["reserve"] == 4 * 10 ** 11 and sp["ok"]
text = "\n".join(lines)
assert "Dry run: nothing was sent. 3 file(s) would be checked by MD5" in text and "  send   b/c.bin" in text, text
assert "b/latest.bin -> c.bin" in text and "write  .nas-put-symlinks.json" in text, text

# 2. the upload: folders (also the empty one), files, MD5 checked, links not followed, manifest written
lines, data, rc, progress = put(s, "-r", src, "/archive/backup")
top = s.real("/archive/backup/dataset")
assert rc == 0, lines
assert os.path.isdir(os.path.join(top, "e")) and md5(os.path.join(top, "b", "c.bin")) == md5(os.path.join(src, "b", "c.bin"))
assert not os.path.lexists(os.path.join(top, "b", "latest.bin")) and not os.path.lexists(os.path.join(top, "top"))
man = json.load(open(os.path.join(top, ".nas-put-symlinks.json")))
assert man["symlinks"] == data["symlinks"] and man["root"] == "dataset", man
sm = data["summary"]
assert (sm["files"], sm["sent"], sm["skipped"], sm["failed"], sm["md5_checked"]) == (3, 3, 0, 0, 3), sm
assert sm["bytes"] == 2_000_000 + 6 + 9 and data["retry"] == [] and data["manifest_status"] == "sent"
assert all(f["status"] == "sent" and len(f["md5"]) == 32 for f in data["files"]), data["files"]
assert "[4/4]" in progress and "MB/s  md5 ok" in progress, progress  # one line per file on stderr, manifest too
md5_starts = [p for a, m, p in s.sent if (a, m) == ("SYNO.FileStation.MD5", "start")]
assert len(md5_starts) == 4 and all(p["file_path"].startswith("/archive/backup/dataset/") for p in md5_starts)
assert all(p["taskid"].startswith('"') for a, m, p in s.sent if a == "SYNO.FileStation.MD5" and m != "start"), \
    "a task id goes to a JSON-format API as a JSON string"
ups = [p for a, m, p in s.sent if a == "SYNO.FileStation.Upload"]
assert all(p["overwrite"] == "false" for p in ups[:3]) and ups[3]["overwrite"] == "true", ups  # manifest replaced
assert all(p["create_parents"] == "false" for p in ups), ups  # put -r created every parent first
assert "3 files: 3 sent" in lines[-2] and "3 checked by MD5" in lines[-2], lines
assert lines[-1] == "2 symbolic link(s) recorded in .nas-put-symlinks.json, nothing sent for them", lines
assert (sm["symlinks"], sm["symlinks_outside"]) == (2, 0), sm

# 3. resume: same size is skipped (no upload of a file), a partial file (other size) is sent again with overwrite
s.sent.clear()
lines, data, rc, _ = put(s, "-r", src, "/archive/backup")
assert rc == 0 and data["summary"]["skipped"] == 3 and data["summary"]["sent"] == 0, data["summary"]
assert [p["path"] for a, m, p in s.sent if a == "SYNO.FileStation.Upload"] == ["/archive/backup/dataset"]  # manifest
with open(os.path.join(top, "b", "c.bin"), "r+b") as f:
    f.truncate(123_456)  # what a stopped upload leaves
s.sent.clear()
lines, data, rc, _ = put(s, "-r", src, "/archive/backup", "--dry-run")
row = next(f for f in data["files"] if f["local"] == "b/c.bin")
assert row["action"] == "resend" and "resend b/c.bin (2.0 MB; 123456 bytes on the NAS)" in "\n".join(lines), lines
assert data["space"]["to_send"] == 2_000_000 + len(json.dumps(man, indent=2)) + 1, data["space"]
lines, data, rc, _ = put(s, "-r", src, "/archive/backup")
assert rc == 0 and data["summary"]["sent"] == 1 and data["summary"]["skipped"] == 2, data["summary"]
assert os.path.getsize(os.path.join(top, "b", "c.bin")) == 2_000_000
up = [p for a, m, p in s.sent if a == "SYNO.FileStation.Upload" and p["path"].endswith("/b")]
assert up == [{"path": "/archive/backup/dataset/b", "create_parents": "false", "overwrite": "true"}], up
# --force sends every file again
lines, data, rc, _ = put(s, "-r", src, "/archive/backup", "--force")
assert data["summary"]["sent"] == 3 and {f["action"] for f in data["files"]} == {"resend"}, data["summary"]

# An opt-in checked resume verifies same-size files before any upload. A same-size conflict must leave the NAS
# untouched, even if another local file would be new; --verify size cannot support this check.
s_checked = session()
src_checked = os.path.join(tempfile.mkdtemp(dir=BASE), "checked")
os.makedirs(src_checked)
with open(os.path.join(src_checked, "a"), "wb") as f:
    f.write(b"alpha\n")
assert put(s_checked, "-r", src_checked, "/archive/checked")[2] == 0
s_checked.sent.clear()
lines, data, rc, _ = put(s_checked, "-r", src_checked, "/archive/checked", "--check-skipped")
assert rc == 0 and data["check_skipped"] and data["summary"]["skipped_md5_checked"] == 1, data
assert not writes(s_checked) and sum(a == "SYNO.FileStation.MD5" and m == "start"
                                     for a, m, _ in s_checked.sent) == 1, s_checked.sent
s_checked.sent.clear()
lines, data, rc, _ = put(s_checked, "-r", src_checked, "/archive/checked", "--check-skipped", "--dry-run")
assert rc == 0 and data["dry_run"] and data["skipped_md5_checked"] == 1 and not writes(s_checked), data
with open(os.path.join(src_checked, "a"), "wb") as f:
    f.write(b"ALPHA\n")  # six bytes, like the NAS copy
with open(os.path.join(src_checked, "new"), "wb") as f:
    f.write(b"new content\n")
s_checked.sent.clear()
raises(NasError, put, s_checked, "-r", src_checked, "/archive/checked", "--check-skipped", want="same size but MD5 differs")
assert not writes(s_checked) and open(s_checked.real("/archive/checked/checked/a"), "rb").read() == b"alpha\n"
s_checked.sent.clear()
raises(NasError, put, s_checked, "-r", src_checked, "/archive/checked", "--check-skipped", "--dry-run",
       want="same size but MD5 differs")
assert not writes(s_checked)
raises(NasError, put, s_checked, "-r", src_checked, "/archive/checked", "--check-skipped", "--verify", "size",
       want="--verify md5")
assert put(s_checked, "-r", src_checked, "/archive/checked")[1]["summary"]["skipped"] == 1

# 4. MD5 mismatch: the file is failed, its NAS copy removed, exit 1 with the retry list; the next run sends it
s.sent.clear()
with open(os.path.join(src, "a"), "wb") as f:
    f.write(b"alpha, changed\n")
s.md5_override["/archive/backup/dataset/a"] = "0" * 32
lines, data, rc, progress = put(s, "-r", src, "/archive/backup")
assert rc == 1 and data["retry"] == ["a"] and data["summary"]["failed"] == 1, data
row = next(f for f in data["files"] if f["local"] == "a")
assert row["status"] == "failed" and "MD5 differs" in row["error"] and "the NAS copy was removed" in row["error"], row
assert not os.path.exists(os.path.join(top, "a")) and ("SYNO.FileStation.Delete", "start") in [x[:2] for x in s.sent]
assert "FAILED a: MD5 differs" in progress and "Not sent or not verified" in "\n".join(lines), progress
del s.md5_override["/archive/backup/dataset/a"]
lines, data, rc, _ = put(s, "-r", src, "/archive/backup")
assert rc == 0 and next(f for f in data["files"] if f["local"] == "a")["status"] == "sent", data["files"]
# an MD5 answer without the md5 field: failed with the field names, the copy kept (no answer is no sign of a bad copy)
s.md5_override["/archive/backup/dataset/a"] = None
os.remove(os.path.join(top, "a"))
lines, data, rc, _ = put(s, "-r", src, "/archive/backup", "--jobs", "1")
row = next(f for f in data["files"] if f["local"] == "a")
assert rc == 1 and "finished without an MD5" in row["error"] and "md5" in row["error"], row
assert "the NAS copy was kept" in row["error"] and os.path.exists(os.path.join(top, "a")), row
del s.md5_override["/archive/backup/dataset/a"]
assert put(s, "-r", src, "/archive/backup")[2] == 0

# 5. one retry: a connection error, then success (overwrite on the retry); twice: failed; a DSM error: no retry
s2, src2 = session(), tree()
calls = {"n": 0}


def flaky(fields, path):
    if os.path.basename(path) == "c.bin":
        calls["n"] += 1
        if calls["n"] == 1:
            raise NasError("HTTP to https://192.0.2.10:5001 failed: ConnectionResetError: reset")
    return None


s2.before_upload = flaky
lines, data, rc, progress = put(s2, "-r", src2, "/archive/x", "--verify", "size")
assert rc == 0 and calls["n"] == 2 and "sending it once more" in progress, progress
assert data["verify"] == "size" and not [x for x in s2.sent if x[0] == "SYNO.FileStation.MD5"]
s2.before_upload = lambda fields, path: (_ for _ in ()).throw(NasError("HTTP Error 502: Bad Gateway")) \
    if path.endswith("d.json") else None
os.remove(s2.real("/archive/x/dataset/b/d.json"))
lines, data, rc, _ = put(s2, "-r", src2, "/archive/x")
row = next(f for f in data["files"] if f["local"] == "b/d.json")
assert rc == 1 and row["status"] == "failed" and "502" in row["error"] and data["retry"] == ["b/d.json"], row
s2.before_upload = lambda fields, path: err(416) if path.endswith("d.json") else None
s2.sent.clear()
lines, data, rc, _ = put(s2, "-r", src2, "/archive/x")
assert rc == 1 and len([1 for a, m, p in s2.sent if a == "SYNO.FileStation.Upload" and p["path"].endswith("/b")]) == 1
# a local file that disappears while the run goes on: that file failed, the others sent, no traceback
if os.path.exists(s2.real("/archive/x/dataset/b/d.json")):
    os.remove(s2.real("/archive/x/dataset/b/d.json"))
gone = os.path.join(src2, "b", "d.json")
keep = open(gone, "rb").read()
s2.before_upload = lambda fields, path: os.remove(path) if path == gone else None
lines, data, rc, _ = put(s2, "-r", src2, "/archive/x")
row = next(f for f in data["files"] if f["local"] == "b/d.json")
assert rc == 1 and row["status"] == "failed" and "No such file" in row["error"], row
with open(gone, "wb") as f:
    f.write(keep)
# a sign-in failure stops the whole run (exit code of the class), naming the resume
s2.before_upload = lambda fields, path: (_ for _ in ()).throw(AuthFailed("DSM login failed: code 400"))
e = raises(AuthFailed, put, s2, "-r", src2, "/archive/x", want="the same command resumes")
assert e.exit_code == 4
s2.before_upload = None

# 6. --jobs: two uploads in flight at once (a barrier both must reach), never more than N
s3, src3 = session(), tree()
for i in range(4):
    with open(os.path.join(src3, f"f{i}"), "wb") as f:
        f.write(os.urandom(1000 + i))
gate, live, peak, lock = threading.Barrier(2, timeout=10), [0], [0], threading.Lock()


def parallel(fields, path):
    with lock:
        live[0] += 1
        peak[0] = max(peak[0], live[0])
    try:
        if os.path.basename(path) in ("f0", "f1"):
            gate.wait()  # raises BrokenBarrierError unless both are sent at the same time
    finally:
        with lock:
            live[0] -= 1
    return None


s3.before_upload = parallel
lines, data, rc, _ = put(s3, "-r", src3, "/archive/p", "--jobs", "2")
assert rc == 0 and peak[0] == 2 and data["summary"]["sent"] == 7, (peak, data["summary"])
raises(NasError, put, s3, "-r", src3, "/archive/p", "--jobs", "9", want="--jobs 9: 1 to 8")
raises(NasError, put, s3, "-r", src3, "/archive/p", "--jobs", "0", want="1 to 8")

# 6b. --verify md5: a sent file goes to the check pool and its upload worker takes the next file, so the next upload
# runs while the NAS computes the MD5 of the previous one. Never more than --jobs MD5 tasks on the NAS, and a worker
# whose file is sent waits for a free check: at most 2 x --jobs uploads before the first check ends. The fake holds
# every MD5 until 4 files are sent and 2 MD5 tasks run (a worker that waits for its own check sends 2, then stops).
# HOLD only keeps a broken run from hanging; nothing waits for it.
fs.MD5_POLL, HOLD = 0.01, 10.0


def flat(n):
    root = os.path.join(tempfile.mkdtemp(dir=BASE), "flat")
    os.makedirs(root)
    for i in range(n):
        with open(os.path.join(root, f"f{i}"), "wb") as f:
            f.write(os.urandom(1000 + i))
    return root


def wait_for(cond):
    deadline = time.time() + HOLD
    while not cond() and time.time() < deadline:
        threading.Event().wait(0.005)  # time.sleep is a no-op in these tests (fakenas)


s10, src10 = session(), flat(8)
starts, ended = [], []
s10.before_upload = lambda fields, path: starts.append((time.time(), os.path.basename(path)))
s10.on_upload = ended.append
until = time.time() + HOLD
s10.md5_busy = lambda p: (len(ended) < 4 or len(s10.md5_tasks) < 2) and time.time() < until
lines, data, rc, progress = put(s10, "-r", src10, "/archive/o", "--jobs", "2")
assert rc == 0 and (data["summary"]["sent"], data["summary"]["md5_checked"]) == (8, 8), data["summary"]
first = min(t["finished"] for t in s10.md5_tasks.values())
early = [n for t, n in starts if t < first]
assert len(early) == 4, ("uploads started before the first MD5 ended (2: no overlap; over 4: no backpressure)", early)
assert s10.md5_peak == 2, ("MD5 tasks at once on the NAS", s10.md5_peak)
assert len(s10.md5_tasks) == 8 and all(t.get("finished") for t in s10.md5_tasks.values()), s10.md5_tasks
assert progress.count("md5 ok") == 8 and "[8/8]" in progress, progress

# 6c. an MD5 mismatch while uploads and checks overlap: that file failed and its NAS copy removed, the others sent
s11, src11 = session(), flat(6)
s11.md5_override["/archive/o/flat/f3"] = "0" * 32
lines, data, rc, progress = put(s11, "-r", src11, "/archive/o", "--jobs", "3")
row = next(f for f in data["files"] if f["local"] == "f3")
assert rc == 1 and row["status"] == "failed" and "MD5 differs" in row["error"], row
assert "the NAS copy was removed" in row["error"] and not os.path.exists(s11.real("/archive/o/flat/f3")), row
assert data["retry"] == ["f3"] and data["summary"]["sent"] == 5 and "FAILED f3: MD5 differs" in progress, data

# 6d. a sign-in failure while checks are pending stops everything: no file is reported sent, the error names the
# resume and verify -r for files sent but not checked. The fake's session stays usable after the error, so the stop
# calls of the MD5 tasks reach it (after a real rejection they would fail).
s12, src12 = session(), flat(8)
until = time.time() + HOLD
s12.md5_busy = lambda p: time.time() < until


def signin_fails(fields, path):
    if os.path.basename(path) == "f2":  # the third upload: it fails once f0 and f1 are being checked on the NAS
        wait_for(lambda: len(s12.md5_tasks) >= 2)
        raise AuthFailed("DSM login failed: code 400")


s12.before_upload = signin_fails
err12 = io.StringIO()
with contextlib.redirect_stderr(err12):
    e = raises(AuthFailed, fs.fs, s12, cli.parse_args(["fs", "put", "-r", src12, "/archive/o"]),
               want="the same command resumes")
assert "nas fs verify -r with the same arguments" in str(e), str(e)
assert len(s12.md5_tasks) == 2 and all(t.get("stopped") and not t.get("finished") for t in s12.md5_tasks.values()), \
    s12.md5_tasks
assert "md5 ok" not in err12.getvalue() and "sent " not in err12.getvalue(), err12.getvalue()

# 6e. a stop while checks are pending, keyed on arrival order (f0's upload is slowed, so another file may go first):
# only the MD5 task that started first finishes; the fifth upload needs a free check, so it starts after that check
# ended, and it sets the stop. Exactly that file is sent, with its local MD5; every other MD5 task is stopped, every
# other file cancelled; the ones that reached the NAS whole are listed apart (the same command skips them by size).
runs, lock13, n13 = [], threading.Lock(), [0]


class _Capture(fs._Run):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        runs.append(self)


def stop_fifth(fields, path):
    with lock13:
        n13[0] += 1
        fifth = n13[0] == 5
    if os.path.basename(path) == "f0":
        threading.Event().wait(0.3)
    if fifth:
        runs[-1].stop.set()


real_run, fs._Run = fs._Run, _Capture
s13, src13, whole13 = session(), flat(8), []
until = time.time() + HOLD
s13.md5_busy = lambda p: p != s13.md5_tasks[min(s13.md5_tasks)]["path"] and time.time() < until
s13.before_upload, s13.on_upload = stop_fifth, lambda real: whole13.append(os.path.basename(real))
lines, data, rc, progress = put(s13, "-r", src13, "/archive/o", "--jobs", "2")
fs._Run = real_run
first13 = s13.md5_tasks[min(s13.md5_tasks)]
sent13 = [f for f in data["files"] if f["status"] == "sent"]
assert rc == 1 and len(sent13) == 1 and first13.get("finished"), (data["files"], s13.md5_tasks)
name = sent13[0]["local"]
assert first13["path"].endswith("/" + name) and sent13[0]["md5"] == md5(os.path.join(src13, name)), sent13
assert {f["status"] for f in data["files"] if f is not sent13[0]} == {"cancelled"}, data["files"]
assert all(t.get("stopped") and not t.get("finished") for t in s13.md5_tasks.values() if t is not first13), \
    s13.md5_tasks
assert progress.count("md5 ok") == 1 and f"sent {name}" in progress and len(data["retry"]) == 7, (progress, data)
head = next(i for i, x in enumerate(lines) if x.startswith("On the NAS at full size without a matching MD5"))
assert "nas fs verify -r with the same arguments" in lines[head], lines[head]
assert sorted(x.split(":")[0].strip() for x in lines[head + 1:]) == sorted(set(whole13) - {name}), (lines, whole13)

# 6f. an MD5 the NAS does not finish in time is no sign of a bad copy: the copy is kept, the file failed (not
# verified) and listed apart. The time grows with the file size times the MD5s that may run at once (--jobs).
MD5_WAIT0, MD5_RATE0 = fs.MD5_WAIT, fs.MD5_RATE
fs.MD5_WAIT, fs.MD5_RATE = 0.2, 1e15
s14, src14 = session(), flat(3)
s14.md5_busy = lambda p: p.endswith("/f1")
at_once, real_md5 = [], fs.nas_md5
fs.nas_md5 = lambda *a, **k: (at_once.append(k.get("at_once")), real_md5(*a, **k))[1]
lines, data, rc, progress = put(s14, "-r", src14, "/archive/o", "--jobs", "2")
fs.nas_md5 = real_md5
row = next(f for f in data["files"] if f["local"] == "f1")
assert rc == 1 and row["status"] == "failed" and row["error"].startswith("MD5 not finished within 0.2 s"), row
assert "the NAS copy was kept" in row["error"] and "nas fs verify -r with the same arguments" in row["error"], row
assert os.path.getsize(s14.real("/archive/o/flat/f1")) == 1001 and data["summary"]["sent"] == 2, data["summary"]
assert not [x for x in s14.sent if x[0] == "SYNO.FileStation.Delete"] and at_once == [2, 2, 2], (s14.sent, at_once)
assert all(t.get("finished") or t.get("stopped") for t in s14.md5_tasks.values()), s14.md5_tasks
head = next(i for i, x in enumerate(lines) if x.startswith("On the NAS at full size without a matching MD5"))
assert lines[head + 1:] == ["  f1: " + row["error"]] and "FAILED f1: MD5 not finished" in progress, lines
e = raises(fs._MD5Late, fs.nas_md5, s14, s14.apis["SYNO.FileStation.MD5"], "/archive/o/flat/f1", 5 * 10 ** 13,
           threading.Event(), None, 3)
assert abs(e.wait - (0.2 + 5 * 10 ** 13 * 3 / 1e15)) < 1e-9, e.wait  # MD5_WAIT + size x at_once / MD5_RATE
assert fs.MD5_MAX_WAIT == 7200 and "within 0.3 s" in str(e), (fs.MD5_MAX_WAIT, str(e))
MAX0, fs.MD5_MAX_WAIT = fs.MD5_MAX_WAIT, 0.25  # ... and never more than MD5_MAX_WAIT
e = raises(fs._MD5Late, fs.nas_md5, s14, s14.apis["SYNO.FileStation.MD5"], "/archive/o/flat/f1", 5 * 10 ** 13,
           threading.Event(), None, 3)
assert e.wait == 0.25 and "within 0.2 s" in str(e), (e.wait, str(e))
e = raises(fs._MD5Late, fs.nas_md5, s14, s14.apis["SYNO.FileStation.MD5"], "/archive/o/flat/f1", 10 ** 14,
           threading.Event(), None, 3)  # one MD5 alone needs 0.3 s, over the cap: it still gets that
assert abs(e.wait - (0.2 + 10 ** 14 / 1e15)) < 1e-9, e.wait
fs.MD5_MAX_WAIT = MAX0
fs.MD5_WAIT, fs.MD5_RATE = MD5_WAIT0, MD5_RATE0

# 6g. Ctrl-C (a real SIGINT to the main thread) while two MD5s are held, through cli.main: exit 130, both MD5 tasks
# got their stop call, no worker thread is left, and stderr names the two files sent whole without a check (f2 and
# f3 wait for the stop before they upload, so they are not sent whole) and the verify -r to run
if hasattr(signal, "pthread_kill"):
    s15, src15 = session(), flat(8)
    until = time.time() + HOLD
    s15.md5_busy = lambda p: time.time() < until

    def interrupt(fields, path):
        if os.path.basename(path) == "f2":
            wait_for(lambda: len(s15.md5_tasks) >= 2)
            signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
        if os.path.basename(path) in ("f2", "f3"):
            wait_for(lambda: runs[-1].stop.is_set())

    s15.before_upload, s15.close = interrupt, lambda: None
    threads = set(threading.enumerate())
    old_int = signal.signal(signal.SIGINT, signal.default_int_handler)  # a background job starts with SIGINT ignored
    real_run, fs._Run, real_open = fs._Run, _Capture, cli.open_session
    cli.open_session = lambda *a, **k: s15
    err15 = io.StringIO()
    try:
        with contextlib.redirect_stderr(err15), contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(["fs", "put", "-r", src15, "/archive/o", "--jobs", "2"])
    finally:
        signal.signal(signal.SIGINT, old_int)
        fs._Run, cli.open_session = real_run, real_open
    tasks15 = list(s15.md5_tasks.values())
    assert rc == 130 and len(tasks15) == 2, (rc, tasks15)
    assert all(t.get("stopped") and not t.get("finished") for t in tasks15), tasks15
    assert set(threading.enumerate()) <= threads, threading.enumerate()
    tail15 = err15.getvalue().splitlines()[-2:]
    assert tail15 == ["stopped: 2 file(s) on the NAS at full size without a matching MD5: f0, f1",
                      f"the same command skips them by size: run nas fs verify -r {src15} /archive/o to check them"], \
        err15.getvalue()

    # more than ten: the first ten names, then how many more. --jobs 6: six files in their check, six sent and
    # waiting for one; the SIGINT comes once all twelve are on the NAS
    s16g, src16g, whole16g = session(), flat(20), []
    until = time.time() + HOLD
    s16g.md5_busy, s16g.on_upload = (lambda p: time.time() < until), whole16g.append

    def interrupt_when_twelve():
        wait_for(lambda: len(whole16g) >= 12 and len(s16g.md5_tasks) >= 6)
        if len(whole16g) >= 12:
            signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)

    old_int = signal.signal(signal.SIGINT, signal.default_int_handler)
    err16g = io.StringIO()
    try:
        threading.Thread(target=interrupt_when_twelve, daemon=True).start()
        with contextlib.redirect_stderr(err16g):
            raises(KeyboardInterrupt, fs.fs, s16g, cli.parse_args(["fs", "put", "-r", src16g, "/archive/o", "--jobs",
                                                                    "6"]))
    finally:
        signal.signal(signal.SIGINT, old_int)
    line16g = err16g.getvalue().splitlines()[-2]
    first12 = sorted(f"f{i}" for i in range(20))[:12]  # the files go out in name order
    assert line16g == ("stopped: 12 file(s) on the NAS at full size without a matching MD5: " + ", ".join(first12[:10])
                       + " ... and 2 more"), err16g.getvalue()
    assert len(s16g.md5_tasks) == 6 and all(t.get("stopped") for t in s16g.md5_tasks.values()), s16g.md5_tasks

# 6h. no MD5 task starts after a stop: f1's sign-in failure waits until f0's size read is in flight, and that read
# waits until the run is stopped; f2's upload waits for the stop too, so no other check can start an MD5 first.
# f0's check goes no further, and no MD5 start reaches the NAS once the run is stopped.
s16, src16, reading, late16 = session(), flat(8), threading.Event(), []
real_call16, f0_16 = s16.call, "/archive/o/flat/f0"


def slow_size_read(api, method, params=None, version=None, timeout=None):
    if (api, method) == ("SYNO.FileStation.List", "getinfo") and (params or {}).get("path") == [f0_16]:
        reading.set()
        wait_for(lambda: runs[-1].stop.is_set())
    if (api, method) == ("SYNO.FileStation.MD5", "start"):
        late16.append(runs[-1].stop.is_set())
    return real_call16(api, method, params, version, timeout)


def fail_once_reading(fields, path):
    if os.path.basename(path) == "f1":
        reading.wait(HOLD)
        raise AuthFailed("DSM login failed: code 400")
    if os.path.basename(path) == "f2":
        wait_for(lambda: runs[-1].stop.is_set())


s16.call, s16.before_upload = slow_size_read, fail_once_reading
real_run, fs._Run = fs._Run, _Capture
with contextlib.redirect_stderr(io.StringIO()):
    raises(AuthFailed, fs.fs, s16, cli.parse_args(["fs", "put", "-r", src16, "/archive/o"]), want="resumes")
fs._Run = real_run
assert reading.is_set() and s16.md5_tasks == {} and True not in late16, (s16.md5_tasks, late16)

# 6i. a stop that comes while an MD5 start waits for the session lock: f0's check has passed nas_md5's look at the
# stop and queues behind f1's size read, which sets the stop while it holds the lock. The start is not sent.
s17, src17 = session(), flat(2)
f0_read, f1_holding, f0_queued, late17 = threading.Event(), threading.Event(), threading.Event(), []
real_call17, real_serial17 = s17.call, fs._Serial.call


def hold_lock(api, method, params=None, version=None, timeout=None):
    path = (params or {}).get("path")
    if (api, method) == ("SYNO.FileStation.List", "getinfo") and path == ["/archive/o/flat/f1"]:
        f1_holding.set()
        f0_queued.wait(HOLD)
        threading.Event().wait(0.05)  # f0's start is waiting for the lock
        runs[-1].stop.set()
    if (api, method) == ("SYNO.FileStation.MD5", "start"):
        late17.append(runs[-1].stop.is_set())
    got = real_call17(api, method, params, version, timeout)
    if path == ["/archive/o/flat/f0"]:
        f0_read.set()
    return got


def queue_start(self, *a, **kw):
    if a[:2] == (fs.MD5, "start") and kw["params"]["file_path"].endswith("/f0"):
        f1_holding.wait(HOLD)
        f0_queued.set()
    return real_serial17(self, *a, **kw)


def after_f0_read(fields, path):
    if path.endswith("/f1"):
        f0_read.wait(HOLD)


s17.call, s17.before_upload = hold_lock, after_f0_read
real_run, fs._Run, fs._Serial.call = fs._Run, _Capture, queue_start
try:
    lines, data, rc, progress = put(s17, "-r", src17, "/archive/o", "--jobs", "2")
finally:
    fs._Run, fs._Serial.call = real_run, real_serial17
assert f0_queued.is_set() and s17.md5_tasks == {} and late17 == [], (s17.md5_tasks, late17)
assert rc == 1 and {f["status"] for f in data["files"]} == {"cancelled"}, data["files"]
head = next(i for i, x in enumerate(lines) if x.startswith("On the NAS at full size without a matching MD5"))
assert sorted(x.split(":")[0].strip() for x in lines[head + 1:]) == ["f0", "f1"], lines

# 6j. a file sent whole whose size read then fails (DSM or HTTP error) is listed apart: the next run skips it by size
s18, src18 = session(), flat(3)
real_call18 = s18.call
s18.call = lambda api, method, params=None, version=None, timeout=None: (_ for _ in ()).throw(
    NasError("HTTP to https://192.0.2.10:5001 failed: TimeoutError: timed out")) \
    if method == "getinfo" and (params or {}).get("path") == ["/archive/o/flat/f1"] else \
    real_call18(api, method, params, version, timeout)
lines, data, rc, progress = put(s18, "-r", src18, "/archive/o", "--jobs", "2")
row = next(f for f in data["files"] if f["local"] == "f1")
assert rc == 1 and row["status"] == "failed" and "timed out" in row["error"], row
assert os.path.getsize(s18.real("/archive/o/flat/f1")) == 1001 and data["summary"]["sent"] == 2, data["summary"]
head = next(i for i, x in enumerate(lines) if x.startswith("On the NAS at full size without a matching MD5"))
assert lines[head + 1:] == ["  f1: " + row["error"]] and not any(x.startswith("Not sent") for x in lines), lines
s18.call = real_call18
fs.MD5_POLL = 0

# 7. free space: refused before anything is written (5% of the volume kept free); unknown: refused; load_info fallback
s4, src4 = session(), tree()
need_ = put(s4, "-r", src4, "/archive/z", "--dry-run")[1]["space"]["to_send"]  # files + the links' manifest
assert 2_000_015 < need_ < 2_000_400, need_
s4.volume = {"freespace": 2_000_000, "totalspace": 10 ** 9, "readonly": False}
raises(NasError, put, s4, "-r", src4, "/archive/z", want="not enough space")
assert not writes(s4) and not os.path.exists(s4.real("/archive/z"))
lines, data, rc, _ = put(s4, "-r", src4, "/archive/z", "--dry-run")
assert rc == 1 and not data["space"]["ok"] and "would refuse" in lines[-1], lines
s4.volume = {"freespace": need_ + 5 * 10 ** 7, "totalspace": 10 ** 9}  # 50 MB reserve: just enough
assert put(s4, "-r", src4, "/archive/z", "--dry-run")[1]["space"]["ok"]
s4.volume = {"freespace": need_ + 5 * 10 ** 7 - 1, "totalspace": 10 ** 9}
assert not put(s4, "-r", src4, "/archive/z", "--dry-run")[1]["space"]["ok"]
s4.volume = None  # no volume_status: load_info of the share's volume (real_path /volume1/...)
real_rec = s4._record
s4._record = lambda p: dict(real_rec(p), additional=dict(real_rec(p)["additional"], real_path="/volume1" + p)) \
    if p.count("/") == 1 else real_rec(p)
lines, data, rc, _ = put(s4, "-r", src4, "/archive/z", "--dry-run")
assert data["space"]["source"] == "load_info" and data["space"]["free"] == 6 * 10 ** 12, data["space"]
assert data["space"]["volume"] == "/volume1" and "free space on /volume1" in "\n".join(lines)
s4.extra = None
raises(NasError, put, s4, "-r", src4, "/archive/z", want="could not read the free space")
assert not writes(s4)

# 8. shares: missing, read-only; DEST_DIR or the folder is a file on the NAS
s5, src5 = session(), tree()
raises(NasError, put, s5, "-r", src5, "/nosuch/x", want="no shared folder 'nosuch'")
s5.share_right["archive"] = "RO"
raises(NasError, put, s5, "-r", src5, "/archive/x", want="ops can only read /archive")
s5.share_right["archive"] = "RW"
with open(s5.real("/archive/file"), "w") as f:
    f.write("x")
raises(NasError, put, s5, "-r", src5, "/archive/file", want="is a file on the NAS")
os.makedirs(s5.real("/archive/y/dataset/b/c.bin"))
raises(NasError, put, s5, "-r", src5, "/archive/y", want="a folder where it has a file")
raises(NasError, put, s5, "-r", src5, "/", want="/SHARE or /SHARE/dir")
assert not writes(s5)

# 9. symbolic links: one pointing outside the tree is recorded (target as it is), nothing sent for it, the run goes
# on; followed = the content is sent; with --follow-symlinks a loop or a missing target is recorded as a link
s6, src6 = session(), tree()
outside = os.path.join(BASE, "outside.txt")
with open(outside, "w") as f:
    f.write("outside\n")
os.symlink(outside, os.path.join(src6, "ext"))
os.symlink("../../sibling/w.bin", os.path.join(src6, "b", "w.bin"))
lines, data, rc, _ = put(s6, "-r", src6, "/archive/m")
top6 = s6.real("/archive/m/dataset")
assert rc == 0 and not os.path.lexists(os.path.join(top6, "ext")) and not os.path.lexists(os.path.join(top6, "b", "w.bin"))
assert {"path": "ext", "target": outside, "outside": True} in data["symlinks"], data["symlinks"]
assert {"path": "b/w.bin", "target": "../../sibling/w.bin", "outside": True} in data["symlinks"], data["symlinks"]
man6 = json.load(open(os.path.join(top6, ".nas-put-symlinks.json")))["symlinks"]
assert {"path": "ext", "target": outside, "outside": True} in man6 and len(man6) == 4, man6
assert data["summary"]["symlinks_outside"] == 2 and "2 point outside LOCAL_DIR" in lines[-1], lines
assert "ext -> " + outside + " (outside LOCAL_DIR: nothing sent for it)" in "\n".join(lines)
os.remove(os.path.join(src6, "b", "w.bin"))
lines, data, rc, _ = put(s6, "-r", src6, "/archive/l", "--follow-symlinks")
top6 = s6.real("/archive/l/dataset")
assert rc == 0 and open(os.path.join(top6, "ext")).read() == "outside\n" and data["symlinks"] == [], data
assert md5(os.path.join(top6, "b", "latest.bin")) == md5(os.path.join(src6, "b", "c.bin"))
assert not os.path.exists(os.path.join(top6, ".nas-put-symlinks.json")) and data["manifest"] is None
os.symlink("..", os.path.join(src6, "b", "up"))
os.symlink("missing", os.path.join(src6, "dangling"))
lines, data, rc, _ = put(s6, "-r", src6, "/archive/l", "--follow-symlinks")
assert rc == 0 and data["symlinks"] == [{"path": "b/up", "target": "..", "reason": "a folder above it (a loop)"},
                                        {"path": "dangling", "target": "missing",
                                         "reason": "its target does not exist"}], data["symlinks"]
os.remove(os.path.join(src6, "b", "up"))
os.remove(os.path.join(src6, "dangling"))
with open(os.path.join(src6, 'say "hi"'), "w") as f:
    f.write("x")
raises(NasError, put, s6, "-r", src6, "/archive/l", "--follow-symlinks", want="double quote")
os.remove(os.path.join(src6, 'say "hi"'))
os.remove(os.path.join(src6, "ext"))
with open(os.path.join(src6, ".nas-put-symlinks.json"), "w") as f:
    f.write("{}")
raises(NasError, put, s6, "-r", src6, "/archive/l", want="has a file of that name")

# 10. options and the single-file put: a folder needs -r; -r options need a folder; --verify md5 / --dry-run
s7 = session()
one = os.path.join(BASE, "one.txt")
with open(one, "wb") as f:
    f.write(b"one\n")
raises(NasError, put, s7, src, "/archive", want="is a folder: nas fs put -r")
raises(NasError, put, s7, one, "/archive", "--jobs", "2", want="--jobs goes with nas fs put -r")
raises(NasError, fs.fs, s7, cli.parse_args(["fs", "ls", "/archive", "-r"]), want="--recursive goes with nas fs put")
lines, data, rc, _ = put(s7, one, "/archive", "--dry-run")
assert data["dry_run"] and not writes(s7) and "Dry run" in lines[-1], lines
lines, data = fs.fs(s7, cli.parse_args(["fs", "put", one, "/archive", "--verify", "md5"]))
assert data == {"local": one, "path": "/archive/one.txt", "bytes": 4, "md5": hashlib.md5(b"one\n").hexdigest()}, data
s7.md5_override["/archive/one.txt"] = "f" * 32
raises(NasError, fs.fs, s7, cli.parse_args(["--force", "fs", "put", one, "/archive", "--verify", "md5"]),
       want="send it again with --force")
assert fs.fs(s7, cli.parse_args(["fs", "put", "-r", one, "/archive/sub"]))[1]["path"] == "/archive/sub/one.txt"
del s7.apis["SYNO.FileStation.MD5"]
raises(NasError, put, s7, "-r", src, "/archive/q", want="SYNO.FileStation.MD5 not registered")
assert put(s7, "-r", src, "/archive/q", "--verify", "size")[2] == 0

# 11. cli.main: put -r through the whole CLI, --json on stdout, progress on stderr
s8 = session()
cli.open_session = lambda *a, **k: s8
s8.close = lambda: None
out, errs = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errs):
    rc = cli.main(["--json", "fs", "put", "-r", src, "/archive/cli", "--jobs", "3"])
doc = json.loads(out.getvalue())
assert rc == 0 and doc["summary"]["sent"] == 3 and doc["jobs"] == 3 and "md5 ok" in errs.getvalue(), (rc, doc)

# 12. share list / create: plan, dry run, confirm, read back with the account's access
s9 = session()
lines, data = share.share(s9, cli.parse_args(["share"]))
assert [r["name"] for r in data["shares"]] == ["archive"] and data["shares"][0]["access"] == "RW", data
r0 = data["shares"][0]
assert (r0["path"], r0["volume"], r0["recycle_bin"], r0["encrypted"], r0["free_bytes"]) == (
    "/archive", "/volume1", False, False, 4 * 10 ** 12), r0
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "copies", "--desc", "nightly", "--recycle-bin"]))
assert rc == 3 and not data["applied"] and "Not applied: add --yes" in lines[-1] and "copies" not in s9.shares
assert data["call"]["params"]["shareinfo"] == {"name": "copies", "vol_path": "/volume1", "desc": "nightly",
                                               "name_org": "", "enable_recycle_bin": True,
                                               "recycle_bin_admin_only": True, "enable_share_cow": True}, data["call"]
assert data["checksum"] is True and "cannot be changed after the shared folder is created" in "\n".join(lines)
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "copies", "--dry-run", "--yes"]))
assert rc == 0 and data["dry_run"] and not [x for x in s9.sent if x[:2] == ("SYNO.Core.Share", "create")]
callline = next(x for x in lines if x.startswith("  call: "))
assert json.loads(callline[len("  call: "):]) == data["call"] and data["call"]["method"] == "create", callline
# --no-checksum; on a volume that is not Btrfs the key is left out and --checksum is refused
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "copies", "--no-checksum", "--dry-run"]))
assert data["call"]["params"]["shareinfo"]["enable_share_cow"] is False and data["checksum"] is False
LOAD_INFO["volumes"][0]["fs_type"] = "ext4"
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "copies", "--dry-run"]))
assert "enable_share_cow" not in data["call"]["params"]["shareinfo"] and "ext4 volume: Btrfs only" in "\n".join(lines)
raises(NasError, share.share, s9, cli.parse_args(["share", "create", "copies", "--checksum"]), want="need a Btrfs")
LOAD_INFO["volumes"][0]["fs_type"] = "btrfs"
raises(NasError, share.share, s9, cli.parse_args(["share", "list", "--no-checksum"]), want="goes with nas share create")
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "copies", "--desc", "nightly", "--recycle-bin",
                                                  "--yes"]))
assert rc == 0 and data["applied"] and data["access"] == "RW" and "ops can read and write /copies" in lines, lines
sent = [p for a, m, p in s9.sent if (a, m) == ("SYNO.Core.Share", "create")]
assert len(sent) == 1 and sent[0]["name"] == "copies", sent
assert data["read_back"]["recycle_bin"] is True and data["read_back"]["description"] == "nightly"
assert data["read_back"]["checksum"] is True and s9.shares["copies"]["enable_share_cow"] is True
assert data["call"]["version"] == 1
# create goes out with the API's highest version, list with its lowest (as the client the shape comes from)
s9.apis["SYNO.Core.Share"]["maxVersion"] = 2
seen = []
real_c = s9.call
s9.call = lambda api, method, params=None, version=None, timeout=None: (seen.append((api, method, version)), real_c(
    api, method, params, version, timeout))[1]
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "v2share", "--yes"]))
assert ("SYNO.Core.Share", "create", 2) in seen and ("SYNO.Core.Share", "list", 1) in seen and rc == 0, seen
s9.call = real_c
s9.apis["SYNO.Core.Share"]["maxVersion"] = 1
# the data checksum not reported back on Btrfs: said, exit 1 (it cannot be changed later)
real_create = s9.call


def no_cow(api, method, params=None, version=None, timeout=None):
    got = real_create(api, method, params, version, timeout)
    if (api, method) == ("SYNO.Core.Share", "list") and got.get("ok"):
        got = ok({"shares": [{k: v for k, v in x.items() if k != "enable_share_cow"} for x in got["data"]["shares"]]})
    return got


s9.call = no_cow
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "nocow", "--yes"]))
assert rc == 1 and data["applied"] and "does not report enable_share_cow" in "\n".join(lines), lines
s9.call = real_create
assert "CHECKSUM" in share.share(s9, cli.parse_args(["share"]))[0][0]
raises(NasError, share.share, s9, cli.parse_args(["share", "create", "COPIES", "--yes"]), want="exists")
raises(NasError, share.share, s9, cli.parse_args(["share", "create", "bad/name", "--yes"]), want="letters, digits")
raises(NasError, share.share, s9, cli.parse_args(["share", "create", "x", "--vol", "/volume9"]), want="no volume")
raises(NasError, share.share, s9, cli.parse_args(["share", "create", "x", "--vol", "volume1"]), want="/volume1")
raises(NasError, share.share, s9, cli.parse_args(["share", "list", "--desc", "x"]), want="goes with nas share create")
raises(NasError, share.share, s9, cli.parse_args(["share", "create"]), want="usage: nas share create NAME")
# the account cannot write to the new folder: said, with the next step, exit 1
s9.share_right["ro"] = "RO"
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "ro", "--yes"]))
assert rc == 1 and data["applied"] and data["access"] == "RO", data
assert "ops cannot write to /ro (File Station reports RO)" in lines[-1] and "Edit > Permissions" in lines[-1], lines
# a read-back that differs from the plan: exit 1
real_call = s9.call


def drop_desc(api, method, params=None, version=None, timeout=None):
    got = real_call(api, method, params, version, timeout)
    if (api, method) == ("SYNO.Core.Share", "list"):
        got = ok({"shares": [dict(x, desc="") for x in got["data"]["shares"]]})
    return got


s9.call = drop_desc
lines, data, rc = share.share(s9, cli.parse_args(["share", "create", "other", "--desc", "x", "--yes"]))
assert rc == 1 and "description: '', asked 'x'" in "\n".join(lines), lines
s9.call = real_call
# two writable volumes: --vol is needed; a crashed one is not offered
LOAD_INFO["volumes"].append({"id": "volume_2", "vol_path": "/volume2", "status": "normal", "is_writable": True})
raises(NasError, share.share, s9, cli.parse_args(["share", "create", "x"]), want="--vol: /volume1, /volume2")
LOAD_INFO["volumes"][1]["status"] = "crashed"
raises(NasError, share.share, s9, cli.parse_args(["share", "create", "x", "--vol", "/volume2"]), want="crashed")
assert share.share(s9, cli.parse_args(["share", "create", "x", "--dry-run"]))[1]["volume"] == "/volume1"
LOAD_INFO["volumes"].pop()
# without SYNO.Core.Share list (not an administrator): File Station's view, the unknown fields null
s9.call = lambda api, method, params=None, version=None, timeout=None: err(105) if api == "SYNO.Core.Share" else \
    real_call(api, method, params, version, timeout)
lines, data = share.share(s9, cli.parse_args(["share", "list"]))
assert data["errors"] and data["shares"][0]["description"] is None and data["shares"][0]["access"] == "RW", data
raises(NasError, share.share, s9, cli.parse_args(["share", "create", "y", "--yes"]), want="needs an administrator")
s9.call = real_call


# 13. PasswordBackend.upload: fields before the file, the body streamed, on_chunk sees every byte; an exception from
# on_chunk stops the request
class Upload(BaseHTTPRequestHandler):
    got = []

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        Upload.got.append((self.path, self.headers.get("Content-Type"), body))
        out = b'{"success": true, "data": {}}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


srv = ThreadingHTTPServer(("127.0.0.1", 0), Upload)
threading.Thread(target=srv.serve_forever, daemon=True).start()
from nas.backends import PasswordBackend  # noqa: E402
b = PasswordBackend([f"http://127.0.0.1:{srv.server_address[1]}"], use_cache=False)
b.origin, b._sid, b._info = b.origins[0], "sid1", {"SYNO.FileStation.Upload": {"path": "entry.cgi", "minVersion": 1,
                                                                                 "maxVersion": 3}}
big = os.path.join(BASE, "big.bin")
with open(big, "wb") as f:
    f.write(os.urandom(3 * (1 << 20) + 17))
h, seen = hashlib.md5(), []
r = b.upload("SYNO.FileStation.Upload", "upload", 2, {"path": "/archive", "create_parents": "true",
                                                       "overwrite": "false"}, big,
             on_chunk=lambda c: (h.update(c), seen.append(len(c))))
path_, ctype, body = Upload.got[-1]
assert r["ok"] and h.hexdigest() == md5(big) and sum(seen) == os.path.getsize(big) and len(seen) == 4, (r, seen)
assert body.index(b'name="overwrite"') < body.index(b'name="file"; filename="big.bin"') and open(big, "rb").read() in body
assert "_sid=sid1" in path_ and "multipart/form-data" in ctype


def boom(c):
    raise fs._Stopped("stopped")


raises(NasError, b.upload, "SYNO.FileStation.Upload", "upload", 2, {"path": "/archive"}, big, 60, boom)
srv.shutdown()
print(f"fs put / share checks ok (python {sys.version.split()[0]})")
