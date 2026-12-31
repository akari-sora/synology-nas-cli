"""Offline Download Station contract: plan, create, dedupe, read-back and MCP confirmation."""

import json
import hashlib
import copy
from pathlib import Path

import _env

from nas import cli, download, mcp
from nas.errors import NasError, set_no_input
from jsonschema_min import validate

_env.use_config({})
set_no_input(True)
URL = "https://downloads.example.org/tool.tar.gz"
DEST = "Download/reuse"


class Session:
    def __init__(self):
        self.tasks = []
        self.calls = []
        self.read_fail = False
        self.registered = True
        self.wait_states = []

    def call(self, api, method, params=None, version=None, timeout=None):
        self.calls.append((api, method, params, version))
        if api == "SYNO.API.Info":
            return {"ok": True, "data": {download.TASK: {"minVersion": 1, "maxVersion": 1}}
                    if self.registered else {}}
        assert api == download.TASK and version == 1, (api, method, version)
        if method == "list":
            if self.read_fail:
                return {"ok": False, "error": {"code": 500}}
            return {"ok": True, "data": {"total": len(self.tasks), "offset": 0,
                                           "tasks": list(self.tasks)}}
        if method == "create":
            self.tasks.append({"id": "dbid_1", "title": "tool.tar.gz", "status": "waiting", "size": "123",
                               "additional": {"detail": {"uri": params["uri"],
                                                         "destination": params["destination"]}}})
            return {"ok": True, "data": {}}
        if method == "getinfo":
            assert params == {"id": "dbid_1", "additional": "detail,transfer"}
            tasks = [dict(task, status=self.wait_states.pop(0) if self.wait_states else task["status"])
                     for task in self.tasks if task["id"] == params["id"]]
            return {"ok": True, "data": {"tasks": tasks}}
        raise AssertionError(method)


def run(s, *argv):
    return download.download(s, cli.parse_args(["download", *argv]))


def rejects(*argv):
    s = Session()
    try:
        run(s, *argv)
    except NasError:
        assert not s.calls, s.calls
    else:
        raise AssertionError(argv)


s = Session()
list_result = run(s, "list")
assert list_result[1] == {"tasks": [], "count": 0}
plan = run(s, "add", URL, "--dest", "/" + DEST, "--dry-run")
assert plan[2] == 0 and plan[1]["dry_run"] and not plan[1]["applied"]
assert not any(call[1] == "create" for call in s.calls)
assert URL not in str(plan)
no_input = run(s, "add", URL, "--dest", "/" + DEST)
assert no_input[2] == 3 and not no_input[1]["applied"]
made = run(s, "add", URL, "--dest", "/" + DEST, "--yes")
assert made[2] == 0 and made[1]["applied"] and made[1]["verified"] and made[1]["task_id"] == "dbid_1"
assert s.calls[-2][1] == "create" and s.calls[-2][2] == {"uri": URL, "destination": DEST}
again = run(s, "add", URL, "--dest", DEST, "--yes")
assert again[1]["existing_task"] == "dbid_1" and sum(c[1] == "create" for c in s.calls) == 1
listed = run(s, "list")
assert listed[1]["count"] == 1 and listed[1]["tasks"][0]["source_host"] == "downloads.example.org"
assert URL not in str(listed)
for name, value in (("download-list", listed[1]), ("download-add", made[1])):
    schema = json.loads((Path(_env.ROOT) / "schemas" / (name + ".schema.json")).read_text())
    assert not validate(value, schema, schema), (name, value)

# A poll is read-only, never prints the URL, and waits for the official terminal state.
original_sleep = download.time.sleep
download.time.sleep = lambda seconds: None
try:
    s.wait_states = ["waiting", "downloading", "finished"]
    waited = run(s, "wait", "dbid_1", "--timeout", "60")
    assert waited[2] == 0 and waited[1]["success"] and waited[1]["polls"] == 3
    assert not waited[1]["timed_out"] and URL not in str(waited)
    assert [c[1] for c in s.calls[-3:]] == ["getinfo"] * 3
finally:
    download.time.sleep = original_sleep
schema = json.loads((Path(_env.ROOT) / "schemas/download-wait.schema.json").read_text())
assert not validate(waited[1], schema, schema)

# One command plans, creates once, then polls that exact task. A second call
# reuses the task instead of starting another download.
fetch_schema = json.loads((Path(_env.ROOT) / "schemas/download-fetch.schema.json").read_text())
fresh = Session()
planned = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--dry-run")
assert planned[2] == 0 and planned[1]["add"]["dry_run"] and planned[1]["wait"] is None
assert not any(c[1] == "create" for c in fresh.calls)
assert not validate(planned[1], fetch_schema, fetch_schema)
unconfirmed = run(fresh, "fetch", URL, "--dest", "/" + DEST)
assert unconfirmed[2] == 3 and unconfirmed[1]["wait"] is None
assert not any(c[1] == "create" for c in fresh.calls)
fresh.wait_states = ["finished"]
fetched = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--yes", "--timeout", "0")
assert fetched[2] == 0 and fetched[1]["add"]["task_id"] == "dbid_1"
assert fetched[1]["wait"]["success"] and fetched[1]["wait"]["polls"] == 1
assert [c[1] for c in fresh.calls].count("create") == 1 and URL not in str(fetched)
assert not validate(fetched[1], fetch_schema, fetch_schema)
fresh.wait_states = ["finished"]
reused = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--yes", "--timeout", "0")
assert reused[2] == 0 and reused[1]["add"]["existing_task"] == "dbid_1"
assert [c[1] for c in fresh.calls].count("create") == 1
assert not validate(reused[1], fetch_schema, fetch_schema)

# An optional expected hash reads the explicit File Station file as a stream;
# no local copy is made and the task's source/destination must still match.
PAYLOAD = b"one reusable public package\n"
SHA = hashlib.sha256(PAYLOAD).hexdigest()
FILE = "/Download/reuse/tool.tar.gz"


class Stream:
    def __init__(self, content=PAYLOAD, error=None):
        self.content, self.error, self.paths = content, error, []

    def download_to(self, path, local_path, on_chunk=None, timeout=600):
        self.paths.append((path, local_path))
        if self.error:
            raise NasError(self.error)
        for chunk in (self.content[:7], self.content[7:]):
            on_chunk(chunk)
        return len(self.content)


fresh.backend = Stream()
fresh.wait_states = ["finished"]
verified = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--file", FILE,
               "--sha256", SHA, "--yes", "--timeout", "0")
assert verified[2] == 0 and verified[1]["verify"] == {"path": FILE, "expected_sha256": SHA,
                                                       "actual_sha256": SHA, "bytes": len(PAYLOAD), "match": True}
assert fresh.backend.paths == [(FILE, None)] and not validate(verified[1], fetch_schema, fetch_schema)
fresh.backend = Stream(b"wrong content")
fresh.wait_states = ["finished"]
mismatch = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--file", FILE,
               "--sha256", SHA, "--yes", "--timeout", "0")
assert mismatch[2] == 1 and not mismatch[1]["verify"]["match"]
assert not validate(mismatch[1], fetch_schema, fetch_schema)
fresh.backend = Stream(error="file not found")
fresh.wait_states = ["finished"]
missing_file = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--file", FILE,
                   "--sha256", SHA, "--yes", "--timeout", "0")
assert missing_file[2] == 1 and missing_file[1]["verify"]["error"] == "file not found"
assert not validate(missing_file[1], fetch_schema, fetch_schema)
fresh.backend = Stream()
fresh.wait_states = ["finished"]
normal_call = fresh.call
def changed_destination(api, method, params=None, version=None, timeout=None):
    result = copy.deepcopy(normal_call(api, method, params, version, timeout))
    if method == "getinfo":
        result["data"]["tasks"][0]["additional"]["detail"]["destination"] = "Other"
    return result
fresh.call = changed_destination
moved = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--file", FILE,
            "--sha256", SHA, "--yes", "--timeout", "0")
assert moved[2] == 1 and moved[1]["verify"] is None and not fresh.backend.paths
fresh.call = normal_call

planned_hash = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--file", FILE,
                   "--sha256", SHA, "--dry-run")
assert planned_hash[2] == 0 and planned_hash[1]["verify"] is None
assert any("SHA-256" in line for line in planned_hash[0])
assert not fresh.backend.paths and not validate(planned_hash[1], fetch_schema, fetch_schema)
fresh.wait_states = ["error"]
fetch_failed = run(fresh, "fetch", URL, "--dest", "/" + DEST, "--yes", "--timeout", "0")
assert fetch_failed[2] == 1 and fetch_failed[1]["wait"]["task"]["status"] == "error"
assert [c[1] for c in fresh.calls].count("create") == 1
assert not validate(fetch_failed[1], fetch_schema, fetch_schema)

s.wait_states = ["error"]
failed = run(s, "wait", "dbid_1", "--timeout", "60")
assert failed[2] == 1 and not failed[1]["success"] and not failed[1]["timed_out"]
s.wait_states = ["waiting"]
timed_out = run(s, "wait", "dbid_1", "--timeout", "0")
assert timed_out[2] == 1 and timed_out[1]["timed_out"] and timed_out[1]["polls"] == 1
try:
    run(Session(), "wait", "dbid_1", "--timeout", "0")
except NasError as e:
    assert "did not return" in str(e)
else:
    raise AssertionError("missing task must fail")
for argv in (("wait",), ("wait", "dbid_1", "--timeout", "-1"),
             ("wait", "dbid_1", "--dest", "/Download"), ("wait", "dbid_1", "--dry-run"),
             ("list", "--timeout", "1"), ("add", URL, "--dest", "/Download", "--timeout", "1"),
             ("fetch", URL, "--dest", "/Download", "--timeout", "-1"),
             ("fetch", URL, "--dest", "/Download", "--sha256", SHA),
             ("fetch", URL, "--dest", "/Download", "--file", FILE),
             ("fetch", URL, "--dest", "/Download", "--file", FILE, "--sha256", "bad"),
             ("fetch", URL, "--dest", "/Download", "--file", "/other/file", "--sha256", SHA),
             ("add", URL, "--dest", "/Download", "--sha256", SHA),
             ("wait", "dbid_1", "--file", FILE),
             ("list", "--sha256", SHA)):
    rejects(*argv)
for bad in ("file:///tmp/x", "https://u:p@example.org/a", "https://example.org/a?token=secret",
            "https://example.org/a#part", "https://example.org/a,b", "https://example.org/a\nInjected",
            "http://127.0.0.1/private", "http://nas.local/file"):
    rejects("add", bad, "--dest", "/Download/reuse")
for bad in ("/", "/Download/../private", "/Download//bad", "/Download/\nsecret"):
    rejects("add", URL, "--dest", bad)

missing = Session()
missing.registered = False
try:
    run(missing, "list")
except NasError as e:
    assert "not registered" in str(e)
else:
    raise AssertionError("missing package must fail")

class LostRead(Session):
    def call(self, api, method, params=None, version=None, timeout=None):
        result = super().call(api, method, params, version, timeout)
        if method == "create":
            self.read_fail = True
        return result

lost = run(LostRead(), "add", URL, "--dest", "/Download/reuse", "--yes")
assert lost[2] == 1 and lost[1]["applied"] and "verify_error" in lost[1]
lost_fetch = run(LostRead(), "fetch", URL, "--dest", "/Download/reuse", "--yes")
assert lost_fetch[2] == 1 and lost_fetch[1]["add"]["applied"]
assert lost_fetch[1]["wait"] is None
assert not validate(lost_fetch[1], fetch_schema, fetch_schema)

m = Session()
tools = {t["name"]: t for t in mcp.tool_list()}
assert tools["download_list"]["annotations"] == mcp.READ
assert tools["download_add"]["annotations"] == mcp.WRITE
server = mcp.Server(lambda: m)
args = {"url": URL, "dest": "/Download/reuse"}
body = server.call_tool("download_add", args)
assert json.loads(body["content"][0]["text"])["dry_run"] and not m.tasks
body = server.call_tool("download_add", dict(args, confirm=True))
assert json.loads(body["content"][0]["text"])["applied"] and len(m.tasks) == 1
body = server.call_tool("download_list", {})
assert URL not in str(body)

print("download checks ok")
