"""Offline Download Station contract: plan, create, dedupe, read-back and MCP confirmation."""

import json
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
