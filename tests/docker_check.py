"""Offline checks of `nas docker`: compose bind-mount parsing and planning, ps/images/projects/project get (no
container Env in any output), project create (folder pre-creation through File Station, --no-acl through a root
task, refusals), build/start/stop text streams (`Exit Code: N`), delete (refusals, containers left behind), logs.
The DSM side is fakenas.DockerSession."""
import json
import os
import sys
import tempfile

import _env

from nas import cli, docker, selfmon
from nas.errors import InputRequired, NasError
from fakenas import GITLAB_ID, DockerSession as Docker

selfmon.time.sleep = lambda s: None
_env.use_config({})
ROOT = tempfile.mkdtemp(dir=_env.TMP)

# --- compose parsing ------------------------------------------------------------------------------------------
COMPOSE = """# nas CLI live test
services:
  sleeper:
    image: busybox:1.36   # tiny
    volumes:
      - ./data:/data
      - "./conf/sub:/conf:ro"
      - type: bind
        source: ./long
        target: /long
      - type: volume
        source: cache
        target: /cache
      - cache2:/cache2
      - /volume1/docker/app/abs:/abs
      - /volume1/elsewhere:/x
      - ./nginx.conf:/etc/nginx/nginx.conf:ro
      - ${DATA_DIR}/x:/y
      - ~/z:/z
      - ../app/up:/up
  web:
    image: nginx
    volumes: ["./html:/usr/share/nginx/html", './logs:/var/log/nginx']
    environment:
      - SECRET=x:y
volumes:
  cache:
  cache2:
"""
srcs = docker.bind_sources(COMPOSE)
assert srcs == ["./data", "./conf/sub", "./long", "cache2", "/volume1/docker/app/abs", "/volume1/elsewhere",
                "./nginx.conf", "${DATA_DIR}/x", "~/z", "../app/up", "./html", "./logs"], srcs
want, skipped = docker.plan_binds(srcs, "/volume1/docker/app", "/docker/app")
assert want == [("/docker/app/data", "/volume1/docker/app/data"), ("/docker/app/conf/sub", "/volume1/docker/app/conf/sub"),
                ("/docker/app/long", "/volume1/docker/app/long"), ("/docker/app/abs", "/volume1/docker/app/abs"),
                ("/docker/app/up", "/volume1/docker/app/up"), ("/docker/app/html", "/volume1/docker/app/html"),
                ("/docker/app/logs", "/volume1/docker/app/logs")], want
assert dict(skipped) == {"/volume1/elsewhere": "outside the project folder /volume1/docker/app",
                         "./nginx.conf": "looks like a file (create it yourself)",
                         "${DATA_DIR}/x": "uses a variable", "~/z": "home-relative path"}, skipped
assert docker.plan_binds(["../../etc"], "/volume1/docker/app", "/docker/app")[1][0][1].startswith("outside")

def run(s, *argv):
    return docker.docker(s, cli.parse_args(["docker", *argv]))


def raises(exc, fn, *a, want=""):
    try:
        fn(*a)
    except exc as e:
        assert want in str(e), (want, str(e))
        return e
    raise AssertionError(f"{fn.__name__}{a} did not raise {exc.__name__}")


s = Docker(os.path.join(ROOT, "nas"))
lines, data = run(s, "ps")
row = data["containers"][0]
assert row == {"name": "gitlab", "id": "238e5e663f60", "image": "gitlab/gitlab-ce:19.6.3-ce.0", "state": "running",
               "status": "Up 31 minutes (healthy)", "health": "healthy", "started_at": "2026-12-12T02:55:57Z",
               "project": "gitlab", "ports": ["2224->22/tcp", "127.0.0.1:8929->8929/tcp"], "cpu_pct": 9.4,
               "mem_mb": 2490, "mem_pct": 66.1}, row
assert "2224->22/tcp, 127.0.0.1:8929->8929/tcp" in lines[1] and "SECRET" not in json.dumps(data) + "\n".join(lines)
assert docker._ports({"NetworkMode": "host", "PortBindings": {}}) == ["host network"]
lines, data = run(s, "images")
assert data["images"][0]["size_mb"] == 3530 and "gitlab/gitlab-ce:19.6.3-ce.0" in lines[1], (lines, data)
lines, data = run(s, "projects")
assert data["projects"][0]["id"] == GITLAB_ID and data["projects"][0]["containers"] == 1, data
lines, data = run(s, "project", "get", "gitlab")
assert data["containers"] == [{"name": "gitlab", "state": "running", "image": "gitlab/gitlab-ce"}], data
assert data["content"].startswith("services:") and "SECRET" not in json.dumps(data) + "\n".join(lines)
assert run(s, "project", "get", GITLAB_ID)[1]["name"] == "gitlab"
raises(NasError, run, s, "project", "get", "gitla", want="no project with id or name 'gitla'")  # exact names only
raises(NasError, run, s, "project", "frobnicate", "gitlab", want="usage: nas docker project")
raises(NasError, run, s, "logs", want="usage: nas docker logs")

# logs: oldest first, control characters escaped
lines, data = run(s, "logs", "gitlab", "--lines", "3")
assert [r["text"] for r in data["logs"]] == ["line 3\x1b[31m", "line 4\x1b[31m", "line 5\x1b[31m"], data
assert lines[0].endswith("line 3\\x1b[31m") and "\x1b" not in "\n".join(lines), lines

# create: the share path and the bind-mount folders through File Station
compose = os.path.join(ROOT, "compose.yaml")
with open(compose, "w") as f:
    f.write(COMPOSE.replace("/volume1/docker/app", s.real("/docker/app")))
lines, data, rc = run(s, "project", "create", "app", "--share-path", "/docker/app", "--compose", compose)
assert rc == 0 and data["refused"] == [] and data["created_share_path"] and data["created_dirs"] == ["/docker/app/data", "/docker/app/conf/sub",
                                                               "/docker/app/long", "/docker/app/abs", "/docker/app/up",
                                                               "/docker/app/html", "/docker/app/logs"], data
assert all(os.path.isdir(s.real(d)) for d in data["created_dirs"]) and not data["no_acl"]
assert data["id"] in s.projects and "Next: nas docker project build app" in lines[-1] and "--no-acl" in lines[-1]
assert any(l.startswith("not created: ./nginx.conf: looks like a file") for l in lines), lines
assert not s.tasks and not s.ran, "no root task without --no-acl"
raises(NasError, run, s, "project", "create", "app", "--share-path", "/docker/app2", "--compose", compose,
       want="a project named 'app' exists")
raises(NasError, run, s, "project", "create", "x", "--compose", compose, want="usage: nas docker project create")
# a folder holding another compose file is only replaced with --force
os.makedirs(s.real("/docker/other"))
with open(s.real("/docker/other/compose.yaml"), "w") as f:
    f.write("services: {}\n")
raises(NasError, run, s, "project", "create", "other", "--share-path", "/docker/other", "--compose", compose,
       want="already has a compose file")

# --no-acl: missing folders made by a root task (walked without following links, ACL removed, mode 755); existing
# ones left exactly as they are; it needs a staging folder for the root script's result
compose2 = os.path.join(ROOT, "compose2.yaml")
with open(compose2, "w") as f:
    f.write("services:\n  db:\n    image: postgres\n    volumes:\n      - ./pg:/var/lib/postgresql/data\n"
            "      - ./data:/x\n")
os.makedirs(s.real("/docker/db/data"))
os.chmod(s.real("/docker/db/data"), 0o750)
raises(NasError, run, s, "project", "create", "db", "--share-path", "/docker/db", "--compose", compose2, "--no-acl",
       want="--stage-dir")
lines, data, rc = run(s, "project", "create", "db", "--share-path", "/docker/db", "--compose", compose2, "--no-acl",
                      "--stage-dir", "/docker/.stage")
assert data["created_dirs"] == ["/docker/db/pg"] and data["existing_dirs"] == ["/docker/db/data"] and data["no_acl"]
assert rc == 0 and len(s.ran) == 1 and s.tasks == {} and os.listdir(s.real("/docker/.stage")) == [], s.ran
assert oct(os.stat(s.real("/docker/db/pg")).st_mode & 0o777) == "0o755"
assert oct(os.stat(s.real("/docker/db/data")).st_mode & 0o777) == "0o750", "existing folders are not touched"
assert "/docker/db/pg" not in s.ran[0], "the folder list is inside the compressed program, not on a command line"

# build / start / stop: the text stream, its last line `Exit Code: N`, the tail
pid = data["id"]
s.streams[("build_stream", pid)] = " db Pulling \n Container db  Started\nExit Code: 0\n"
s.projects[pid]["status"] = "RUNNING"
lines, data, rc = run(s, "project", "build", "db")
assert rc == 0 and data["exit_code"] == 0 and data["status"] == "RUNNING" and data["action"] == "build", data
assert lines[-1] == "project db: build ok; status RUNNING" and lines[-2] == "Exit Code: 0", lines
s.streams[("start_stream", pid)] = ("Error response from daemon: Bind mount failed: '/volume1/docker/db/x.conf' "
                                    "does not exist\r\nExit Code: 1\r\n")
lines, data, rc = run(s, "project", "start", pid, "--lines", "1")
assert rc == 1 and data["exit_code"] == 1 and data["tail"] == ["Exit Code: 1"] and "failed (exit 1)" in lines[-1]
s.streams[("stop_stream", pid)] = "no exit line here\n"
assert run(s, "project", "stop", "db")[2] == 1
raises(NasError, run, s, "project", "stop", GITLAB_ID[:8], want="no project with id or name")
del s.streams[("stop_stream", pid)]
raises(NasError, run, s, "project", "stop", "db", want="code 2101")

# delete: refused while running and without --yes; containers a failed build left are removed
raises(NasError, run, s, "project", "delete", "db", want="is running: nas docker project stop db first")
s.projects[pid]["status"] = "STOPPED"
raises(InputRequired, run, s, "project", "delete", "db", want="add --yes")
s.containers.append({"name": "db", "id": "abc", "image": "postgres", "status": "created",
                     "Labels": {"com.docker.compose.project": "db"}, "State": {"Status": "created"}})
lines, data = docker.docker(s, cli.parse_args(["--yes", "docker", "project", "delete", "db"]))
assert data["deleted"] and data["removed_containers"] == ["db"] and pid not in s.projects, data
assert [c["name"] for c in s.containers] == ["gitlab"] and "removed containers it left behind: db" in lines
assert GITLAB_ID in s.projects
# project update: the plan is a diff (secret-looking lines left out), --yes replaces the compose file, read back
s = Docker(os.path.join(ROOT, "nas-update"))
new = os.path.join(ROOT, "compose-new.yaml")
with open(new, "w") as f:
    f.write("services:\n  gitlab:\n    image: gitlab/gitlab-ce:19.7\n    environment:\n      - GITLAB_ROOT_PASSWORD=hunter2\n")
from nas.errors import set_no_input  # noqa: E402
set_no_input(True)
lines, data, rc = run(s, "project", "update", "gitlab", "--compose", new)
assert rc == 3 and not data["applied"] and data["changed"] and "image: gitlab/gitlab-ce\n" in s.projects[GITLAB_ID]["content"]
assert "+    image: gitlab/gitlab-ce:19.7" in lines and "hunter2" not in "\n".join(lines), lines
assert data["redacted_lines"] and any("look like secrets" in l for l in lines), lines
assert not any(m == "update" for _, m, _ in s.sent)
lines, data, rc = run(s, "project", "update", GITLAB_ID, "--compose", new, "--dry-run", "--yes")
assert rc == 0 and data["dry_run"] and not any(m == "update" for _, m, _ in s.sent)
lines, data, rc = run(s, "project", "update", "gitlab", "--compose", new, "--yes")
assert rc == 0 and data["applied"] and s.projects[GITLAB_ID]["content"] == open(new).read(), (lines, data)
assert [p for a, m, p in s.sent if m == "update"] == [{"id": GITLAB_ID, "content": open(new).read()}]
assert "Next: nas docker project build gitlab" in lines[-1], lines
lines, data, rc = run(s, "project", "update", "gitlab", "--compose", new)
assert rc == 0 and not data["changed"] and "nothing to do" in lines[0]
raises(NasError, run, s, "project", "update", "gitlab", want="usage: nas docker project update")
# a local file that is not a compose file is refused before anything is read or sent, its content not echoed
for body in ("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAsecretbody\n-----END OPENSSH PRIVATE KEY-----\n",
             "hunter2\n", "  services:\n    x: 1\n", "services: " + "x" * (docker.COMPOSE_MAX + 1)):
    bad = os.path.join(ROOT, "not-compose")
    with open(bad, "w") as f:
        f.write(body)
    n = len(s.sent)
    e = raises(NasError, run, s, "project", "update", "gitlab", "--compose", bad, want="not a compose file")
    assert "secretbody" not in str(e) and "hunter2" not in str(e) and len(s.sent) == n, (e, s.sent[n:])
with open(bad, "wb") as f:
    f.write(b"\xff\xfe services:\n")
raises(NasError, run, s, "project", "update", "gitlab", "--compose", bad, want="not a UTF-8 text file")
# a UTF-8 BOM is fine, and so is a JSON compose file (a top-level object with "services")
for body, want in (("\ufeffservices:\n  gitlab:\n    image: gitlab/gitlab-ce:19.9\n", "services:"),
                   (json.dumps({"services": {"gitlab": {"image": "gitlab/gitlab-ce:19.9"}}}, indent=2), '"services"')):
    with open(bad, "w", encoding="utf-8") as f:
        f.write(body)
    lines, data, rc = run(s, "project", "update", "gitlab", "--compose", bad, "--dry-run")
    assert rc == 0 and data["changed"] and data["dry_run"], (lines, data)
    assert not any("\ufeff" in l for l in data["diff"]) and any(want in l for l in data["diff"]), data["diff"]
with open(bad, "w") as f:
    f.write(json.dumps({"x": {"services": {}}}))
raises(NasError, run, s, "project", "update", "gitlab", "--compose", bad, want="not a compose file")
# --summary (what nas mcp passes): counts and image: lines, no diff lines
with open(new, "w") as f:
    f.write("services:\n  gitlab:\n    image: gitlab/gitlab-ce:19.8 # pinned\n    environment:\n      - TOKEN=abc123\n")
lines, data, rc = run(s, "project", "update", "gitlab", "--compose", new, "--summary", "--dry-run")
assert rc == 0 and "diff" not in data and data["image_lines"] == ["-    image: gitlab/gitlab-ce:19.7",
                                                                  "+    image: gitlab/gitlab-ce:19.8 # pinned"], data
assert "abc123" not in "\n".join(lines) + json.dumps(data) and "TOKEN" not in "\n".join(lines), lines
assert any(l.startswith("1 hunk(s), +") for l in lines), lines
raises(NasError, run, s, "project", "get", "gitlab", "--summary", want="--summary goes with nas docker project update")
raises(NasError, run, s, "project", "build", "gitlab", "--dry-run", want="--dry-run goes with nas docker project update")
print(f"docker checks ok (python {sys.version.split()[0]})")
