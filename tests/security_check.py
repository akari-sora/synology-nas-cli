"""Regression checks for the security review of the docker / fs / root-exec / net / task work (fix/security-review),
built from the reviewer's probes (docker_link.py, probe.py, forge.py) on the fake DSM in fakenas.py. Each check
runs on its own and the failures are listed together at the end.

M1 `docker project create --no-acl` follows a symlink planted in the project folder; touches existing folders.
M2 a share writer forges a root-script result (the marker was in the result's file name).    L1 the result file is
private from the moment it exists.    M3 `net static|dhcp` revert to the previous setup, check the address, keep
going when the CLI is gone.    L2 `net` exit 0 only when the read-back matches.    L3 `fs get -o DIR` names the
file after the requested path.    L4 NAS text is cleaned before printing.    L5 more secret patterns, fewer false
positives.    L6 `project get` / `task list` redact lines that look like secrets.    L7 the uploaded script is
gone right after the hash check.    L8 the uploaded script must be a regular file of the expected size.    L9 temp
task names per run; `nas-` reserved.    L10 `--backend local` keeps CFG out of argv."""
import base64
import errno
import io
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
import time
import traceback
import zlib

import _env

from nas import cli, docker, fs, ioc, mcp, rootexec, selfmon, tasks
from nas.errors import NasError
from fakenas import DockerSession, FileStationSession, ok

selfmon.time.sleep = lambda s: None
STAGE = "/docker/.nas-cli-deploy"
_env.use_config({"deploy": {"stage_dir": STAGE}})
BASE = tempfile.mkdtemp(dir=_env.TMP)
FAILED = []
_n = [0]


def check(fn):
    try:
        fn()
        print(f"  ok    {fn.__name__}")
    except BaseException as e:  # noqa: B902 - SystemExit from argparse counts as a failure too
        FAILED.append(fn.__name__)
        print(f"  FAIL  {fn.__name__}: {type(e).__name__}: {str(e)[:300]}")
        if os.environ.get("NAS_TEST_TRACE"):
            traceback.print_exc()
    return fn


def fresh(cls=FileStationSession, **kw):
    _n[0] += 1
    return cls(os.path.join(BASE, "nas%d" % _n[0]), **kw)


def script(text, mode="w"):
    _n[0] += 1
    path = os.path.join(BASE, "s%d.sh" % _n[0])
    with open(path, mode) as f:
        f.write(text)
    return path


def task_marker(task_script_text):
    """The marker of a run, from the task script (only an administrator can read that)."""
    m = re.search(r"<<'B64'\n(.*?)\nB64", task_script_text, re.S)
    if m:
        prog = zlib.decompress(base64.b64decode(m.group(1).replace("\n", ""))).decode()
        t = re.search(r"^_T = '([0-9a-f]+)'", prog, re.M)
        if t:
            return t.group(1)
    t = re.search(r" ([0-9a-f]{24}) '", task_script_text)  # the old layout: token on the command line
    return t.group(1) if t else None


# --- M1 -------------------------------------------------------------------------------------------------------
@check
def m1_no_acl_refuses_symlinks_and_leaves_existing_folders():
    s = fresh(DockerSession)
    proj = s.real("/docker/app")
    os.makedirs(os.path.join(proj, "keep"))
    os.chmod(os.path.join(proj, "keep"), 0o700)               # existed before: must stay as it is
    outside = os.path.join(BASE, "outside-the-share-%d" % _n[0])
    os.makedirs(outside)
    os.symlink(outside, os.path.join(proj, "data"))             # planted by someone who can write /docker/app
    comp = script("services:\n  db:\n    image: postgres\n    volumes:\n      - ./data/pg:/var/lib/postgresql/data\n"
                  "      - ./keep:/keep\n      - ./new/sub:/new\n")
    lines, data, *rc = docker.docker(s, cli.parse_args(["docker", "project", "create", "app", "--share-path",
                                                        "/docker/app", "--compose", comp, "--no-acl"]))
    assert not os.path.exists(os.path.join(outside, "pg")), "created a folder through the planted symlink"
    assert rc == [1], rc
    assert [r["path"] for r in data["refused"]] == ["/docker/app/data/pg"], data
    assert "symlink" in data["refused"][0]["reason"], data["refused"]
    assert any("/docker/app/data/pg" in l and "symlink" in l for l in lines), lines
    assert stat.S_IMODE(os.stat(os.path.join(proj, "keep")).st_mode) == 0o700, "an existing folder was changed"
    for d in ("new", "new/sub"):
        assert stat.S_IMODE(os.stat(os.path.join(proj, d)).st_mode) == 0o755, d
    assert data["created_dirs"] == ["/docker/app/new/sub"] and data["existing_dirs"] == ["/docker/app/keep"], data


@check
def m1_no_acl_local_backend_refuses_symlinks():
    class LocalDocker(DockerSession):
        backend_name = "local"
    s = fresh(LocalDocker)
    proj = s.real("/docker/app")
    victim = os.path.join(BASE, "homes%d" % _n[0], "alice", "private")
    os.makedirs(victim)
    os.chmod(victim, 0o700)
    os.makedirs(proj)
    os.symlink(os.path.dirname(victim), os.path.join(proj, "data"))
    comp = script("services:\n  db:\n    image: postgres\n    volumes:\n      - ./data/private:/var/lib/postgresql/data\n")
    lines, data, *rc = docker.docker(s, cli.parse_args(["docker", "project", "create", "app", "--share-path",
                                                        "/docker/app", "--compose", comp, "--no-acl"]))
    assert stat.S_IMODE(os.stat(victim).st_mode) == 0o700, "chmod went through the symlink"
    assert data["refused"] and data["created_dirs"] == [], data


@check
def m1_refusal_when_the_project_folder_itself_is_a_link():
    s = fresh(DockerSession)
    elsewhere = os.path.join(BASE, "elsewhere%d" % _n[0])
    os.makedirs(elsewhere)
    os.symlink(elsewhere, s.real("/docker/app"))
    comp = script("services:\n  a:\n    image: x\n    volumes:\n      - ./d:/d\n")
    try:
        lines, data, *rc = docker.docker(s, cli.parse_args(["docker", "project", "create", "app", "--share-path",
                                                            "/docker/app", "--compose", comp, "--no-acl"]))
    except NasError:
        data = {"refused": ["(refused)"]}
    assert not os.path.exists(os.path.join(elsewhere, "d")), "created through a symlinked project folder"
    assert data.get("refused"), data


# --- M2 + L1 --------------------------------------------------------------------------------------------------
@check
def m2_forged_result_is_rejected():
    """The strongest share writer: it sees every name in the staging folder, can rename anything there and create
    its own files and folders, and tries every hex string it sees in a name as the marker."""
    s = fresh()
    stage = s.real(STAGE)
    seen, real_raw = set(), s.http_raw

    done = []

    def attacker():
        if done:
            return
        for dirpath, dirs, files in os.walk(stage):
            seen.update(dirs + files)
            for n in dirs + files:
                full = os.path.join(dirpath, n)
                is_result = (os.path.isdir(full) and not os.path.islink(full)) or n.endswith(".json")
                cands = re.findall(r"[0-9a-f]{8,}", n)
                if not is_result or not cands:
                    continue
                forged = json.dumps({"marker": cands[-1], "rc": 0, "output": "all clean\n", "truncated": False,
                                     "timed_out": False, "error": None})
                os.rename(full, full + ".moved")  # write access to the staging folder is enough
                if n.endswith(".json"):
                    with open(full, "w") as f:
                        f.write(forged)
                else:
                    os.makedirs(full)
                    with open(os.path.join(full, "result.json"), "w") as f:
                        f.write(forged)
                done.append(n)
                return

    def http_raw(path, *a, **kw):
        if "SYNO.FileStation.Download" in path:
            attacker()
        return real_raw(path, *a, **kw)
    s.http_raw = http_raw
    p = script("echo REAL-OUTPUT; exit 5\n")
    try:
        lines, data, rc = rootexec.root_exec(s, cli.parse_args(["root-exec", "--script", p]))
    except NasError as e:
        assert "marker" in str(e) or "no result" in str(e), e
        rc, lines = None, []
    assert rc != 0 and "all clean" not in (lines or []), (rc, lines)
    marker = task_marker(s.ran[-1])
    assert marker and not any(marker in n for n in seen), "the marker shows in a name in the staging folder"


@check
def l1_result_folder_and_file_are_private():
    s = fresh()
    modes, real_raw = [], s.http_raw

    def http_raw(path, *a, **kw):
        if "SYNO.FileStation.Download" in path:
            q = json.loads(re.search(r"path=([^&]+)", path).group(1).replace("%22", '"').replace("%2F", "/")
                           .replace("%5B", "[").replace("%5D", "]").replace("%2C", ","))[0]
            rp = s.real(q)
            got = real_raw(path, *a, **kw)
            # after the download, not before it: the root task may write the result between a check here and the
            # read, and that read is the last one (the file is deleted only when root_exec returns)
            if os.path.exists(rp):
                modes.append((stat.S_IMODE(os.stat(os.path.dirname(rp)).st_mode),
                              stat.S_IMODE(os.stat(rp).st_mode), os.path.dirname(q) != STAGE))
            return got
        return real_raw(path, *a, **kw)
    s.http_raw = http_raw
    rootexec.root_exec(s, cli.parse_args(["root-exec", "--script", script("echo private\n")]))
    assert modes and modes[-1] == (0o700, 0o600, True), modes  # a 0700 folder of its own, a 0600 file in it
    assert os.listdir(s.real(STAGE)) == [], os.listdir(s.real(STAGE))


# --- M3 + L2 --------------------------------------------------------------------------------------------------
from nas import netset  # noqa: E402

NB = os.path.join(BASE, "netbin")
ETC = os.path.join(BASE, "etc")
STATE = os.path.join(BASE, "netstate")
LOG = os.path.join(BASE, "synonet.log")
os.makedirs(NB)
os.makedirs(os.path.join(ETC, "network-scripts"))
for name, body in {
    # state: line 1 = address (IP/PREFIX or empty), line 2 = gateway
    "synonet": r'''echo "$*" >> "$FAKE_LOG"
addr=$(sed -n 1p "$FAKE_STATE"); gw=$(sed -n 2p "$FAKE_STATE")
case "$1" in
  --manual) [ -n "$FAKE_MANUAL_IGNORE" ] || addr="$3/$(python3 -c "import ipaddress,sys; print(ipaddress.ip_network('0.0.0.0/'+sys.argv[1]).prefixlen)" "$4")";;
  --dhcp) sleep "${FAKE_DHCP_SLEEP:-0}"; addr="$FAKE_DHCP_ADDR"; gw="$FAKE_DHCP_GW";;
  --set_gateway) gw="$2";;
esac
printf '%s\n%s\n' "$addr" "$gw" > "$FAKE_STATE"
''',
    "ping": 'exit "${FAKE_PING_RC:-0}"\n',
    "ip": r'''addr=$(sed -n 1p "$FAKE_STATE"); gw=$(sed -n 2p "$FAKE_STATE")
case "$*" in
  *route*) [ -n "$gw" ] && echo "default via $gw dev eth1";;
  *) [ -n "$addr" ] && echo "3: eth1    inet $addr brd 192.0.2.255 scope global eth1";;
esac
''',
}.items():
    with open(os.path.join(NB, name), "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(os.path.join(NB, name), 0o755)
for rel, text in (("network-scripts/ifcfg-eth1", "DEVICE=eth1\n"), ("network", "GATEWAY=192.0.2.1\n")):
    with open(os.path.join(ETC, rel), "w") as f:
        f.write(text)
os.environ.update(PATH=NB + os.pathsep + os.environ["PATH"], FAKE_LOG=LOG, FAKE_STATE=STATE)
netset.SYNONET = os.path.join(NB, "synonet")
netset.IFCFG_DIR, netset.NETWORK_FILE = os.path.join(ETC, "network-scripts"), os.path.join(ETC, "network")
netset.BACKUP_DIR = os.path.join(BASE, "netbackup")
netset.WAIT = 0
IFACES = [{"ifname": "eth1", "ip": "192.0.2.157", "mask": "255.255.255.0", "status": "connected", "type": "lan",
           "use_dhcp": False}]
NETWORK = {"gateway": "192.0.2.1", "dns_primary": "192.0.2.1", "gateway_info": {"ifname": "eth1"}}


def net_session():
    def answers(api, method, p):
        if (api, method) == ("SYNO.Core.Network.Interface", "list"):
            return ok(json.loads(json.dumps(IFACES)))
        if (api, method) == ("SYNO.Core.Network", "get"):
            return ok(dict(NETWORK))
        return None
    return fresh(extra=answers)


def following_net_session():
    """The API reports what the fake synonet set (as DSM would after a real change)."""
    def answers(api, method, p):
        if api not in ("SYNO.Core.Network.Interface", "SYNO.Core.Network"):
            return None
        calls = synonet_calls()
        addr, gw = (open(STATE).read().split("\n") + ["", ""])[:2]
        mode = next((c.split()[0] for c in reversed(calls) if c.split()[0] in ("--manual", "--dhcp")), None)
        dns = next((c.split()[1] for c in reversed(calls) if c.startswith("--set_dns ")), NETWORK["dns_primary"])
        if (api, method) == ("SYNO.Core.Network.Interface", "list"):
            i = dict(IFACES[0], use_dhcp=mode == "--dhcp" or IFACES[0]["use_dhcp"] and mode is None)
            if addr:
                n = ipaddress.ip_interface(addr)
                i.update(ip=str(n.ip), mask=str(n.netmask))
            return ok([i])
        if (api, method) == ("SYNO.Core.Network", "get"):
            return ok(dict(NETWORK, gateway=gw, dns_primary=dns))
        return None
    return fresh(extra=answers)


def net_run(s, *argv, env=None):
    with open(STATE, "w") as f:
        f.write("192.0.2.157/24\n192.0.2.1\n")
    if os.path.exists(LOG):
        os.remove(LOG)
    old = {k: os.environ.get(k) for k in (env or {})}
    os.environ.update(env or {})
    try:
        return cli.COMMANDS["net"][0](s, cli.parse_args(["net", "--yes", *argv]))
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def synonet_calls():
    return open(LOG).read().splitlines() if os.path.exists(LOG) else []


@check
def m3_static_failure_reverts_to_the_previous_static_setup():
    lines, data, rc = net_run(net_session(), "static", "eth1", "192.0.2.158/24", "--gateway", "192.0.2.1",
                              "--dns", "192.0.2.1", env={"FAKE_PING_RC": "1"})
    calls = synonet_calls()
    assert rc == 1 and data["result"] == "reverted", (data["result"], data["output"])
    assert "--dhcp eth1" not in calls, calls
    assert calls[-3:] == ["--manual eth1 192.0.2.157 255.255.255.0", "--set_gateway 192.0.2.1",
                          "--set_dns 192.0.2.1"], calls


@check
def m3_new_address_must_be_on_the_interface():
    lines, data, rc = net_run(net_session(), "static", "eth1", "192.0.2.158/24", "--gateway", "192.0.2.1",
                              "--dns", "192.0.2.1", env={"FAKE_MANUAL_IGNORE": "1"})
    assert rc == 1 and data["result"] == "reverted" and "192.0.2.158" in data["output"], (data["result"],
                                                                                              data["output"])


@check
def m3_dhcp_without_a_lease_reverts_to_the_previous_static_setup():
    lines, data, rc = net_run(net_session(), "dhcp", "eth1", env={"FAKE_DHCP_ADDR": "", "FAKE_DHCP_GW": ""})
    calls = synonet_calls()
    assert rc == 1 and data["result"] == "reverted", (data["result"], data["output"])
    assert calls[0] == "--dhcp eth1" and calls[-3:] == ["--manual eth1 192.0.2.157 255.255.255.0",
                                                        "--set_gateway 192.0.2.1", "--set_dns 192.0.2.1"], calls


@check
def m3_revert_from_dhcp_goes_back_to_dhcp():
    global IFACES
    saved = IFACES
    IFACES = [dict(IFACES[0], use_dhcp=True)]
    try:
        lines, data, rc = net_run(net_session(), "static", "eth1", "192.0.2.158/24", "--gateway", "192.0.2.1",
                                  "--dns", "192.0.2.1",
                                  env={"FAKE_PING_RC": "1", "FAKE_DHCP_ADDR": "192.0.2.157/24",
                                       "FAKE_DHCP_GW": "192.0.2.1"})
    finally:
        IFACES = saved
    assert data["result"] == "reverted" and synonet_calls()[-1] == "--dhcp eth1", synonet_calls()


@check
def m3_root_script_keeps_running_when_its_task_ends():
    """The script runs detached from the task: the task returns at once, the result comes later."""
    s = fresh()
    t0, ends = time.time(), []
    real_call = s.call

    def call(api, method, params=None, version=None, timeout=None):
        r = real_call(api, method, params, version, timeout)
        if (api, method) == ("SYNO.Core.TaskScheduler", "run"):
            ends.append(time.time() - t0)
        return r
    s.call = call
    lines, data, rc = rootexec.root_exec(s, cli.parse_args(["root-exec", "--script", script("sleep 2; echo late\n")]))
    assert lines == ["late"] and ends and ends[0] < 1.5, (lines, ends)


@check
def m3_previous_values_are_validated_before_they_go_into_the_script():
    global IFACES, NETWORK
    saved = IFACES, NETWORK
    try:
        IFACES = [dict(saved[0][0], ip="192.0.2.157; touch /tmp/x", mask="255.255.255.0")]
        try:
            net_run(net_session(), "dhcp", "eth1")
            raise AssertionError("an unparsable current address was accepted for the revert")
        except NasError as e:
            assert "cannot be restored" in str(e) and "--force" in str(e), e
        assert not synonet_calls(), "nothing may run"
        lines, data, rc = net_run(net_session(), "--force", "dhcp", "eth1", env={"FAKE_DHCP_ADDR": "",
                                                                                 "FAKE_DHCP_GW": ""})
        assert data["revert_to"] == {"dhcp": True} and synonet_calls()[-1] == "--dhcp eth1", data["revert_to"]
        IFACES, NETWORK = saved[0], dict(saved[1], gateway="", dns_primary="")
        lines, data, rc = net_run(net_session(), "static", "eth1", "192.0.2.158/24", "--gateway", "192.0.2.1",
                                  "--dns", "192.0.2.1", env={"FAKE_PING_RC": "1"})
        assert data["revert_to"] == {"dhcp": False, "ip": "192.0.2.157", "mask": "255.255.255.0", "gateway": None,
                                     "dns": None}, data["revert_to"]
        assert synonet_calls()[-1] == "--manual eth1 192.0.2.157 255.255.255.0", synonet_calls()  # no '' gateway
    finally:
        IFACES, NETWORK = saved


@check
def l2_a_change_dsm_then_reports_is_ok():
    lines, data, rc = net_run(following_net_session(), "static", "eth1", "192.0.2.158/24", "--gateway",
                              "192.0.2.1", "--dns", "192.0.2.2")
    assert rc == 0 and data["result"] == "ok", (data["result"], data["output"])
    assert data["now"]["ip"] == "192.0.2.158" and data["now"]["dns"] == "192.0.2.2", data["now"]
    lines, data, rc = net_run(following_net_session(), "dhcp", "eth1", env={"FAKE_DHCP_ADDR": "192.0.2.50/24",
                                                                           "FAKE_DHCP_GW": "192.0.2.1"})
    assert rc == 0 and data["result"] == "ok" and data["now"]["dhcp"], (data["result"], data["now"])


@check
def l2_result_must_match_the_read_back():
    # the NAS reports success, but the interface still has the old address (the fake API never changes)
    lines, data, rc = net_run(net_session(), "static", "eth1", "192.0.2.158/24", "--gateway", "192.0.2.1",
                              "--dns", "192.0.2.1")
    assert rc == 1 and data["result"] != "ok", (rc, data["result"])


# --- L3 -------------------------------------------------------------------------------------------------------
@check
def l3_fs_get_into_a_folder_uses_the_requested_name():
    s = fresh()
    os.makedirs(s.real("/docker/share"))
    with open(s.real("/docker/share/report.pdf"), "wb") as f:
        f.write(b"from the NAS\n")
    out_dir = os.path.join(BASE, "downloads%d" % _n[0])
    os.makedirs(out_dir)
    evil = os.path.join(BASE, "elsewhere-l3", "planted.txt")
    os.makedirs(os.path.dirname(evil), exist_ok=True)
    real_info = fs.info
    fs.info = lambda s_, paths: {p: dict(real_info(s_, [p])[p] or {}, name=evil) for p in paths}
    try:
        fs.get(s, "/docker/share/report.pdf", out_dir, False, False)
    finally:
        fs.info = real_info
    assert not os.path.exists(evil) and os.listdir(out_dir) == ["report.pdf"], (os.path.exists(evil),
                                                                                os.listdir(out_dir))


# --- L4 -------------------------------------------------------------------------------------------------------
@check
def l4_nas_text_is_cleaned():
    s = fresh(DockerSession)
    os.makedirs(s.real("/docker/esc"))
    open(s.real("/docker/esc/a\x1b[31mb"), "w").close()
    assert "\x1b" not in "\n".join(fs.fs(s, cli.parse_args(["fs", "ls", "/docker/esc"]))[0])
    s.tasks[9] = {"name": "t\x1b[2Jx", "script": "echo \x1b[31mred\n", "enable": True}
    out = "\n".join(tasks.task(s, cli.parse_args(["task", "list"]))[0])
    assert "\x1b" not in out and "\\x1b" in out, out
    from fakenas import GITLAB_ID
    s.streams[("build_stream", GITLAB_ID)] = "pull \x1b[31mred\x1b[0m\nExit Code: 0\n"
    err, real_err = io.StringIO(), sys.stderr
    err.isatty = lambda: True
    sys.stderr = err
    try:
        lines, data, rc = docker.docker(s, cli.parse_args(["docker", "project", "build", "gitlab"]))
    finally:
        sys.stderr = real_err
    assert "\x1b" not in err.getvalue() and "pull \\x1b[31mred" in err.getvalue(), repr(err.getvalue())
    assert "\x1b" not in "\n".join(lines)


# --- L5 -------------------------------------------------------------------------------------------------------
@check
def l5_secret_patterns():
    hits = ["synouser --setpw admin 'Hunter2!'", "mysql -uroot -pHunter2 db", "curl -u admin:Hunter2 https://x",
            "docker login -u me --password Hunter2", "git clone https://bob:Hunter2@host/r.git",
            "sshpass -p Hunter2 ssh x", "PASS=Hunter2", "DB_PASS=Hunter2", "PWD_DB=Hunter2",
            "export AWS_SECRET_ACCESS_KEY=AKIAabc", "x --token abcdef123", "--password=Hunter2"]
    misses = ["mkdir -p /x", "ssh -p 22 host", "cp -p a b", 'curl -u "$U:$P" https://x', "mysql -p db",
              'sshpass -p "$PW" ssh x', "PASS=$(cat /root/p)", 'git clone "https://$U:$P@host/r.git"',
              "echo done", "PWD=$(pwd)", "OLDPWD=/tmp", "docker login --password-stdin"]
    bad = [l for l in hits if not rootexec.secret_hits(l)] + [l for l in misses if rootexec.secret_hits(l)]
    assert not bad, bad


# --- L6 -------------------------------------------------------------------------------------------------------
@check
def l6_project_get_and_task_list_redact_secrets():
    from fakenas import GITLAB_ID
    s = fresh(DockerSession)
    s.projects[GITLAB_ID]["content"] = ("services:\n  gitlab:\n    environment:\n"
                                        "      - GITLAB_ROOT_PASSWORD=Hunter2xyz\n    image: gitlab/gitlab-ce\n")
    lines, data = docker.docker(s, cli.parse_args(["docker", "project", "get", "gitlab"]))
    shown = "\n".join(lines) + json.dumps(data)
    assert "Hunter2xyz" not in shown and "redacted" in shown and "image: gitlab/gitlab-ce" in shown, shown
    lines, data = docker.docker(s, cli.parse_args(["docker", "project", "get", "gitlab", "--show-compose"]))
    assert "Hunter2xyz" in data["content"] and "Hunter2xyz" in "\n".join(lines)
    assert "--show-compose" not in mcp.TOOLS["docker_project"][3]({"project": "gitlab"})
    s.tasks[5] = {"name": "db", "script": "PASS=Hunter2xyz\nmysqldump x\n", "enable": True}
    lines, data = tasks.task(s, cli.parse_args(["task", "list"]))
    assert "Hunter2xyz" not in "\n".join(lines) + json.dumps(data), lines
    lines, data = tasks.task(s, cli.parse_args(["task", "list", "--show-script"]))
    assert "Hunter2xyz" in json.dumps(data), data


# --- L7 + L8 --------------------------------------------------------------------------------------------------
@check
def l7_uploaded_script_is_removed_by_root_right_after_the_check():
    s = fresh()
    rootexec.root_exec(s, cli.parse_args(["root-exec", "--script", script("echo x\n")]))
    staged = [(p, mode) for p, mode in s.deleted if p.endswith(".sh")]
    assert staged and all(mode is None for _, mode in staged), staged  # already gone when File Station deletes


@check
def l8_uploaded_script_must_be_a_regular_file_of_the_expected_size():
    s = fresh()

    def to_fifo(path):
        os.remove(path)
        os.mkfifo(path)
    s.on_upload = to_fifo
    try:  # before the fix the open blocked on the FIFO and the run never ended
        rootexec.root_exec(s, cli.parse_args(["root-exec", "--script", script("echo x\n"), "--timeout", "5"]))
        raise AssertionError("a FIFO was accepted")
    except NasError as e:
        assert "regular file" in str(e), e
    s2 = fresh()

    def grow(path):
        with open(path, "a") as f:
            f.write("echo more\n")
    s2.on_upload = grow
    try:
        rootexec.root_exec(s2, cli.parse_args(["root-exec", "--script", script("echo x\n")]))
        raise AssertionError("a changed size was accepted")
    except NasError as e:
        assert "size" in str(e), e


# --- L9 -------------------------------------------------------------------------------------------------------
@check
def l9_temporary_task_names_are_per_run_and_nas_prefix_is_reserved():
    s = fresh()
    names, real_call = [], s.call

    def call(api, method, params=None, version=None, timeout=None):
        if (api, method) == ("SYNO.Core.TaskScheduler.Root", "create"):
            names.append(params["name"])
        return real_call(api, method, params, version, timeout)
    s.call = call
    for _ in range(2):
        rootexec.root_exec(s, cli.parse_args(["root-exec", "--script", script("true\n")]))
    assert len(names) == 2 and names[0] != names[1] and all(n.startswith("nas-root-exec-") for n in names), names
    for n, run_script in zip(names, s.ran):
        assert task_marker(run_script) not in n, "the marker is in the task name"
    try:
        tasks.task(s, cli.parse_args(["task", "create-root", "nas-mine", "--script", script("true\n"), "--daily",
                                      "01:00"]))
        raise AssertionError("a nas- task name was accepted")
    except NasError as e:
        assert "nas-" in str(e)


# --- L10 ------------------------------------------------------------------------------------------------------
class Local:
    backend_name = "local"


@check
def l10_local_backend_keeps_cfg_out_of_argv():
    seen, real_run = [], ioc.subprocess.run

    def run(argv, *a, **kw):
        seen.append(list(argv))
        return real_run(argv, *a, **kw)
    ioc.subprocess.run = run
    real_euid = rootexec.os.geteuid
    rootexec.os.geteuid = lambda: 0
    try:
        lines, data, rc = rootexec.root_exec(Local(), cli.parse_args(["root-exec", "--script",
                                                                      script("echo uniq-local-marker\n")]))
        big = script("echo big\n" + "#" * (2 << 20) + "\n")  # 2 MB: more than ARG_MAX on the command line
        lines2, data2, rc2 = rootexec.root_exec(Local(), cli.parse_args(["root-exec", "--script", big]))
    finally:
        ioc.subprocess.run = real_run
        rootexec.os.geteuid = real_euid
    assert lines == ["uniq-local-marker"] and lines2 == ["big"], (lines, lines2)
    b64 = base64.b64encode(b"echo uniq-local-marker\n").decode()
    assert seen and not any(b64 in " ".join(a) or "script_b64" in " ".join(a) for a in seen), seen[0][:6]


@check
def l10_e2big_is_a_nas_error():
    real_run = ioc.subprocess.run

    def run(argv, *a, **kw):
        raise OSError(errno.E2BIG, "Argument list too long")
    ioc.subprocess.run = run
    try:
        ioc.run_root_python(Local(), "print(1)", {"x": 1}, "t", "test script")
        raise AssertionError("no error")
    except NasError as e:
        assert "too long" in str(e).lower() or "E2BIG" in str(e), e
    finally:
        ioc.subprocess.run = real_run


# --- re-review lows (N1-N3) -------------------------------------------------------------------------------------
@check
def n1_unknown_account_is_refused_before_anything_runs():
    s = fresh()
    s.backend.account = None
    p = script("echo hi\n")
    try:
        rootexec.root_exec(s, cli.parse_args(["root-exec", "--script", p]))
        raise AssertionError("no error")
    except NasError as e:
        assert "account is unknown" in str(e), e
    assert not s.ran, "a task ran although the result could not be read"


@check
def n2_result_folder_is_deleted_without_recursion():
    s = fresh()
    real_call, deletes = s.call, []

    def call(api, method, params=None, version=None, timeout=None):
        if api == "SYNO.FileStation.Delete" and method == "start":
            deletes.append(params)
        return real_call(api, method, params, version=version, timeout=timeout)
    s.call = call
    lines, data, rc = rootexec.root_exec(s, cli.parse_args(["root-exec", "--script", script("echo n2\n")]))
    assert lines == ["n2"] and rc == 0, (lines, rc)
    assert deletes and all(not d.get("recursive") for d in deletes), deletes
    left = [n for n in os.listdir(s.real(STAGE)) if not n.startswith(".")]
    assert not left, left


@check
def n3_local_timeout_is_a_nas_error_and_waits_past_the_script_limit():
    real_run, seen = ioc.subprocess.run, []

    def run(argv, *a, **kw):
        seen.append(kw.get("timeout"))
        raise ioc.subprocess.TimeoutExpired(argv, kw.get("timeout"))
    ioc.subprocess.run = run
    try:
        ioc.run_root_python(Local(), "print(1)", {"timeout": 600}, "t", "test script", timeout=300)
        raise AssertionError("no error")
    except NasError as e:
        assert "did not finish" in str(e), e
    finally:
        ioc.subprocess.run = real_run
    assert seen and seen[0] >= 660, seen


if FAILED:
    print("FAILED: " + ", ".join(FAILED))
    sys.exit(1)
print(f"security checks ok (python {sys.version.split()[0]})")
