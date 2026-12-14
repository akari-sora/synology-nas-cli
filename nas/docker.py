"""`docker`: Container Manager (the ContainerManager package): containers, images, compose projects, logs.

The calls are the ones Container Manager's UI makes (ContainerManager/MainVue.js). Container Env, labels and
`docker inspect` details can hold secrets: `ps` prints chosen fields only. `project get` prints the project's
compose file (the file the user wrote) and container names and states, never container Env.

Project build/start/stop are DSM text streams (`build_stream`, `start_stream`, `stop_stream`): the docker compose
output, ending with `Exit Code: N`.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import sys
import time
import urllib.parse

from . import config
from .backends import NasError, describe_error
from .commands import _t, need, part
from .errors import InputRequired
from .ioc import clean

CT, RES, IMG, PRJ, LOG = ("SYNO.Docker.Container", "SYNO.Docker.Container.Resource", "SYNO.Docker.Image",
                          "SYNO.Docker.Project", "SYNO.Docker.Container.Log")
_EXIT = re.compile(r"Exit Code:\s*(-?\d+)\s*$")
COMPOSE_MAX = 256 * 1024  # project update: a compose file larger than this is not one


def _ports(host_config: dict) -> list:
    """['8929->8929/tcp', '127.0.0.1:2224->22/tcp'] from HostConfig.PortBindings; ['host network'] for host mode."""
    if (host_config or {}).get("NetworkMode") == "host":
        return ["host network"]
    out = []
    for cport, binds in sorted(((host_config or {}).get("PortBindings") or {}).items()):
        for b in binds or []:
            ip = b.get("HostIp") or ""
            out.append(f"{ip + ':' if ip not in ('', '0.0.0.0', '::') else ''}{b.get('HostPort')}->{cport}")
    return out


def ps(s, args):
    r_list, r_res = s.call_many([{"api": CT, "method": "list", "version": 1,
                                  "params": {"limit": -1, "offset": 0, "type": "all"}},
                                 {"api": RES, "method": "get", "version": 1}])
    cts = (need(CT, r_list) or {}).get("containers") or []
    res, _ = part(RES, r_res)
    usage = {r.get("name"): r for r in (res or {}).get("resources") or []}
    details = s.call_many([{"api": CT, "method": "get", "version": 1, "params": {"name": c.get("name")}}
                           for c in cts]) if cts else []
    rows = []
    for c, g in zip(cts, details):
        d = ((g.get("data") or {}).get("details") or {}) if g.get("ok") else {}
        state = c.get("State") or {}
        u = usage.get(c.get("name")) or {}
        mem = u.get("memory")
        rows.append({
            "name": c.get("name"), "id": (c.get("id") or "")[:12], "image": c.get("image") or c.get("Image"),
            "state": state.get("Status") or c.get("status"), "status": c.get("up_status") or c.get("status"),
            "health": (state.get("Health") or {}).get("Status"), "started_at": state.get("StartedAt"),
            "project": (c.get("Labels") or {}).get("com.docker.compose.project"),
            "ports": _ports(d.get("HostConfig") or {}),
            "cpu_pct": round(u["cpu"], 1) if isinstance(u.get("cpu"), (int, float)) else None,
            "mem_mb": int(mem) // (1 << 20) if isinstance(mem, (int, float)) else None,
            "mem_pct": round(u["memoryPercent"], 1) if isinstance(u.get("memoryPercent"), (int, float)) else None,
        })
    rows.sort(key=lambda r: r["name"] or "")
    lines = [f"{'NAME':<24} {'IMAGE':<32} {'STATUS':<26} {'CPU%':>5} {'MEM MB':>7}  PORTS"]
    for r in rows:
        lines.append(f"{clean(_t(r['name']), 64):<24} {clean(_t(r['image']), 120):<32} {clean(_t(r['status']), 80):<26} "
                     f"{_t(r['cpu_pct']):>5} {_t(r['mem_mb']):>7}  {clean(', '.join(r['ports']), 400) or '-'}")
    if not rows:
        lines.append("(no containers)")
    return lines, {"containers": rows}


def images(s, args):
    d = need(IMG, s.call(IMG, "list", version=1, params={"limit": -1, "offset": 0, "show_dsm": False})) or {}
    rows = [{"repository": i.get("repository"), "tags": i.get("tags") or [], "id": (i.get("id") or "")[:19],
             "size_mb": int(i.get("size") or 0) // (1 << 20), "created": i.get("created"),
             "upgradable": bool(i.get("upgradable"))} for i in d.get("images") or []]
    lines = [f"{'IMAGE':<48} {'ID':<19} {'SIZE MB':>8}  CREATED"]
    for r in rows:
        when = time.strftime("%Y-%m-%d", time.localtime(r["created"])) if isinstance(r["created"], int) else "-"
        name = clean(f"{r['repository']}:{','.join(r['tags']) or '<none>'}", 200)
        lines.append(f"{name:<48} {r['id']:<19} {r['size_mb']:>8}  {when}"
                     + ("  (newer image available)" if r["upgradable"] else ""))
    if not rows:
        lines.append("(no images)")
    return lines, {"images": rows}


def _project_rows(s) -> list:
    d = need(PRJ, s.call(PRJ, "list", version=1)) or {}
    rows = [{"id": p.get("id") or k, "name": p.get("name"), "status": p.get("status"),
             "share_path": p.get("share_path"), "path": p.get("path"),
             "containers": len(p.get("containerIds") or []), "updated_at": p.get("updated_at")}
            for k, p in d.items() if isinstance(p, dict)]
    return sorted(rows, key=lambda r: r["name"] or "")


def _find_project(s, ref: str) -> dict:
    """The project whose id or name is exactly `ref`."""
    rows = _project_rows(s)
    hit = [r for r in rows if r["id"] == ref] or [r for r in rows if r["name"] == ref]
    if not hit:
        raise NasError(f"no project with id or name {ref!r} (have: {', '.join(r['name'] or r['id'] for r in rows) or 'none'})")
    if len(hit) > 1:
        raise NasError(f"{len(hit)} projects are named {ref!r}: use the id ({', '.join(r['id'] for r in hit)})")
    return hit[0]


def projects(s, args):
    rows = _project_rows(s)
    lines = [f"{'NAME':<20} {'STATUS':<10} {'CONTAINERS':>10}  {'SHARE PATH':<28} ID"]
    for r in rows:
        lines.append(f"{clean(_t(r['name']), 64):<20} {clean(_t(r['status']), 32):<10} {r['containers']:>10}  "
                     f"{clean(_t(r['share_path']), 200):<28} {clean(r['id'], 64)}")
    if not rows:
        lines.append("(no projects)")
    return lines, {"projects": rows}


def project_get(s, ref: str, show: bool = False):
    from .rootexec import redact
    p = _find_project(s, ref)
    d = need(PRJ, s.call(PRJ, "get", version=1, params={"id": p["id"]})) or {}
    cts = [{"name": (c.get("Name") or "").lstrip("/"), "state": (c.get("State") or {}).get("Status"),
            "image": (c.get("Config") or {}).get("Image")} for c in d.get("containers") or []]
    data = {k: d.get(k) for k in ("id", "name", "status", "share_path", "path", "created_at", "updated_at",
                                  "enable_service_portal")}
    content, hidden = (d.get("content") or "", []) if show else redact(d.get("content") or "", "--show-compose")
    data.update(containers=cts, content=content, redacted_lines=hidden)
    lines = [f"Project      {clean(_t(data['name']), 64)}  ({clean(_t(data['id']), 64)})",
             f"Status       {clean(_t(data['status']), 32)}",
             f"Folder       {clean(_t(data['share_path']), 200)}  ({clean(_t(data['path']), 200)})",
             "Containers   " + (", ".join(clean(f"{c['name']} {c['state']} ({c['image']})", 200) for c in cts)
                                or "none"),
             "--- compose file" + (f" (lines {', '.join(map(str, hidden))} redacted; --show-compose shows them)"
                                   if hidden else "") + " ---"] \
        + [clean(l, 2000) for l in data["content"].rstrip("\n").split("\n")]
    return lines, data


# --- compose bind mounts ------------------------------------------------------------------------------------

def _scalar(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


def _strip_comment(line: str) -> str:
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def bind_sources(text: str) -> list:
    """Host sides of the service `volumes:` entries of a compose file, in order: short syntax
    (`- ./data:/var/lib/x:rw`, `["./a:/b"]`) and long syntax (`- type: bind` + `source: ./x`). Top-level
    `volumes:` (named volume definitions) and long-syntax entries of another type are left out. Line-based: it
    reads what compose files usually look like, not every YAML form."""
    out, block, item = [], None, None  # block: indent of the service-level `volumes:` key
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if block is not None and indent <= block:
            block = None
            if item and item.get("source") and item.get("type", "bind") == "bind":
                out.append(item["source"])
            item = None
        m = re.match(r"volumes:\s*(.*)$", body)
        if m and block is None:
            if indent == 0:
                continue  # top level: named volume definitions
            rest = m.group(1).strip()
            if rest.startswith("[") and rest.endswith("]"):
                for v in rest[1:-1].split(","):
                    v = _scalar(v)
                    if ":" in v:
                        out.append(v.split(":", 1)[0])
            elif not rest:
                block = indent
            continue
        if block is None:
            continue
        if body.startswith("- "):
            if item and item.get("source") and item.get("type", "bind") == "bind":
                out.append(item["source"])
            item = None
            entry = body[2:].strip()
            km = re.match(r"(type|source|target|read_only|bind|volume|consistency)\s*:\s*(.*)$", entry)
            if km:  # long syntax, first key on the dash line
                item = {km.group(1): _scalar(km.group(2))}
            else:
                v = _scalar(entry)
                if ":" in v:
                    out.append(v.split(":", 1)[0])
        elif item is not None:
            km = re.match(r"(\w+)\s*:\s*(.*)$", body)
            if km:
                item[km.group(1)] = _scalar(km.group(2))
    if item and item.get("source") and item.get("type", "bind") == "bind":
        out.append(item["source"])
    return out


_FILE_LIKE = re.compile(r"\.[A-Za-z][A-Za-z0-9]{0,4}$")


def plan_binds(sources: list, project_real: str, share_path: str) -> tuple:
    """([(File Station path, real path)] of folders to have, [(source, why)] left out)."""
    want, skipped = [], []
    for src in sources:
        if "$" in src:
            skipped.append((src, "uses a variable"))
            continue
        if src.startswith("~"):
            skipped.append((src, "home-relative path"))
            continue
        if not src.startswith((".", "/")):
            continue  # a named volume: Docker manages it
        real = posixpath.normpath(posixpath.join(project_real, src))
        if real != project_real and not real.startswith(project_real + "/"):
            skipped.append((src, f"outside the project folder {project_real}"))
            continue
        if real == project_real:
            continue
        if _FILE_LIKE.search(posixpath.basename(real)):
            skipped.append((src, "looks like a file (create it yourself)"))
            continue
        pair = (share_path.rstrip("/") + real[len(project_real):], real)
        if pair not in want:
            want.append(pair)
    return want, skipped


# Root side of `project create --no-acl` (run by ioc.run_root_python). Each folder is walked from the shared folder's
# root one component at a time with dir_fd and O_NOFOLLOW|O_DIRECTORY: a symlink (or a file) anywhere below the
# share root refuses that folder, so nothing is created, chmodded or stripped of its ACL outside it. Only folders
# this run makes (mkdir with dir_fd, then opened without following links and checked to be root's) get the ACL
# removed and mode 755; folders that already existed are left exactly as they are.
MKDIRS = r'''
import errno, json, os, subprocess, sys
OUT, TOKEN, CFG = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
res = {"marker": TOKEN, "created": [], "existing": [], "refused": [], "errors": []}
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def strip_acl_755(fd):
    try:
        subprocess.run(["/usr/syno/bin/synoacltool", "-del", "/proc/self/fd/%d" % fd], pass_fds=(fd,),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:  # not a DSM box (tests)
        pass
    os.fchmod(fd, 0o755)


def make(base, rel):
    """Open `rel` below the share root fd, making missing parts; True when the last part was made here."""
    fd, made = os.dup(base), False
    try:
        for comp in rel.split("/"):
            if comp in ("", ".", ".."):
                raise ValueError("not a plain relative path")
            try:
                nfd, made = os.open(comp, FLAGS, dir_fd=fd), False
            except FileNotFoundError:
                os.mkdir(comp, 0o755, dir_fd=fd)
                nfd, made = os.open(comp, FLAGS, dir_fd=fd), True
                if os.fstat(nfd).st_uid != os.geteuid():
                    os.close(nfd)
                    raise ValueError("the new folder was replaced while it was made")
                strip_acl_755(nfd)
            os.close(fd)
            fd = nfd
        return made
    finally:
        os.close(fd)


try:
    root = os.open(CFG["share_root"], os.O_RDONLY | os.O_DIRECTORY)
    for rel in CFG["dirs"]:
        try:
            res["created" if make(root, rel) else "existing"].append(rel)
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                res["refused"].append({"path": rel, "reason": "a symlink or a file is in the path (links are not "
                                                              "followed)"})
            else:
                res["refused"].append({"path": rel, "reason": "%s" % (e.strerror or e)})
        except ValueError as e:
            res["refused"].append({"path": rel, "reason": str(e)})
except Exception as e:
    res["errors"].append("%s: %s" % (type(e).__name__, e))
data = json.dumps(res)
if OUT == "-":
    sys.stdout.write(data)
else:
    fd = os.open(OUT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    os.write(fd, data.encode())
    os.close(fd)
'''


def _make_dirs(s, dirs: list, no_acl: bool, share_root: str = "") -> dict:
    """Create bind-mount folders [(File Station path, real path)]: {"created", "existing", "refused"} as File
    Station paths. Without no_acl through File Station as the account (inheriting the share's ACL; the account's
    own permissions apply). With no_acl as root through MKDIRS, below `share_root` (the share's real path)."""
    from .fs import info
    if not no_acl:
        have = info(s, [f for f, _ in dirs]) if dirs else {}
        missing = [f for f, _ in dirs if have.get(f) is None]
        for fsp in missing:
            parent, name = fsp.rsplit("/", 1)
            need("SYNO.FileStation.CreateFolder", s.call("SYNO.FileStation.CreateFolder", "create", version=2, params={
                "folder_path": [parent], "name": [name], "force_parent": True}))
        return {"created": missing, "existing": [f for f, _ in dirs if f not in missing], "refused": []}
    from .ioc import run_root_python
    outside = [fsp for fsp, rp in dirs if not share_root or not rp.startswith(share_root.rstrip("/") + "/")]
    if outside:
        raise NasError(f"not inside the shared folder {share_root or '?'}: {', '.join(outside)}; nothing was created")
    rel = {rp[len(share_root.rstrip("/")) + 1:]: fsp for fsp, rp in dirs}
    d = run_root_python(s, MKDIRS, {"share_root": share_root, "dirs": list(rel)}, f"nas-docker-mkdir-"
                        f"{__import__('secrets').token_hex(4)}", "folder script", timeout=120)
    if d.get("errors"):
        raise NasError("creating the folders as root failed: " + clean("; ".join(d["errors"]), 400))
    return {"created": [rel[r] for r in d.get("created", [])], "existing": [rel[r] for r in d.get("existing", [])],
            "refused": [{"path": rel.get(x["path"], x["path"]), "reason": x["reason"]} for x in d.get("refused", [])]}


def project_create(s, args):
    from .fs import fs_path, info
    from .selfmon import share_real_path
    name = args.ref
    if getattr(args, "stage_dir", None):
        config.get()["deploy"]["stage_dir"] = args.stage_dir  # this run only (--no-acl runs a root script)
    if not args.share_path or not args.compose:
        raise NasError("usage: nas docker project create NAME --share-path /docker/NAME --compose FILE [--no-acl]")
    share_path = fs_path(args.share_path)
    try:
        with open(os.path.expanduser(args.compose), encoding="utf-8") as f:
            content = f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise NasError(f"--compose {args.compose}: {getattr(e, 'strerror', None) or e}")
    if args.no_acl and s.backend_name == "password" and not config.get()["deploy"]["stage_dir"]:
        raise NasError("--no-acl makes the folders with a root script, which needs a staging folder: --stage-dir "
                       "/SHARE/.nas-cli-deploy, or deploy.stage_dir (nas setup --stage-dir PATH); nothing was created")
    if any(r["name"] == name for r in _project_rows(s)):
        raise NasError(f"a project named {name!r} exists (nas docker projects)")
    lines, created_share = [], False
    cur = info(s, [share_path])[share_path]
    if cur is None:
        parent, base = share_path.rsplit("/", 1)
        if not parent:
            raise NasError(f"--share-path {share_path} is a shared folder root: use a folder inside it")
        need("SYNO.FileStation.CreateFolder", s.call("SYNO.FileStation.CreateFolder", "create", version=2, params={
            "folder_path": [parent], "name": [base], "force_parent": True}))
        created_share = True
        lines.append(f"created {share_path}")
    elif not cur.get("isdir"):
        raise NasError(f"--share-path {share_path} is a file")
    else:
        si, _ = part(PRJ, s.call(PRJ, "get_share_info", version=1, params={"path": share_path}))
        if (si or {}).get("is_docker_compose_yml_exist") and (si.get("content") or "") != content and not args.force:
            raise NasError(f"{share_path} already has a compose file ({si.get('compose_path') or 'compose.yaml'}) "
                           "with other content; creating the project replaces it: --force to do that")
    real = share_real_path(s, share_path)
    want, skipped = plan_binds(bind_sources(content), real, share_path)
    made = {"created": [], "existing": [], "refused": []}
    if want:
        share_root = share_real_path(s, "/" + share_path.split("/")[1])
        made = _make_dirs(s, want, args.no_acl, share_root)
    r = need(PRJ, s.call(PRJ, "create", version=1, params={
        "name": name, "content": content, "share_path": share_path, "enable_service_portal": False,
        "service_portal_name": "", "service_portal_port": 0, "service_portal_protocol": ""})) or {}
    pid = r.get("id")
    lines.insert(0, f"created project {name} ({pid}) in {share_path}")
    if made["created"]:
        lines.append("created bind-mount folders" + (" (no ACL, mode 755, owner root)" if args.no_acl else "")
                     + ": " + ", ".join(made["created"]))
    if made["existing"]:
        lines.append("bind-mount folders already there (left as they are): " + ", ".join(made["existing"]))
    for x in made["refused"]:
        lines.append(f"WARNING: not created: {x['path']}: {x['reason']}; the container will not start until it is "
                     "a real folder")
    for src, why in skipped:
        lines.append(f"not created: {src}: {why}")
    lines.append("Container Manager refuses to start a container whose bind-mount host folder does not exist"
                 + (" (folders made through File Station inherit the shared folder's ACL, which permission checks "
                    "such as PostgreSQL's reject: --no-acl makes them without ACL)" if made["created"] and not
                    args.no_acl else "") + f". Next: nas docker project build {name}")
    return lines, {"id": pid, "name": name, "share_path": share_path, "created_share_path": created_share,
                   "created_dirs": made["created"], "existing_dirs": made["existing"], "refused": made["refused"],
                   "no_acl": bool(args.no_acl), "skipped": [{"source": a, "reason": b} for a, b in skipped]}, \
        (1 if made["refused"] else 0)


def project_stream(s, args, method: str):
    p = _find_project(s, args.ref)
    q = urllib.parse.urlencode({"api": PRJ, "version": "1", "method": method, "id": json.dumps(p["id"])})
    live = sys.stderr.isatty() and not args.json

    def show(line):
        if not line.lstrip().startswith('{"error"'):
            sys.stderr.write(clean(line.rstrip("\r\n"), 2000) + "\n")
            sys.stderr.flush()

    st, _, body, _ = s.http_raw("/webapi/entry.cgi?" + q, timeout=args.timeout, progress=show if live else None)
    text = body.replace("\r\n", "\n")
    if text.lstrip().startswith("{"):
        try:
            err = json.loads(text)
        except ValueError:
            err = None
        if isinstance(err, dict) and err.get("success") is False:
            raise NasError(f"{PRJ} {method}: {describe_error(PRJ, {'error': err.get('error'), 'version': 1})}")
    if st != 200:
        raise NasError(f"{PRJ} {method}: HTTP {st}")
    out = [l for l in text.split("\n")]
    while out and not out[-1].strip():
        out.pop()
    m = _EXIT.search(out[-1]) if out else None
    code = int(m.group(1)) if m else None
    tail = [clean(l, 400) for l in out[-args.lines:]] if args.lines > 0 else []
    verb = {"build_stream": "build", "start_stream": "start", "stop_stream": "stop"}[method]
    now = next((r for r in _project_rows(s) if r["id"] == p["id"]), {})
    summary = (f"project {p['name']}: {verb} " + ("ok" if code == 0 else f"failed (exit {code})" if code is not None
                                                  else "ended without an exit code") + f"; status {now.get('status')}")
    lines = ([] if live else tail) + [summary]
    return lines, {"id": p["id"], "name": p["name"], "action": verb, "exit_code": code, "status": now.get("status"),
                   "tail": tail}, (0 if code == 0 else 1)


def _is_compose(text: str) -> bool:
    """A compose file: YAML with a top-level `services:` key, or JSON (also YAML) whose top-level object has
    "services"."""
    if re.search(r"(?m)^(services|\"services\"|'services')[ \t]*:", text):
        return True
    if text.lstrip().startswith("{"):
        try:
            d = json.loads(text)
        except ValueError:
            return False
        return isinstance(d, dict) and "services" in d
    return False


def project_update(s, args):
    """Replace a project's compose file (SYNO.Docker.Project update {id, content}); `project build` applies it."""
    from .mail import _apply
    from .rootexec import redact
    if not args.compose:
        raise NasError("usage: nas docker project update ID|NAME --compose FILE")
    try:
        with open(os.path.expanduser(args.compose), encoding="utf-8-sig") as f:  # a BOM is fine
            content = f.read(COMPOSE_MAX + 1)
    except (OSError, UnicodeDecodeError) as e:
        raise NasError(f"--compose {args.compose}: " + (e.strerror if isinstance(e, OSError) and e.strerror
                                                        else "not a UTF-8 text file"))
    if len(content) > COMPOSE_MAX or not _is_compose(content):
        raise NasError(f"--compose {args.compose}: not a compose file (a YAML file with a top-level `services:` key, "
                       f"at most {COMPOSE_MAX // 1024} KB); nothing was sent")
    p = _find_project(s, args.ref)
    cur = (need(PRJ, s.call(PRJ, "get", version=1, params={"id": p["id"]})) or {}).get("content") or ""
    data = {"action": "project_update", "id": p["id"], "name": p["name"], "status": p["status"],
            "lines_before": len(cur.splitlines()), "lines_after": len(content.splitlines())}
    if content == cur:
        return [f"project {p['name']}: the compose file is the same; nothing to do"], dict(
            data, changed=False, applied=False, dry_run=bool(args.dry_run)), 0
    import difflib
    diff = [l for l in difflib.unified_diff(cur.splitlines(), content.splitlines(), "current", "new", lineterm="")]
    shown, hidden = redact("\n".join(diff), "--show-compose") if not args.show_compose else ("\n".join(diff), [])
    shown = shown.split("\n")[:200]
    body = [l for l in diff if not l.startswith(("---", "+++"))]
    images = [l for l in diff if re.match(r"^[-+][ \t-]*image[ \t]*:", l)]
    images = [x for x in redact("\n".join(images), "--show-compose")[0].split("\n") if x] if images else []
    data.update(changed=True, diff_lines=len(diff), hunks=sum(1 for l in body if l.startswith("@@")),
                added=sum(1 for l in body if l.startswith("+")), removed=sum(1 for l in body if l.startswith("-")),
                image_lines=images, redacted_lines=hidden)
    head = [f"Plan: replace the compose file of project {p['name']} ({p['id']}; {data['lines_before']} -> "
            f"{data['lines_after']} lines; {PRJ} update v1 {{id, content}})"]
    tail = [f"The running containers keep the old definition until: nas docker project build {p['name']}"]
    if args.summary:  # nas mcp: counts and image: lines, never other lines of the local file
        lines = head + [f"{data['hunks']} hunk(s), +{data['added']} -{data['removed']} lines"] + \
            [clean(l, 400) for l in images] + tail
    else:
        data["diff"] = shown
        lines = head + [clean(l, 400) for l in shown] + \
            ([f"(diff lines {', '.join(map(str, hidden))} look like secrets and are not shown; --show-compose shows "
              "them)"] if hidden else []) + tail

    def send():
        need(PRJ, s.call(PRJ, "update", version=1, params={"id": p["id"], "content": content}))

    def verify():
        now = (need(PRJ, s.call(PRJ, "get", version=1, params={"id": p["id"]})) or {}).get("content") or ""
        return [f"project {p['name']}: compose file " + ("replaced" if now == content else "NOT replaced (DSM "
                                                                                          "reports other content)")
                + f". Next: nas docker project build {p['name']}"], now == content

    return _apply(args, f"Replace the compose file of {p['name']}", lines, data, send, verify)


def project_delete(s, args):
    p = _find_project(s, args.ref)
    if p["status"] == "RUNNING":
        raise NasError(f"project {p['name']} is running: nas docker project stop {p['name']} first")
    if not args.yes:
        raise InputRequired(f"`nas docker project delete` removes project {p['name']} and its stopped containers (the "
                            f"files in {p['share_path']} stay): add --yes (or NAS_YES=1)")
    need(PRJ, s.call(PRJ, "delete", version=1, params={"id": p["id"]}))
    if any(r["id"] == p["id"] for r in _project_rows(s)):
        raise NasError(f"DSM accepted the delete, but project {p['name']} is still listed")
    # DSM removes the project's containers, but not one left in state "created" by a failed build
    cts = (need(CT, s.call(CT, "list", version=1, params={"limit": -1, "offset": 0, "type": "all"})) or {})
    left = [c.get("name") for c in cts.get("containers") or []
            if (c.get("Labels") or {}).get("com.docker.compose.project") == p["name"]
            and (c.get("State") or {}).get("Status") != "running"]
    removed, failed = [], []
    for n in left:
        r = s.call(CT, "delete", version=1, params={"force": False, "preserve_profile": False, "name": n})
        (removed if r.get("ok") else failed).append(n if r.get("ok") else f"{n} ({describe_error(CT, r)})")
    lines = [f"deleted project {p['name']} ({p['id']}); files in {p['share_path']} kept"]
    if removed:
        lines.append("removed containers it left behind: " + ", ".join(removed))
    if failed:
        lines.append("WARNING: could not remove containers it left behind: " + ", ".join(failed))
    return lines, {"id": p["id"], "name": p["name"], "deleted": True, "share_path": p["share_path"],
                   "removed_containers": removed, "failed_containers": failed}


def logs(s, args):
    if not args.ref:
        raise NasError("usage: nas docker logs CONTAINER [--lines N]")
    d = need(LOG, s.call(LOG, "get", version=1, params={
        "name": args.ref, "from": "", "to": "", "level": "", "keyword": "", "sort_dir": "DESC", "offset": 0,
        "limit": max(1, args.lines)})) or {}
    rows = [{"time": x.get("created"), "stream": x.get("stream"), "text": (x.get("text") or "").rstrip("\n")}
            for x in reversed(d.get("logs") or [])]
    lines = [f"{(r['time'] or '')[:19]} {_t(r['stream']):<6} {clean(r['text'], 2000)}" for r in rows]
    return lines or [f"{args.ref}: no log lines"], {"container": args.ref, "total": d.get("total"), "logs": rows}


def docker(s, args):
    act = args.action
    if args.lines is None:
        args.lines = 100 if act == "logs" else 20
    if act == "ps":
        return ps(s, args)
    if act == "images":
        return images(s, args)
    if act == "projects":
        return projects(s, args)
    if act == "logs":
        return logs(s, args)
    sub, args.ref = args.ref, args.name
    if sub not in ("get", "create", "update", "build", "start", "stop", "delete") or not args.ref:
        raise NasError("usage: nas docker project {get|build|start|stop|delete} ID|NAME | "
                       "project create NAME --share-path /docker/NAME --compose FILE [--no-acl] | "
                       "project update ID|NAME --compose FILE")
    if getattr(args, "dry_run", False) and sub != "update":
        raise NasError("--dry-run goes with nas docker project update")
    if getattr(args, "summary", False) and sub != "update":
        raise NasError("--summary goes with nas docker project update")
    if sub == "get":
        return project_get(s, args.ref, bool(getattr(args, "show_compose", False)))
    if sub == "create":
        return project_create(s, args)
    if sub == "update":
        return project_update(s, args)
    if sub == "delete":
        return project_delete(s, args)
    return project_stream(s, args, sub + "_stream")
