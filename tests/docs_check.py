"""The documentation matches the code: relative links and anchors resolve, every literal `nas ...` line in a code
block parses with the real argument parser, every `--flag` in the docs exists in the source, the version is the same
everywhere, and the lists the docs keep by hand (MCP tools, JSON Schemas, exit codes, modules, the README table of
contents, the documentation index) cover what is in the repository. Reads files only; nothing is sent anywhere."""
from __future__ import annotations

import contextlib
import glob
import inspect
import io
import os
import re
import shlex
import sys
import unicodedata

import _env

from nas import __version__, cli, errors, mcp

ROOT = _env.ROOT
problems: list = []


def rel(path: str) -> str:
    return os.path.relpath(path, ROOT)


def read(path: str) -> str:
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def doc_files() -> list:
    """Every Markdown file a reader is sent to, plus llms.txt. AGENTS.md is a symlink to CLAUDE.md (checked below)."""
    found = [os.path.join(ROOT, "llms.txt")]
    for pattern in ("*.md", "docs/*.md", "docs/releases/*.md", "skills/*/SKILL.md"):
        found += glob.glob(os.path.join(ROOT, pattern))
    return sorted(p for p in found if not os.path.islink(p))


DOCS = doc_files()
TRANSLATIONS = sorted(glob.glob(os.path.join(ROOT, "README.*.md")))
assert len(DOCS) > 20 and len(TRANSLATIONS) >= 7, (len(DOCS), len(TRANSLATIONS))


# --- links and anchors ------------------------------------------------------------------------------------------
def slug(heading: str) -> str:
    """The anchor GitLab and GitHub give a heading: lower case, spaces to hyphens, punctuation dropped."""
    heading = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading.strip().replace("`", "")).lower()
    out = []
    for ch in heading:
        cat = unicodedata.category(ch)
        if ch in " -":
            out.append("-")
        elif ch == "_" or cat[0] in "LN" or cat in ("Mn", "Mc"):
            out.append(ch)
    return "".join(out)


def headings(path: str, level: str = "#{1,6}") -> list:
    found, in_code = [], False
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("```"):
                in_code = not in_code
            m = None if in_code else re.match(rf"({level})\s+(.*?)\s*#*\s*$", line)
            if m:
                found.append(m.group(2))
    return found


def anchors(path: str) -> set:
    seen: dict = {}
    for h in headings(path):
        s = slug(h)
        n = seen.get(s, 0)
        seen[s] = n + 1
        if n:
            seen[f"{s}-{n}"] = 1
    return set(seen)


def strip_code(text: str) -> str:
    return re.sub(r"```.*?```", "", text, flags=re.S)


_anchor_cache: dict = {}
links = 0
for path in DOCS:
    for m in re.finditer(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", strip_code(read(path))):
        url = m.group(1)
        if re.match(r"[a-z][a-z0-9+.-]*:", url):
            continue  # http(s), mailto ...: not fetched by an offline check
        links += 1
        target, _, frag = url.partition("#")
        dest = os.path.normpath(os.path.join(os.path.dirname(path), target)) if target else path
        if not os.path.exists(dest):
            problems.append(f"{rel(path)}: link to a missing file: {url}")
        elif frag and dest.endswith(".md"):
            if dest not in _anchor_cache:
                _anchor_cache[dest] = anchors(dest)
            if frag not in _anchor_cache[dest]:
                problems.append(f"{rel(path)}: link to a missing heading: {url}")
assert links > 100, links

agents = os.path.join(ROOT, "AGENTS.md")
if not (os.path.islink(agents) and os.readlink(agents) == "CLAUDE.md"):
    problems.append("AGENTS.md is not a symlink to CLAUDE.md")


# --- `nas ...` lines in code blocks parse ------------------------------------------------------------------------
def code_blocks(text: str) -> list:
    """(language, lines) of every fenced block, read fence by fence: a regex over the whole text pairs the closing
    fence of a ```json block with the next opening one and then reads the prose in between as code."""
    blocks, lang, body = [], None, []
    for line in text.splitlines():
        m = re.match(r"\s*(`{3,}|~{3,})\s*([\w+-]*)\s*$", line)
        if m and lang is None:
            lang, body = m.group(2).lower(), []
        elif m:
            blocks.append((lang, body))
            lang = None
        elif lang is not None:
            body.append(line)
    if lang is not None:
        blocks.append((lang, body))  # an unclosed fence: still read what it holds
    return blocks


parsed = 0
for path in DOCS:
    for lang, body in code_blocks(read(path)):
        if lang not in ("", "bash", "sh", "shell", "console", "text"):
            continue
        for line in body:
            line = line.strip()
            if line.startswith("$ "):
                line = line[2:]
            if line.startswith("./bin/nas "):
                line = "nas " + line[len("./bin/nas "):]
            if not line.startswith("nas "):
                continue
            cmd = re.split(r"\s+#", line)[0].strip()
            if re.search(r"[\[\]|<>]|\.\.\.|\\$|\$\(|&&|;", cmd):
                continue  # a usage pattern, a pipeline or a continued line, not one literal command
            try:
                argv = shlex.split(cmd)[1:]
            except ValueError:
                continue
            err = io.StringIO()
            try:
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    cli.parse_args(argv)
            except SystemExit as e:
                if e.code not in (0, None):
                    last = (err.getvalue().strip().splitlines() or [str(e.code)])[-1]
                    problems.append(f"{rel(path)}: `{cmd}` does not parse: {last}")
            parsed += 1
assert parsed > 50, parsed


# --- every --flag in the docs exists in the source ---------------------------------------------------------------
# flags of other programs that the docs show on purpose: `claude mcp add --scope`, gbot's `--description`
FOREIGN_FLAGS = {"--scope", "--description"}
source = ""
for pattern in ("nas/*.py", "skills/install.*", "tests/*.sh", "bin/nas"):
    for p in glob.glob(os.path.join(ROOT, pattern)):
        with open(p, encoding="utf-8") as f:
            source += f.read()
known = set(re.findall(r"--[a-z0-9][a-z0-9-]*", source)) | FOREIGN_FLAGS
for path in DOCS:
    for flag in sorted(set(re.findall(r"(?<![\w-])--[a-z0-9][a-z0-9-]*", read(path))) - known):
        problems.append(f"{rel(path)}: {flag} is not an option of `nas` or the installers")


# --- one version everywhere --------------------------------------------------------------------------------------
m = re.search(r'^version\s*=\s*"([^"]+)"', read("pyproject.toml"), flags=re.M)
if not m or m.group(1) != __version__:
    problems.append(f"pyproject.toml version {m.group(1) if m else None!r} != nas.__version__ {__version__!r}")
if not os.path.exists(os.path.join(ROOT, "docs", "releases", f"{__version__}.md")):
    problems.append(f"docs/releases/{__version__}.md is missing")
if not re.search(rf"^## \[?{re.escape(__version__)}\]?(\s|$)", read("CHANGELOG.md"), flags=re.M):
    problems.append(f"CHANGELOG.md has no section for {__version__}")
installs = 0
for path in DOCS:
    if "/docs/releases/" in path.replace(os.sep, "/") or path.endswith("CHANGELOG.md"):
        continue  # release notes name the release they describe
    for a, b in re.findall(r"/-/archive/v([0-9][0-9.]*)/synology-nas-cli-v([0-9][0-9.]*[0-9])\.tar\.gz", read(path)):
        installs += 1
        if a != __version__ or b != __version__:
            problems.append(f"{rel(path)}: the pip install URL names v{a} / v{b}, the code is {__version__}")
assert installs >= 9, installs  # README, its seven translations, the agent runbook


# --- MCP tools ---------------------------------------------------------------------------------------------------
tools = sorted(mcp.TOOLS)
for path in ["README.md", "llms.txt", "docs/MCP.md"] + [rel(p) for p in TRANSLATIONS]:
    text = read(path)
    for name in tools:
        if not re.search(r"(?<![\w-])`?" + re.escape(name) + r"`?(?![\w-])", text):
            problems.append(f"{path}: MCP tool {name} is not mentioned")
    for count in re.findall(r"(\d+) (?:MCP )?tools\b", text):
        if int(count) != len(tools):
            problems.append(f"{path}: says {count} tools, `nas mcp` has {len(tools)}")
# the README table sorts each tool under what it does: a tool listed as a change must not be annotated read-only
readme = read("README.md")
table = re.search(r"^\| Area \| Read \| Change something \|\n\|[-| ]+\|\n((?:\|.*\|\n)+)", readme, flags=re.M)
if not table:
    problems.append("README.md: the MCP tool table (Area | Read | Change something) is missing")
else:
    listed: dict = {}
    for row in table.group(1).splitlines():
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        if len(cells) != 3:
            problems.append(f"README.md: MCP tool table row with {len(cells)} cells: {row[:60]}")
            continue
        for col, kind in ((1, "read"), (2, "write")):
            for name in re.findall(r"`([a-z_]+)`", cells[col]):
                if name in listed:
                    problems.append(f"README.md: MCP tool {name} is in the table twice")
                listed[name] = kind
    for name in tools:
        if name not in listed:
            problems.append(f"README.md: MCP tool {name} is not in the tool table")
            continue
        read_only = bool(mcp.TOOLS[name][2].get("readOnlyHint"))
        if read_only != (listed[name] == "read"):
            problems.append(f"README.md: tool table lists {name} as {listed[name]}, its annotation says "
                            f"readOnlyHint={read_only}")
    for name in sorted(set(listed) - set(tools)):
        problems.append(f"README.md: the tool table names {name}, which `nas mcp` does not have")


# --- JSON Schemas, exit codes, modules, documentation index ------------------------------------------------------
schemas = sorted(os.path.basename(p)[:-len(".schema.json")] for p in glob.glob(os.path.join(ROOT, "schemas", "*.json")))
assert len(schemas) >= 35, schemas
for path in ("README.md", "llms.txt"):
    # the one line that lists them all: it links schemas/ and names each schema in backticks
    listing = [ln for ln in read(path).splitlines() if "](schemas/)" in ln]
    if len(listing) != 1:
        problems.append(f"{path}: expected one line that links schemas/ and lists the schemas, found {len(listing)}")
        continue
    named = {n[:-len(".schema.json")] if n.endswith(".schema.json") else n
             for n in re.findall(r"`([a-z][a-z0-9.-]*)`", listing[0])}
    for name in schemas:
        if name not in named:
            problems.append(f"{path}: schemas/{name}.schema.json is not listed")
    for name in sorted(named - set(schemas)):
        problems.append(f"{path}: the schema list names {name}, schemas/ has no such file")

exit_doc = read("docs/EXIT-CODES.md")
codes = {c.exit_code for _, c in inspect.getmembers(errors, inspect.isclass)
         if issubclass(c, Exception) and isinstance(getattr(c, "exit_code", None), int)}
assert codes >= {1, 3, 4, 5, 6, 7}, codes
for code in sorted(codes | {0, 2, 130}):
    if not re.search(rf"^\| {code} \|", exit_doc, flags=re.M):
        problems.append(f"docs/EXIT-CODES.md: no row for exit code {code}")

claude_md = read("CLAUDE.md")
for p in sorted(glob.glob(os.path.join(ROOT, "nas", "*.py"))):
    name = os.path.basename(p)
    if name not in ("__init__.py", "__main__.py", "cli.py") and f"nas/{name}" not in claude_md:
        problems.append(f"CLAUDE.md: nas/{name} is not described in the layout")
for p in sorted(glob.glob(os.path.join(ROOT, "docs", "*.md"))):
    name = os.path.basename(p)
    stem = name.split(".")[0]
    if re.fullmatch(r"[A-Z0-9-]+\.md", name) and f"`{name}`" not in claude_md and f"docs/{name}" not in claude_md:
        problems.append(f"CLAUDE.md: docs/{name} is not in the layout")
    if re.fullmatch(r"[A-Z0-9-]+\.md", name):
        for index in ("README.md", "llms.txt"):
            if f"docs/{name}" not in read(index):
                problems.append(f"{index}: docs/{name} is not linked")
    elif not os.path.exists(os.path.join(ROOT, "docs", stem + ".md")):
        problems.append(f"docs/{name}: a translation without its English page docs/{stem}.md")
for name in ("SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md"):
    for index in ("README.md", "llms.txt", "CLAUDE.md"):
        if name not in read(index):
            problems.append(f"{index}: {name} is not mentioned")


# --- README: table of contents and language links ----------------------------------------------------------------
toc = set(re.findall(r"^- \[[^\]]+\]\(#([^)]+)\)$", readme, flags=re.M))
for h in headings(os.path.join(ROOT, "README.md"), "##"):
    if slug(h) not in toc:
        problems.append(f"README.md: the table of contents has no entry for '## {h}'")
languages = ["README.md"] + [os.path.basename(p) for p in TRANSLATIONS]
for name in languages:
    text = read(name)
    for other in languages:
        if f"]({other})" not in text:
            problems.append(f"{name}: the language line does not link {other}")


if problems:
    print(f"docs checks FAILED ({len(problems)}):")
    for line in problems:
        print("  " + line)
    sys.exit(1)
print(f"docs checks ok: {len(DOCS)} files, {links} links, {parsed} commands, {len(tools)} MCP tools, "
      f"{len(schemas)} schemas (python {sys.version.split()[0]})")
