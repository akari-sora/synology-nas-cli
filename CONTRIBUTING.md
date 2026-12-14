# Contributing

Bug reports, fixes for other DSM versions and models, and new commands are welcome. This page says where they go and what a change has to keep working.

## Where things go

- **Issues and merge requests:** <https://gitlab.com/aa22396584/synology-nas-cli>, the canonical repository. The GitHub repository is a mirror: issues are off there, and a pull request opened there has to be carried over to GitLab by hand.
- **Security problems:** never in a public issue. See [`SECURITY.md`](SECURITY.md).
- **A DSM answer the CLI does not understand:** include `nas --version`, the DSM version and model (`nas status`), the command, and the output with `--json`. Remove serial numbers, account names and addresses first; `nas api` prints raw DSM output, the other commands filter those themselves.

## Set up

There is nothing to install: the code is the Python standard library only.

```bash
git clone https://gitlab.com/aa22396584/synology-nas-cli.git
cd synology-nas-cli
./bin/nas --help
tests/run_offline.sh
```

`tests/run_offline.sh` needs no NAS and no network beyond `127.0.0.1`. It runs every check with `python3` and, when `uv python find 3.8` finds one, with Python 3.8 too (`uv python install 3.8` gets it). Run both before you send a change: DSM ships Python 3.8, and `--backend local` and `alert-deploy` run the same code there.

One check alone:

```bash
cd tests && python3 mail_check.py
```

## What a change must keep

[`CLAUDE.md`](CLAUDE.md) has the module layout and the full conventions (it is also what AI coding agents read; `AGENTS.md` links to it). The ones that reviews turn on:

- **Standard library only, Python 3.8.** Keep `from __future__ import annotations`. No `str.removeprefix`, `dict | dict`, `functools.cache`, `zoneinfo`, `argparse.BooleanOptionalAction`, or `list[str]` evaluated at run time.
- **Reads stay reads.** A command that only shows something sends read methods only (`commands.is_read_method`). A command that changes the NAS prints the exact calls first, takes `--dry-run`, asks for confirmation (`--yes` / `NAS_YES=1` / `assume_yes`), and reads the result back. Add it to "What changes the NAS" in the README.
- **Secrets** (passwords, SIDs, SynoTokens, webhook headers) are never printed, logged or put on a command line.
- **A failed DSM sign-in is never retried** with the same password: DSM's AutoBlock counts each one.
- **Text from the NAS is data.** Clean it (`ioc.clean`) before it is displayed.
- **No site-specific values in the code or the tests.** Addresses, share names and account names belong in the config file. Examples use the documentation ranges (`192.0.2.0/24`) and names such as `ops`.
- **Expected failures** raise `nas.errors.NasError` or a subclass; the exit codes are in [`docs/EXIT-CODES.md`](docs/EXIT-CODES.md).
- **Tests come with the change.** The fake DSM in `tests/fakenas.py` answers the calls the command sends; assert the parameters that go out as well as what is printed. A change that only a real NAS can confirm says so in its description, with the model and DSM version it ran on.

## Checklist for a new command or MCP tool

1. The command function returns `(lines, data)` or `(lines, data, exit_code)`; `--json` prints `data`.
2. A JSON Schema for the output in `schemas/`, validated in `tests/schema_check.py`.
3. For an MCP tool: an entry in `mcp.TOOLS` that states READ or WRITE; string arguments that become positional arguments go in `mcp.POSITIONAL`.
4. Docs: the command reference in `README.md`, `docs/MCP.md`, `llms.txt`, the skill in `skills/synology-nas/SKILL.md` when an agent should know it, `CLAUDE.md` for a new module, and the seven `README.<lang>.md` translations where they list the same thing.
5. `tests/run_offline.sh` passes. `tests/docs_check.py` (part of it) fails when a doc names an option that does not exist, when a tool or schema is missing from the lists, when a link is broken or when the version differs between files.

Adding an incident item or fix has its own steps in [`CLAUDE.md`](CLAUDE.md#adding-an-incident-item-or-fix).

## Commits and releases

- Commit subjects name the area first, as the history does: `mail verify: SPF, DKIM and DMARC checks on incoming mail`.
- User-visible changes get a line under "Unreleased" in [`CHANGELOG.md`](CHANGELOG.md).
- A release sets the version in `pyproject.toml` and `nas/__init__.py`, updates the install commands (README, its translations, `docs/AGENT-RUNBOOK.md`), adds `docs/releases/<version>.md` and moves "Unreleased" under the new version in the changelog. `tests/docs_check.py` checks that these agree.

By contributing you agree that your contribution is released under the [MIT license](LICENSE) of this project.
