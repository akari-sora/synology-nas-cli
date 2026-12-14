# synology-nas-cli

`nas`: a CLI and stdio MCP server for a Synology NAS (DSM 7 Web API) and the C3RB3R / `.L0CK3D` incident. `AGENTS.md` is a symlink to this file.

## Layout

- `bin/nas`: launcher (adds the repo to `sys.path`, calls `nas.cli.main`). `pyproject.toml` installs the same as the `nas` console script.
- `nas/config.py`: JSON config (defaults <- `$NAS_CONFIG` or `~/.config/synology-nas-cli/config.json` <- env). `DEFAULTS` documents every key; `EXAMPLE` is what `nas config init` writes and must equal `config.example.json` (tested).
- `nas/credentials.py`: password chain (op -> command -> keychain -> env -> prompt), 2FA codes, keychain read/write, `op item edit` on stdin. macOS over SSH (`-25308`): `_security_via_launchd` runs the one `security` command as a one-shot LaunchAgent in `gui/<uid>` with stdout/stdin on a FIFO (`tests/credentials_check.py` fakes `launchctl`).
- `nas/backends.py`: transports. `password` (HTTPS through `make_opener`: no proxies, certificate verified or trusted on first use via `tls.known_certs_file`; session cache, `NAS_SID`, trusted-device token, renewal on 106/107/119), `chrome` (macOS AppleScript into a DSM tab), `local` (`synowebapi` as root on the NAS). `call_many(calls)` -> `[{ok, data | error, version}]`.
- `nas/commands.py`: read-only commands (`whoami`, `status`, `net` (`net static|dhcp` go to `netset`), `services`, `inventory`, `ransom-scan`, `exposure`, `health`, `logs`), raw `api`, shared helpers (`snapshot_state`, `public_addresses`, `probe_ports`, `fetch_connection_log`).
- `nas/incident.py`: `gather` (reads) -> `evaluate` (items) -> `plan` (changes, `FIX_ORDER`) -> `fix` (confirm, apply, verify, audit again). `UI` holds the DSM menu paths printed with each change.
- `nas/ioc.py`: C3RB3R indicators of compromise: connection-log scan (`exploit_attempts`), `COLLECTOR` (Python 3.8 script run as root by `--deep`; reads only, writes one O_EXCL|O_NOFOLLOW result file with a random marker), verdicts (`evaluate_deep`). Log text is data: `clean()` before display. `tests/ioc_check.py` runs the collector against a fake root tree.
- `nas/contain.py`: `incident contain` (`CONTAIN` root script: scan -> freeze exactly the scanned PID/start time/exe -> release; write-mode fds via `fdinfo`; PID 1, kernel threads and the script's own ancestry never signalled; `--stop-sync` package stop/start). `nas/rescue.py`: `incident rescue` (c3rb3r-rescue fetched at `incident.rescue_commit`; steps recorded in `<workdir>/state.json`). Tests: `tests/contain_check.py` (fake `/proc`), `tests/rescue_check.py` (stub toolkit).
- `nas/onboard.py`: `nas setup` (collects missing fields as `{missing: [{field, why, ask_user}]}` before writing anything; merges into the config file; one sign-in) and `nas doctor` (`{checks: [{name, status, detail, next_step}]}`). `tests/onboard_check.py` drives both against a fake DSM over HTTPS.
- `nas/mcp.py`: `nas mcp` (stdio MCP server; tools build CLI argv and call the same command functions). `nas/errors.py`: `NasError` subclasses with `exit_code` ([docs/EXIT-CODES.md](docs/EXIT-CODES.md)) and the `--no-input` switch (`can_prompt`).
- `schemas/`: JSON Schemas of `--json` outputs, checked by `tests/schema_check.py`; update them when an output changes.
- `nas/discover.py`: `discover` (ARP Synology OUIs, `--host`, `--subnet` TCP probe -> classify by answer: `dsm`, `web_assistant` via `/webman/get_state.cgi`, `other`; grouped by MAC prefix) and `web_assistant_at` (used by `setup` / `doctor` when the origin answers as Web Assistant).
- `nas/storage.py`: `storage` (load_info -> pools with per-array members present vs designed, missing slots, readability by RAID type; findings such as `pool_fragments`).
- `nas/alert.py` (`alert`, `--push`), `nas/selfmon.py` (`alert-deploy`; `run_root_script`, `_create_root_task`, `_tasks`, `_delete_task` are also imported by scripts outside the repo: keep their signatures), `nas/upgrade.py`, `nas/manage.py` (`pkg`, `volume`, `beep`, `tailscale`, `time`; `beep off` sends `stop_beep`, which `api` / `api_read` refuse as a write), `nas/advisories.py` (SA-26:13 / SA-26:14 tables).
- `nas/docker.py` (`docker`: Container Manager; `bind_sources` / `plan_binds` read compose bind mounts for `project create`; build/start/stop read DSM's `*_stream` text through `http_raw(progress=...)`), `nas/fs.py` (`fs`: File Station; `info` = getinfo by path), `nas/rootexec.py` (`root-exec`; `run_as_root` stages a script, runs `ROOT_EXEC` (detached from its task; upload checked for type, size and hash, then removed) through `ioc.run_root_python` and returns `{rc, output}`; `check_secrets`, `redact`), `nas/netset.py` (`net static|dhcp`: one root script with backup, synonet, check and restore of the previous setup on the NAS; `revert_plan` validates the old values), `nas/tasks.py` (`task`), `nas/mail.py` (`mail`: MailPlus Server; `status` makes every read in one session, one call at a time with an explicit version and timeout and a `STATUS_BUDGET`; a DSM error, timeout or HTTP failure becomes an entry in `errors`, sign-in failures stop it; writes go through `_apply`: IDs resolved against a fresh list (`_resolve`), `--dry-run` decided before `--yes`, result read back; a failed read-back keeps `applied: true` with `verify_error`), `nas/mailcfg.py` (`mail setup|domain|hostname|dkim|dns|antispam|antivirus|postscreen|license activate|deactivate|blacklist-check|send-test`: each write is a list of exact calls (`_call`) planned and sent in order by `_write` / `_send`, which names the failed step and what went before it; toggles send the settings back as read; `send-test` runs `SENDTEST` as root), `nas/dnsq.py` (stdlib DNS client for `mail dns`: UDP with EDNS0, TCP on truncation; A, MX, TXT, PTR). Every root script gets `ioc.PRELUDE` in front (`root_program`): argv, marker and CFG come from the program itself (on stdin, never the command line), and with `--backend password` the result goes into a new mode-700 folder without ACL named `<task>-<random>` (the marker is in no name). `docker.MKDIRS` makes `--no-acl` folders walking from the share root with `O_NOFOLLOW`. `tests/security_check.py` holds the security review's regression checks. Tests: `tests/docker_check.py`, `fs_check.py`, `rootexec_check.py`, `system_check.py` against `fakenas.FileStationSession` / `DockerSession` (File Station on a local folder; root tasks run here with /bin/sh); `tests/mail_check.py` and `tests/mailcfg_check.py` (parameters sent, plan / dry run / confirm paths, `dnsq` against a local fake resolver) against `fakenas.MailSession`; `nas api --batch` in `tests/offline_check.py`; `pkg install` (dependencies first) in `tests/offline_check.py` against `fakenas.PackageCenterSession`.
- `docs/`: `AGENT-RUNBOOK.md`, `INCIDENT-C3RB3R.md`, `HARDENING.md`, `TROUBLESHOOTING.md`, `ALERTS.md`, `DSM-API-NOTES.md`, `MCP.md`, `EXIT-CODES.md`, `GROK-BOT.md`.
- `README.<lang>.md` (zh-TW, zh-CN, ja, ko, de, es, fr) and `docs/INCIDENT-C3RB3R.<lang>.md` (zh-TW, zh-CN): translations of the user-facing pages; update them with README.md / the incident page.
- `docs/assets/`: `demo.gif` / `demo.mp4` (re-record: `cd docs/assets && vhs demo/demo.tape`; `demo/nas` runs the CLI against `tests/fakenas.py`), `social-preview.png`; `agent-demo.gif` / `.mp4` and `agent-demo.zh-TW.*`: Claude Code given one prompt in a throwaway copy of the repo whose `bin/nas` and `nas` are `demo/nas`, recorded with vhs and cut to the active parts.
- `skills/`: agent skills (`synology-nas/SKILL.md`, `synology-ransomware-response/SKILL.md`) and installers (`install.sh`, `install.ps1`).
- `tests/`: offline checks (`*_check.py`, shared setup in `_env.py`, fake DSM in `fakenas.py`, `install_check.sh` for `skills/install.sh`), `run_offline.sh`, optional `smoke_live.sh`.

## Conventions

- Standard library only. Code runs on Python 3.8 (DSM's interpreter, used by `--backend local` and `alert-deploy`): keep `from __future__ import annotations`; no `str.removeprefix`, `dict | dict`, `functools.cache`, `zoneinfo`, `argparse.BooleanOptionalAction`, or runtime `list[str]`.
- Commands return `(lines, data)` or `(lines, data, exit_code)`; `--json` prints `data`.
- Expected failures raise `nas.errors.NasError` or a subclass (re-exported by `backends`); `cli.main` prints them as `nas: ...` and exits with the class's `exit_code`.
- Prompts go through `errors.can_prompt()`; nothing reads stdin when it is false (`nas mcp` uses stdin for the protocol). Confirmations accept `--yes` / `NAS_YES=1` / config `assume_yes` (`cli.assume_yes`), except `mail queue flush|delete --all`, which needs `--yes` typed on its command line (`args.yes_flag`); `nas mcp` decides `incident_fix` and the `mail_*` write tools from the call's `confirm` and `--auto-confirm` only (`confirm: false` is a dry run; their argv carries `--yes` or `--dry-run`, and the command checks `--dry-run` first; `mail_queue_flush` / `mail_queue_delete` with `all: true`, `mail_quarantine_release` with kind `virus`, `mail_setup`, `mail_domain_delete` and `mail_antispam_set` / `mail_antivirus_set` / `mail_postscreen_set` with `enabled: false` need `confirm: true` in the call: `mcp._strict`). New MCP tools state READ or WRITE explicitly; string arguments that become positional argv go in `mcp.POSITIONAL` (a leading `-` is refused), and `call_tool` parses the argv with stdout redirected. Checks that hold a change back name their override in the message (`--force-firewall`, `--force-admin`, `--i-know-snapshots-may-rotate`, `--force`).
- Global switches (`--json`, `--no-input`, `--yes`, `--force`) are accepted before or after the command (`cli.GLOBAL_FLAGS`).
- Site-specific values (addresses, share names, account names, webhook names, paths on the NAS) live in the config file; the code holds defaults only.
- Secrets (passwords, SIDs, SynoTokens, webhook headers) are never printed, logged or put on a command line. Commands with a secret go through stdin (`security -i`, `secret-tool store`, `op item edit`).
- DSM parameters are passed as Python values; `backends._encode_params` JSON-encodes them. Fields that need "a string containing JSON" are `json.dumps`ed once more by the caller.
- A failed DSM login is never retried with the same password (AutoBlock).
- Every DSM HTTP request goes through `PasswordBackend._open` (the proxy-free, pinned opener); other `urllib` calls (Synology download API, webhooks) use normal certificate verification. Exception: `discover._get()` (discovery and the Web Assistant check in `setup` / `doctor`) sends nothing secret: a plain HTTP/1.0 GET on a socket with a whole-request deadline and a 64 KB cap, no certificate checks or pins, no proxies, no redirects; so only plain-HTTP Web Assistant answers count (`web_assistant_at` never reads the pinned https origin).

## Adding an incident item or fix

1. Read what you need in `incident.gather` (read-only methods only; `commands.is_read_method` must accept them, `tests/incident_check.py` asserts the audit and `--dry-run` send nothing else).
2. Add the verdict in `incident.evaluate` (`item(id, PASS|WARN|FAIL|SKIP, detail, hint, fix_name)`); SKIP with the reason when the API is missing or unknown.
3. For a fix: build a `_change(...)` in `incident.plan` with the exact calls, an `apply` if it is more than sending those calls, and a `verify` that reads the state back. Add its name to `FIX_ORDER` and its DSM menu path to `UI`.
4. Extend `FakeNas` in `tests/incident_check.py`, then update the tables in `README.md`, `skills/synology-ransomware-response/SKILL.md`, `docs/HARDENING.md` and `docs/DSM-API-NOTES.md`.

## Tests

```bash
tests/run_offline.sh     # every offline check, with python3 and Python 3.8 (`uv python find 3.8`)
tests/smoke_live.sh      # read-only commands against the NAS in your config (optional)
NAS_E2E_LIVE=1 python3 tests/update_pack_e2e_check.py   # Update-pack flow with Synology's real API/CDN and packs into a fake DSM (optional, no NAS)
```

## Technical facts worth knowing before touching DSM

- AutoBlock (DSM default): 10 failed sign-ins in 5 minutes block the source address, often permanently.
- The SynoToken is accepted only as a URL query parameter; DSM answers 119 otherwise.
- `SYNO.Core.TaskScheduler run` runs a task only with version 2.
- On models without immutable snapshots the API still accepts the WORM lock and scheduled snapshots then stop silently.
- Applying a default-deny firewall profile drops sessions from addresses it does not allow.
- More: [docs/DSM-API-NOTES.md](docs/DSM-API-NOTES.md) and [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).
