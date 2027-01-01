# Changelog

## Unreleased

- GitHub mirror CI runs only this repository's offline tests on Python 3.8 and 3.13 after a main-branch push or a manual start. It has read-only repository access and contacts no NAS.
- `nas download fetch --file /SHARE/folder/file --sha256 HEX` verifies the completed NAS file by streaming it through File Station without a local copy. A missing file, changed task destination or checksum mismatch exits 1. The JSON result includes the expected and observed hash.
- `nas download fetch URL --dest /SHARE/folder [--timeout SEC]` combines the existing plan/create-or-reuse step with a read-only completion wait. It creates a task only with `--yes`, reports a failed or timed-out task as exit 1, and keeps the URL out of output. JSON has a `download-fetch` schema.
- `nas download wait TASK_ID [--timeout SEC]` polls one Download Station task without exposing its URL. Exit 0 means finished, exit 1 means the task failed or the wait timed out (default 600 seconds); `--timeout 0` checks once.
- `nas download list|add` and MCP `download_list` / `download_add` manage public HTTP(S) Download Station tasks. `add` plans first, avoids an existing URL and destination, and checks the task list after creation; URLs stay out of output.
- `nas fs verify -r` and `nas fs get -r` now ignore CLI-generated verification manifests in nested folders when checking or restoring a parent folder.
- `nas fs put -r` now creates all destination folders before its upload workers and sends `create_parents=false`. A live DSM 7 test found that concurrent uploads into a new folder could otherwise return 414 (already exists) for one of the files.
- `nas fs put -r --check-skipped` (and MCP `fs_put` `check_skipped`) compares same-size local and NAS files by MD5 before uploading. A mismatch stops the run without replacing anything; the plan and JSON summary show how many skipped files were checked.
- `nas ransom-scan` now stops and cleans up search tasks if a later pattern fails to start, reports cleanup failures, rejects blank patterns, and searches duplicate patterns only once. Offline regressions cover partial failure and authentication errors during cleanup.

What changed in each release of `nas`, newest first. Each entry is a summary; the full notes (commands, fixes, what was verified and on which hardware, known limitations) are in [`docs/releases/`](docs/releases/) from 1.4.0 on and on the [GitLab releases page](https://gitlab.com/aa22396584/synology-nas-cli/-/releases) for every version.

Version numbers are MAJOR.MINOR.PATCH: so far a new command, MCP tool or output field has raised the minor version and a fix the patch version. The `--json` outputs are described by the JSON Schemas in [`schemas/`](schemas/).

## Unreleased

### Added

- Track Synology-SA-26:20 and SA-26:21 in `nas status`, `doctor`, `incident` and `alert`. DSM 7.4.1-90080 Update 1 is now reported as needing Update 2; the JSON status includes both advisory verdicts and the verified Update-pack target is raised accordingly.
- `nas logs --user NAME` (MCP `logs` `user`): every connection-log entry of one account (case-insensitive, the spellings seen in `matched`) with its time, source IP (LAN or not), what it signed in to (also on DSM's failure lines), the method, ok or failed, and a count per source IP: which machine someone uses. The account and its source are read from DSM's own last `] from [` field, so an account name typed to look like another account or a LAN source is not counted; `fail` inside a bracketed field (a share name) is not a failure.
- **`nas cert`**: `list` (every DSM certificate: default, common name, SANs, issuer, validity, the services on each), `import --key FILE --cert FILE [--chain FILE] [--desc TEXT] [--replace ID] [--assign SUBSCRIBER]` (a new certificate, or one replaced in place; DSM makes an imported certificate the default, so the previous default is set back and read back; `--assign` moves every service of a subscriber such as `MailPlus-Server`), `assign ID --subscriber NAME | --service SUBSCRIBER:SERVICE` and `delete ID` (refused for the default and for a certificate a service uses; a certificate DSM keeps after answering success is reported). Each write prints its plan, applies with `--yes` and reads every certificate back. The DSM web pages and the default change only with `--include-dsm` / `--make-default`, with a note on the pinned certificate and `nas trust --reset`. The key file's content is never printed.
- **4 new MCP tools**: `cert_list`, `cert_import`, `cert_assign`, `cert_delete` (`cert_import` with `replace` and `cert_delete` need `confirm: true` in the call).
- `PasswordBackend.upload_files`: one multipart request with form fields and several files.
- `nas pkg install --dry-run`: the plan (install order) without installing.
- **`nas firewall`**: `list` (the active profile, each interface's policy and rules), `allow PORTS --name NAME [--proto tcp|udp] [--from all|CIDR]` and `remove NAME` (one custom rule in `global`, every other rule as read, the profile applied and read back, a fresh sign-in tried). A change that could drop the address DSM sees for this session waits for `--force-firewall`.
- **`nas security`**: `show` (AutoBlock and its allow list, account protection, trusted proxies), `autoblock [on|off] [--attempts N] [--within MIN] [--expire-days D]`, `protection on|off`, `trusted-proxy add|remove CIDR` (plan, `--yes`, read back).
- MCP: `firewall_list` and `security_show` (read), 71 tools in total.

### Fixed

- The offline MailPlus send-test fixture now uses the current time, so its log entry stays inside the ten-minute lookup window.
- `nas pkg install` resolves the whole dependency tree (it stopped at three levels: "dependencies nested deeper than 3 levels", seen with MailClient -> SynologyApplicationService -> Node.js_v26) and installs it leaves first; installed dependencies that satisfy the version are named in the plan. An ID that is a Package Center name ("Synology MailPlus") is answered with the matching IDs (`MailClient`).
- Pre-push guard: it now also scans annotated tag messages, added file paths and merge resolutions, matches case-insensitively, accepts a patterns file with CRLF line ends, and no longer skips an added line that starts with `++ `.
- Pre-push guard: it now also matches each pushed commit's author name, author email, committer name and committer email, and an annotated tag's tagger name and email, as recorded in the objects (not through `.mailmap`), against the patterns; a match refuses the push naming the commit or tag and the field, never the value. Before, a personal address in a commit's author or committer could be pushed although it was in the patterns file. Reinstall the hook (`tools/install-pre-push-guard.sh`) to get it.

## 1.7.0 (2026-12-15)

Folder trees onto the NAS and back, with a content check and a proof before the local copy goes; shared folders. Full notes: [`docs/releases/1.7.0.md`](docs/releases/1.7.0.md).

### Added

- **`nas fs put -r LOCAL_DIR DEST_DIR`**: every read first (writable share, 5% of the volume kept free), resume by size, a partial file sent again, `--jobs N` uploads at a time, MD5 computed while the file streams and checked against the NAS's, symbolic links recorded in `.nas-put-symlinks.json`, `--dry-run`. The NAS checks one file while the next uploads (at most `--jobs` checks at once), so upload and check no longer add up. Only an MD5 that differs removes the NAS copy; files left at full size without a matching MD5 are listed apart with `nas fs verify -r`, also when the run is stopped with Ctrl-C.
- **`nas fs verify -r`** (every file by MD5 on both sides, links, counts, a manifest on the NAS and with `--manifest FILE` locally; exit 0 only on a full match) and **`nas fs get -r`** (restore with resume, MD5 check, links recreated only inside LOCAL_DIR).
- **`nas share [list]`** and **`nas share create NAME`** (plan, `--dry-run`, read-back, data checksum on Btrfs unless `--no-checksum`).
- **3 new MCP tools**, 65 in total: `fs_put`, `share_list`, `share_create`.
- `tools/install-pre-push-guard.sh`: an opt-in `pre-push` hook against private patterns kept outside the repository.
- `tests/docs_check.py`, run by `tests/run_offline.sh`: relative links and heading anchors resolve; every literal `nas ...` line in a code block parses with the real argument parser; every option named in the docs exists; the version is the same in `pyproject.toml`, `nas/__init__.py` and the install commands; the MCP tool lists, the JSON Schema lists, the exit-code table, the module layout in `CLAUDE.md`, the README table of contents and the language links cover what is in the repository.
- `SECURITY.md`, `CONTRIBUTING.md` and this changelog.
- CI: `.gitlab-ci.yml` and `.github/workflows/tests.yml` run `tests/run_offline.sh` on Python 3.8 and on a current Python.
- `pyproject.toml`: project URLs, keywords and classifiers.

### Changed

- **`nas storage`** prints used / total / free and adds `used_bytes`, `total_bytes`, `free`, `free_bytes` to the JSON.
- README: the 65 MCP tools are a table by area and by whether they read or change something (before: one paragraph of names); the table of contents lists every section. The same table is in the seven translations.
- `llms.txt`: all eight README languages, advisories SA-26:17 / 18 / 19, exit code 130 and the later troubleshooting sections are listed.

### Fixed

- `nas discover`, `nas setup` and `nas doctor` report a request that ran out of time as `timeout: ...` on every Python version. On Python 3.10 and newer the text began with `TimeoutError: ...`, on 3.8 and 3.9 with `timeout: ...`; `tests/discover_check.py` failed on 3.10+ because of it.
- `tests/security_check.py`: the check that the root-script result folder is private (mode 700, file mode 600) looked at the file before the download instead of after it, so it failed now and then (6 of 12 runs on Python 3.8 in one measurement) without anything being wrong in `nas`.

## 1.6.0 (2026-12-14)

MailPlus Server through the CLI and MCP. Full notes: [`docs/releases/1.6.0.md`](docs/releases/1.6.0.md).

- **`nas mail`**: `status` (everything in one session), reads (`queue`, `log`, `quarantine`, `reported`, `domains`, `users`, `aliases`, `license`, `diagnose`, `security`), writes that print their plan first (`queue flush|delete`, `quarantine KIND release|delete`, `antispam-update`), and first setup and configuration (`setup`, `domain`, `hostname`, `dkim`, `dns`, `antispam`, `antivirus`, `postscreen`, `verify`, `license`, `blacklist-check`, `send-test`).
- **`nas docker project update`** (a diff as the plan), **`nas fs get PATH LOCAL`**, **`nas api --batch`**.
- **36 new MCP tools**, 62 in total; the write tools take `confirm`.
- **Security**: a parameter named `api`, `method`, `version`, `_sid` or `SynoToken` is refused by every backend (before, `api_read` with `params: {"method": "set"}` sent a write checked as a read). MCP string arguments that become positional arguments may not start with `-`.
- **Fixed**: `nas pkg install` installs dependencies first (a missing dependency made DSM report `finished` without the package).

## 1.5.0 (2026-12-12)

Container Manager, File Station, root scripts and system settings. Full notes: [`docs/releases/1.5.0.md`](docs/releases/1.5.0.md).

- **New commands**: `nas docker` (containers, images, compose projects, logs; `project create` makes missing bind-mount folders), `nas fs` (`ls`, `mkdir`, `get`, `put`, `rm`), `nas root-exec`, `nas net static|dhcp` (with a restore of the previous setup), `nas time`, `nas task`.
- **Security** (from an independent review; nothing critical or high): root-script results go to a new private folder and can no longer be forged by whoever can write the staging folder; `--backend local` passes the program on stdin; text from the NAS is cleaned before it reaches the terminal.
- **Fixed**: `nas health` memory figures, `nas status` CPU and RAM, `nas pkg install` without a default volume.

## 1.4.0 (2026-12-11)

Field fixes from recovering a NAS whose disks came from another model. Full notes: [`docs/releases/1.4.0.md`](docs/releases/1.4.0.md).

- **New commands**: `nas storage` (pools with members present vs designed), `nas beep [status|off]`, `nas discover` (finds Synology boxes on the LAN and tells DSM from Web Assistant, without signing in).
- `nas setup` and `nas doctor` say so when Synology Web Assistant answers instead of DSM.
- The macOS keychain works over SSH (error -25308).
- **Fixed**: `nas health` and `nas volume list` on null DSM fields; crashed and degraded pools are FAIL and `nas health` exits 1.

## 1.3.1 (2026-11-27)

- **Fixed**: NVMe SSDs no longer raise false `disk_power_cycled` alerts. The SMART power-cycle count is matched by attribute name, not by ID (DSM reports NVMe Power On Hours as attribute 12).

## 1.3.0 (2026-11-12)

- Synology-SA-26:18 (25 CVEs) and SA-26:17 (Plex Media Server) are tracked: `nas status` gains `sa_26_18`; `nas incident`, `nas doctor` and `nas alert` include them. DSM lines an advisory does not list are `not_affected`.
- New `nas incident` item `dsm_auto_update`.
- SA-26:14 fixed builds are compared per DSM line (7.0–7.1 and 6.2 have their own).
- **Fixed**: `nas pkg list` and `nas pkg default-volume` when DSM has no default install volume.

## 1.2.0 (2026-11-12)

- Synology-SA-26:19 and SA-26:13 are reported separately in `nas status`, with the fixed release per DSM branch; the Update number counts.
- `nas upgrade` finds, downloads, verifies and (with `--install-update --yes`) installs DSM Update packs; `--pat FILE` checks a pack's header.
- New end-to-end test of the Update-pack flow against a fake DSM (`tests/update_pack_e2e_check.py`).

There is no 1.1.0 of this repository: the number was used by a private build.

## 1.0.0 (2026-10-30)

First public release: a zero-dependency Python CLI and MCP server for Synology DSM 7 with a one-command audit and fix for the 2026 C3RB3R / `.L0CK3D` ransomware campaign.

- `nas incident` and `nas incident fix` (audit, plan, apply in order, read back), `nas incident --deep` (indicators of compromise), `nas incident contain` and `nas incident rescue`.
- `nas alert` and `nas alert-deploy` (a scheduled check on the NAS that pushes changes to a webhook).
- Everyday commands: `status`, `health`, `logs`, `net`, `services`, `pkg`, `volume`, `tailscale`, `upgrade`, raw `api`.
- For agents: `--json`, `--no-input`, documented exit codes, JSON Schemas, `nas setup` / `nas doctor`, `nas mcp`, two skills, `llms.txt`.
- Credentials from 1Password, a password command, the OS keychain, the environment or a prompt; 2-step verification with trusted-device tokens; the DSM certificate pinned on first use.
