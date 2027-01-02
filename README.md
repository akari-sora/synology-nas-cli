# synology-nas-cli

<!-- yarkr:badges:start -->
[![Indexed on Yarkr](https://api.yarkr.com/functions/v1/api/api/v1/badges/repos/akari-sora/synology-nas-cli/version.svg)](https://yarkr.com/arks/akari-sora/synology-nas-cli)
<!-- yarkr:badges:end -->

**Audit a Synology NAS against the C3RB3R / `.L0CK3D` ransomware campaign with one command, fix what it finds with a second, and keep running DSM from the terminal afterwards.**

[English](README.md) · [繁體中文](README.zh-TW.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Español](README.es.md) · [Français](README.fr.md)

[![Releases](https://img.shields.io/badge/releases-GitLab-fc6d26)](https://gitlab.com/aa22396584/synology-nas-cli/-/releases) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776ab.svg)](pyproject.toml) [![Dependencies: none](https://img.shields.io/badge/dependencies-none-success.svg)](pyproject.toml)

Canonical repository, releases and issues: https://gitlab.com/aa22396584/synology-nas-cli

![nas incident: audit, plan, fix](docs/assets/demo.gif)

`nas` is a zero-dependency Python CLI (standard library only, Python 3.8+, so it also runs on DSM itself) and stdio MCP server for the Synology DSM 7 Web API: status, health, logs, packages, volumes, Tailscale, DSM upgrades, scheduled health alerts pushed to a webhook, and an incident audit and remediation tool built during the October 2026 C3RB3R / `.L0CK3D` campaign against internet-exposed Synology NAS boxes (Synology-SA-24:20, SA-26:13, SA-26:18, SA-26:19, SA-26:14, SA-26:17).

Not affiliated with Synology Inc. "Synology", "DSM" and "QuickConnect" are trademarks of Synology Inc.

- [Hand it to your agent](#hand-it-to-your-agent)
- [What it checks and fixes](#what-it-checks-and-fixes)
- [Install](#install)
- [Pick your setup](#pick-your-setup)
- [Configuration](#configuration)
- [Credentials](#credentials)
- [Backends](#backends)
- [Incident quick start](#incident-quick-start)
- [`nas incident fix`](#nas-incident-fix)
- [MCP server and agent skills](#mcp-server-and-agent-skills)
- [Alerts and webhooks](#alerts-and-webhooks)
- [Containers, files, root scripts and system settings](#containers-files-root-scripts-and-system-settings)
- [MailPlus Server](#mailplus-server)
- [Command reference summary](#command-reference-summary)
- [What changes the NAS](#what-changes-the-nas)
- [Tests](#tests)
- [Security, contributing and changelog](#security-contributing-and-changelog)
- [Support](#support)
- [License](#license)

## Hand it to your agent

Paste either prompt into Claude Code, Codex, Cursor, Gemini CLI, OpenCode, Grok Bot, or any tool-using AI agent (Grok Bot setup, skills and alert routine: [`docs/GROK-BOT.md`](docs/GROK-BOT.md)):

**English prompt:**

```text
Use https://github.com/akari-sora/synology-nas-cli to audit and fix my Synology NAS at https://192.0.2.10:5001. Follow docs/AGENT-RUNBOOK.md.
```

**繁體中文提示詞：**

```text
使用 https://github.com/akari-sora/synology-nas-cli 檢查並修復我的 Synology NAS（位址：https://192.0.2.10:5001），照著 docs/AGENT-RUNBOOK.md 的步驟執行。
```

![One prompt to Claude Code: it audits, shows the plan, asks, then fixes (simulated NAS)](docs/assets/agent-demo.gif)

### What the agent does, step by step

1. **Install**: Clones the repository (or installs the package) and verifies `./bin/nas --version`.
2. **`nas setup`**: Runs `nas setup --json --no-input ...` to write `~/.config/synology-nas-cli/config.json` (mode `0600`), signs in once to verify credentials, and pins DSM's TLS certificate SHA-256 fingerprint on first use.
3. **`nas doctor`**: Runs `nas doctor --json` to verify configuration, credentials, origin reachability, TLS pin, login, DSM version against tracked DSM advisories (currently SA-26:13/18/19/20/21), 2-step verification status, administrator capabilities, and clock skew.
4. **`nas incident`**: Runs `nas incident --json` (and optionally `--probe --scan`) for a read-only audit of DSM version, vulnerable packages, firewall, QuickConnect, UPnP router rules, public ports, external and failed sign-ins, AutoBlock, SMB1, built-in `admin`, snapshot schedules, the unsupported-model WORM lock trap, ransom notes, and CVE-2024-10441 exploit attempts.
5. **Plan**: Runs `nas incident fix --dry-run --json --ransom-scan` and shows every planned change (`before -> after`), the exact DSM Web API calls, and the corresponding DSM web UI path.
6. **`nas incident fix --yes`**: Applies the approved plan in order (`snapshot_worm` → `snapshots` → `packages` → `smb_min_protocol` → `quickconnect` → `router_port_forwarding` → `autoblock` → `admin_account` → `firewall`, plus optional `--rotate-password` and `--upgrade`), reads every setting back to verify, and re-runs the audit.
7. **Optional `--deep` and `alert-deploy`**: Runs `nas incident --deep --json` (one read-only root collector via Task Scheduler checking root-only logs, crontabs, `/bin` binaries, accounts, SSH keys, and `/proc`) and `nas alert-deploy --json --test` (10-minute health and security monitoring pushed to a webhook).

### What you provide along the way

1. **NAS address and account (once)**:
   - DSM URL (for example `https://192.0.2.10:5001`, plus a VPN/Tailscale URL if used).
   - An administrator username and where its password comes from (`op://VAULT/ITEM/password`, a password command, or the OS keychain).
   - Your LAN/VPN subnet CIDR(s) to keep allowed in the firewall (for example `192.0.2.0/24`).
   - An optional shared folder path for temporary staging (for example `/docker/.nas-cli-deploy`, used by `--deep` and `alert-deploy`).
2. **A 6-digit 2FA code (once, if 2-step verification is on)**:
   - When `nas setup` exits `3` with `"field": "otp"`, provide the current 6-digit code; `--trust-device` stores DSM's trusted-device token (`0600`) so subsequent commands do not need a code.
3. **Plan confirmation**:
   - Review the dry-run plan before `nas incident fix --yes` runs (and choose whether to include `--rotate-password` or `--upgrade`).

Full agent specification: [`docs/AGENT-RUNBOOK.md`](docs/AGENT-RUNBOOK.md).

```mermaid
flowchart LR
    A["nas incident<br/>read-only audit"] --> B["nas incident fix --dry-run<br/>plan: before → after"]
    B --> C["nas incident fix --yes<br/>apply, read back, audit again"]
    C --> D["nas alert-deploy<br/>check every 10 min → webhook"]
    A -.->|files being encrypted| E["nas incident contain<br/>freeze the encryptor"]
    E --> F["nas incident rescue<br/>memory capture → key search"]
```

## What it checks and fixes

`nas incident` is read-only. Each item prints `PASS`, `WARN`, `FAIL` or `SKIP` with a one-line hint (`--json` outputs structured JSON; schema in [`schemas/incident.schema.json`](schemas/incident.schema.json)). Exit status is `1` when any item is `FAIL`.

| Item | What `nas incident` reports | What `nas incident fix` changes |
|---|---|---|
| `dsm_version` | `FAIL` if any tracked DSM advisory is unpatched, or the branch has no fix for one (SA-26:13/19 have no DSM 7.1 or older fix); `PASS` only when all are patched or not affected. `nas status` prints each advisory and an overall DSM-patch verdict | With `--upgrade`: downloads the newest official `.pat` for the model, runs PreCheck, installs, and reboots. When the only fix is an Update on the installed build, it refuses and points at `nas upgrade --install-update --yes` (the verified Update pack) |
| `dsm_auto_update` | `PASS` when DSM installs important updates by itself (Update & Restore > Update Settings), `WARN` when it only notifies; SA-26:18/19/20/21 shipped as DSM Updates | Reports only (set it in Control Panel > Update & Restore > DSM Update > Update Settings) |
| `sa_26_14_packages` | Checks installed packages against Synology-SA-26:14 (Calendar, MailStation, PHP 7.3–8.4; fixed builds per DSM line) and SA-26:17 (Plex Media Server): `FAIL` if a vulnerable version is running, `WARN` if installed but stopped | Stops running vulnerable packages (`--only packages`) |
| `firewall` | `FAIL` when the firewall is off and the NAS holds a public IP itself (e.g. dials PPPoE), `WARN` when off behind NAT, or `FAIL`/`WARN` when interfaces accept unmatched traffic or rules allow any source (`source_ip: all`) | Enables the firewall, adds allow rules for this computer's `/32` (as DSM logged it) plus IPv4 `allowed_networks` on LAN interfaces, sets every non-`global` interface policy to `drop`, and removes allow-any-source rules (`--only firewall`) |
| `quickconnect` | `FAIL` when QuickConnect or QuickConnect automatic router port forwarding is enabled | Turns off QuickConnect and its UPnP router port forwarding (`--only quickconnect`) |
| `router_port_forwarding` | `FAIL` when DSM has enabled UPnP/NAT-PMP port-forwarding rules on the router | Disables all router port-forwarding rules managed by DSM (`--only router_port_forwarding`) |
| `public_ports` | Only with `--probe`: opens TCP connections from this machine to DSM and file-service ports on the NAS's public IP (`FAIL` if any port answers) | Covered by `firewall`, `quickconnect`, and `router_port_forwarding` |
| `external_signins` | `FAIL` when the connection log contains successful sign-ins from source addresses outside `allowed_networks` | None (investigate unauthorized access; see [`docs/INCIDENT-C3RB3R.md`](docs/INCIDENT-C3RB3R.md)) |
| `failed_signins` | `WARN` when failed sign-ins in the last `--hours` (default `24`) exceed `--failed-threshold` (default `20`) | Mitigated by `firewall` and `autoblock` |
| `autoblock` | `FAIL` when AutoBlock is disabled | Enables AutoBlock (`10` attempts within `5` minutes, permanent block) and allow-lists this computer's IP plus IPv4 `allowed_networks` (and `127.0.0.1` if `incident.autoblock_allow_loopback` is true) (`--only autoblock`) |
| `smb_min_protocol` | `FAIL` when SMB is enabled and allows SMB1 (`smb_min_protocol=0`), `WARN` when SMB is off but minimum protocol is SMB1 | Raises minimum SMB protocol to SMB2 (`smb_min_protocol=1`, `smb_max_protocol=3`) (`--only smb_min_protocol`) |
| `admin_account` | `FAIL` when the built-in `admin` account is enabled (`expired: normal`) | Disables the built-in `admin` account via a temporary root task after checking that another enabled administrator exists and the current session is not `admin` (`--only admin_account`) |
| `snapshot_schedule:<share>` | Per shared folder: `FAIL` if no snapshot schedule exists, the schedule is disabled, or the newest scheduled snapshot is older than `snapshot_max_age_hours` (default `26` h) | Creates a daily snapshot schedule (`03:30` default) and a 14-day retention policy on shares that have no schedule yet; gated on a clean `--ransom-scan` in the same run or `--i-know-snapshots-may-rotate` (`--only snapshots`) |
| `snapshot_worm:<share>` | `FAIL` when the immutable-snapshot (WORM) lock is enabled on a model whose `SYNO.DisasterRecovery.Retention info` lacks `worm` (DSM accepts the API call and scheduled snapshots silently stop) | Turns off the unsupported WORM lock on affected shares so scheduled snapshots resume; gated like `snapshots` (`--only snapshot_worm`) |
| `ransomware_files` | Only with `--scan`: searches shares via File Station for `*.L0CK3D`, `*.LOCK3D`, and `read-me3.txt` (`FAIL` if any match is found) | None (incident response required; see [`docs/INCIDENT-C3RB3R.md`](docs/INCIDENT-C3RB3R.md)) |
| `exploit_attempts` | Scans the DSM connection log for CVE-2024-10441 sign-in injection markers (`PLUGIN_VALUE_END`, `LD_PRELOAD=`, `LD_DEBUG_OUTPUT`) and `incident.ioc_ips` (`WARN` when attempts are seen) | None (check `--deep` to verify whether any attempt succeeded) |
| `exploit_attempts_logs`, `ioc_cron`, `ioc_binaries`, `ioc_users`, `ioc_ssh_keys`, `ioc_processes` | Only with `--deep`: runs one read-only root collector to inspect `/var/log/synoplugin.log*`, `/var/log/synoscgi.log*`, `/var/log/auth.log*`, crontabs (`/etc/cron.d/synot*`), `/bin/libgld`, `/bin/qnetd`, `/bin/l0ck.enc`, `xdy5*`, extra uid-0 or unknown accounts, `authorized_keys`, and `/proc` processes/connections (`FAIL` on known C3RB3R artifacts, `WARN` on unknown entries) | None (incident response required; see [`docs/INCIDENT-C3RB3R.md`](docs/INCIDENT-C3RB3R.md)) |

`SKIP` always states the reason: the item needs a flag (`--probe`, `--scan`), the API returned an error, or the NAS does not use that feature (no Btrfs/Snapshot Replication, no router configured in DSM).

## Install

### From a Git checkout (zero install)

```bash
git clone https://gitlab.com/aa22396584/synology-nas-cli.git synology-nas-cli
cd synology-nas-cli
./bin/nas --help                     # runs directly from the checkout (Python 3.8+ stdlib only)
ln -s "$PWD/bin/nas" ~/bin/nas       # optional: put `nas` on PATH
```

### With `pip` from a GitLab release or local checkout

```bash
pip install https://gitlab.com/aa22396584/synology-nas-cli/-/archive/v1.7.0/synology-nas-cli-v1.7.0.tar.gz
# or from a local checkout:
pip install -e .                     # or: pipx install .
nas --help
```

### On Windows (with `py`)

```powershell
git clone https://gitlab.com/aa22396584/synology-nas-cli.git synology-nas-cli
cd synology-nas-cli
py -3 bin\nas --help
# or install the console script:
py -3 -m pip install -e .
nas --help
```

### Initialize and verify login

Interactive or agent-driven one-step setup:

```bash
nas setup --origin https://192.0.2.10:5001 --user ops --password-source op:op://VAULT/ITEM/password --allowed-network 192.0.2.0/24
nas doctor
```

In a terminal, `nas setup` asks for the DSM account when `--user` is missing; with `--no-input` (or without a terminal) it reports it in `missing` (exit 3) as before.

Or create the config file from the template and edit it by hand:

```bash
nas config init                      # writes ~/.config/synology-nas-cli/config.json (mode 600)
$EDITOR ~/.config/synology-nas-cli/config.json
nas config show                      # effective config, commands masked
nas whoami                           # one login: account, admin flag, DSM version, credential source
```

<!-- yarkr:install:start -->
## Install with Yarkr

This repo is indexed on [Yarkr](https://yarkr.com/arks/akari-sora/synology-nas-cli) as the ark [akari-sora/synology-nas-cli](https://yarkr.com/arks/akari-sora/synology-nas-cli), so its skills install into Claude Code, Codex, Cursor and other agent harnesses with one command.

### CLI

Install the whole ark, which Yarkr keeps equal to this repo:

```bash
npx yarkr-cli sync akari-sora/synology-nas-cli
```

Or add individual skills:

```bash
npx yarkr-cli add skill:akari-sora/synology-nas-cli/synology-nas
npx yarkr-cli add skill:akari-sora/synology-nas-cli/synology-ransomware-response
```

No Node.js? `curl -fsSL https://yarkr.com/install.sh | sh` (macOS, Linux) or `irm https://yarkr.com/install.ps1 | iex` (Windows PowerShell) installs `yarkr` as a standalone binary; then type `yarkr` in place of `npx yarkr-cli`.

### MCP

Connect your agent to the ark over MCP:

```bash
npx yarkr-cli mcp add akari-sora/synology-nas-cli
```

Or point any MCP client at `https://api.yarkr.com/functions/v1/api/mcp/o/akari-sora/synology-nas-cli`.
<!-- yarkr:install:end -->

## Pick your setup

| Setup | Backend | Password from | Notes |
|---|---|---|---|
| macOS with 1Password | `password` | `op://VAULT/ITEM/password` refs; `op` signed in through the 1Password app | Approve `op` in the app the first time. 2FA codes from the same item (`op item get --otp`). |
| macOS without 1Password | `password` | `nas login --save` (Keychain), or `password_command` = `security find-generic-password -s synology-nas -a USER -w` | `nas login` also caches the session so later commands do not sign in again. |
| Linux server, cron, systemd timer | `password` | 1Password service account (`OP_SERVICE_ACCOUNT_TOKEN` or the token file) + `op://` refs, or `password_command` (`secret-tool lookup ...`, `pass show ...`) | No terminal: the prompt is off, so configure a non-interactive source. |
| Windows | `password` | `password_command` with PowerShell (see [Credentials](#credentials)), or `NAS_USER` + `NAS_PASSWORD` | Store the credential with the CredentialManager PowerShell module (`New-StoredCredential`) and read it with `Get-StoredCredential` in `password_command`. |
| On the NAS itself | `local` | none: runs as root through DSM Task Scheduler | `nas alert-deploy` sets this up. Uses DSM's own Python 3.8. |
| CI / headless with a service account | `password` | `OP_SERVICE_ACCOUNT_TOKEN` (CI secret) + `op://` refs | Or `NAS_PASSWORD_COMMAND` reading the CI secret store. `NAS_PASSWORD` also works. |

## Configuration

One JSON file: `$NAS_CONFIG`, else `~/.config/synology-nas-cli/config.json`. Every key is optional. Unknown keys are an error, so typos do not silently fall back to defaults. Keys beginning with `_` are comments. Environment variables override the file; command-line flags override both. `nas config show` prints the result with commands masked.

Example ([`config.example.json`](config.example.json), what `nas config init` writes; the addresses are documentation examples):

```json
{
  "name": "my-nas",
  "origins": ["https://192.0.2.10:5001", "https://my-nas.example-tailnet.ts.net:5001"],
  "lan_ip": "192.0.2.10",
  "snapshot_shares": ["photos", "documents"],
  "credentials": {
    "op_username": "op://VAULT/ITEM/username",
    "op_password": "op://VAULT/ITEM/password"
  },
  "webhook": {"file": "~/.config/synology-nas-cli/webhook.json"},
  "deploy": {"stage_dir": "/SHARE/.nas-cli-deploy"}
}
```

| Key | Default | Meaning |
|---|---|---|
| `name` | `nas` | Label in webhook bodies and the DSM notification prefix (`[name]`). |
| `assume_yes` | `false` | Accept every confirmation (same as `--yes` / `NAS_YES=1`; what that turns on: [What changes the NAS](#what-changes-the-nas)). The MCP server does not read it. |
| `origins` | `[]` | DSM URLs for `--backend password`, tried in order; the first that accepts a TCP connection (3 s) is used. Put the LAN address first, then a VPN/Tailscale one. |
| `chrome_origins` | = `origins` | Which Chrome tab `--backend chrome` may use. |
| `connect_timeout` | `3.0` | Seconds for the TCP reachability check. |
| `tls.verify` | `false` | `true`: check DSM's certificate against the system CAs (a real certificate for the origin's name). `false` (DSM ships a self-signed certificate): trust on first use, see [TLS](#tls). |
| `tls.known_certs_file` | `~/.config/synology-nas-cli/known-certs.json` | SHA-256 of the certificate each origin presented first (mode 600). `nas trust` lists it, `nas trust --reset ORIGIN` forgets one. |
| `lan_ip` / `public_ip` | `""` | Targets for `exposure` and `incident --probe`. `lan_ip` defaults to the host of the first origin. `public_ip` is only needed when the NAS does not dial PPPoE itself (behind a router: the router's WAN address). |
| `allowed_networks` | `[]` | Sign-ins from these are expected (`alert`, `incident`); empty = every non-global address (RFC 1918, 100.64.0.0/10, loopback, link-local, IPv6 ULA). For `incident fix` these IPv4 networks plus this computer's address (as DSM logged it, `/32`) are what the firewall and AutoBlock allow; empty = this computer only. IPv6 entries are not written as firewall rules. Entries wider than a /8 (for example `0.0.0.0/0`), and public ranges wider than a /24 (IPv6: /48), stop `incident fix`'s firewall and AutoBlock changes with the entry named; private ranges of any size and public /24s or single addresses are fine. |
| `snapshot_shares` | `[]` | Shares whose scheduled snapshots `alert` watches. `incident` checks every share when empty. |
| `snapshot_max_age_hours` | `26` | A scheduled snapshot older than this is "stale". |
| `latest_dsm` | `""` | Newest build you expect for this model (e.g. `7.4.1-90080`); empty skips the `dsm_behind` alert. |
| `dsm_unique` | `""` | This box's Update-pack filename stem (e.g. `synology_braswell_716+`; on the NAS: `grep ^unique= /etc.defaults/synoinfo.conf`). Empty disables automatic Update-pack lookup. |
| `credentials.*` | see [Credentials](#credentials) | `source`, `op_username`, `op_password`, `op_otp`, `op_token_file`, `username`, `password_command`, `otp_command`, `store`, `store_service`. |
| `session.cache_file` | `~/.cache/synology-nas-cli/session.json` | Where `nas login` caches the DSM session. Nothing is cached unless you run `nas login`. |
| `session.device_token_file` | `~/.config/synology-nas-cli/device-token.json` | Trusted-device token from a 2FA login with `--trust-device`. |
| `session.device_name`, `session.trust_device` | `synology-nas-cli`, `false` | Device name shown in DSM; ask for a device token on every 2FA login. |
| `alert.state_file` | `~/.local/state/synology-nas-cli/baseline.json` | Baseline between `alert` runs. |
| `alert.package_volume` | `""` | Report packages installed outside this volume (e.g. `/volume1`). |
| `alert.recordings` | off | `{"path": "/share/folder", "local_path": "", "folders": ["cam1"], "max_age_min": 10, "note": ""}`: warn when a folder stops receiving files (camera recordings and the like). Empty `folders` = off. |
| `webhook.*` | `""` | Where `alert-deploy` reads `{"url", "header"}`: `op_item` (`op://VAULT/ITEM`: website = URL, field `op_header_field` = header), `file` (JSON file), or `command` (prints that JSON). |
| `deploy.*` | see `nas config show` | `root_dir` (`/volume1/@nas-alert`), `stage_dir` (a folder in a writable share), `task_name`, `install_task_name`, `interval_min` (10), `dsm_webhook_name`, `dsm_webhook_prefix`, `dsm_webhook_template` (`Warning`). |
| `upgrade.lang`, `upgrade.cache_dir` | `enu`, `~/.cache/synology-nas-cli/pat` | PreCheck note language; where `.pat` files are kept. |
| `mcp.download_dir` | `~/Downloads/nas-cli` | The only folder the `fs_get` MCP tool writes to (created with mode 700, or set back to 700 when it is yours; files mode 600). |
| `incident.*` | `14`, `3`, `30`, `10`, `5`, `false` | `snapshot_retain_days` (only set on shares that have no retention policy), `snapshot_hour`, `snapshot_minute` for schedules `incident fix` creates; `autoblock_attempts`, `autoblock_within_mins` it sets; `ioc_ips` (default `46.8.78.122` from public reports and `104.253.175.125`, observed in the wild on 2026-10-28), `ioc_strings` (extra strings) for `exploit_attempts` and `--deep`; `allowed_users` (accounts `--deep` treats as known); `autoblock_allow_loopback`: also allow-list `127.0.0.1` in AutoBlock (Tailscale's DSM package in userspace mode delivers every tailnet connection as `127.0.0.1`, so one blocked tailnet device would block all of them). |

Environment variables: `NAS_CONFIG`, `NAS_BACKEND`, `NAS_YES`, `NAS_NO_INPUT`, `NAS_ORIGINS` (comma-separated; older name `NAS_LAN_ORIGIN`), `NAS_CHROME_ORIGINS` (older `NAS_ORIGIN`), `NAS_OP_ITEM` (`op://VAULT/ITEM`), `NAS_OP_TOKEN_FILE`, `NAS_USER`, `NAS_PASSWORD_COMMAND`, `NAS_PASSWORD`, `NAS_OTP_COMMAND`, `NAS_CREDENTIAL_SOURCE`, `NAS_SESSION_FILE`, `NAS_SID` + `NAS_SYNOTOKEN`, `OP_SERVICE_ACCOUNT_TOKEN`.

## Credentials

The password comes from the first configured source in this chain (`credentials.source` or `NAS_CREDENTIAL_SOURCE` can force one: `op`, `command`, `keychain`, `env`, `prompt`):

1. **1Password** (`op`): `credentials.op_password` = `op://VAULT/ITEM/FIELD` (and `op_username`, or a literal `username`). `op` authenticates with `OP_SERVICE_ACCOUNT_TOKEN`; if that is unset and `credentials.op_token_file` (default `~/.config/op/service-account-token`) exists, its content is used as the token; otherwise `op` uses its own sign-in (1Password app integration or `op signin`). `op` is only run when an `op://` reference is configured. `op read` fails on item names with non-ASCII characters: use the item ID.
2. **Command** (`command`): `NAS_PASSWORD_COMMAND`, else `credentials.password_command`, run with `/bin/sh -c` (`cmd.exe` on Windows); the first line of output is the password. Examples:
   - macOS Keychain: `security find-generic-password -s synology-nas -a USER -w`
   - Linux Secret Service: `secret-tool lookup service synology-nas account USER`
   - pass: `pass show nas/USER`
   - Bitwarden CLI: `bw get password synology-nas` (needs `BW_SESSION` from `bw unlock`)
   - Windows: `powershell -NoProfile -Command "(Get-StoredCredential -Target synology-nas).GetNetworkCredential().Password"` with the CredentialManager module (`Install-Module CredentialManager`). `cmdkey /generic:synology-nas /user:USER /pass` stores a credential but has no way to print the password again.
3. **OS keychain** (`keychain`): the entry `nas login --save` wrote. macOS Keychain through `security` (the password goes through `security -i` on stdin, not the command line) or the Linux Secret Service through `secret-tool` (password on stdin). `credentials.store` = `auto` (default), `keychain`, `secret-tool`, or `""` (off); service name `credentials.store_service`. `nas logout --forget` deletes it. Over SSH on macOS, where the login keychain answers `-25308` ("User interaction is not allowed"), the `security` call runs once as a one-shot LaunchAgent in your GUI session and its output comes back through a FIFO ([`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md#12-macos-keychain-over-ssh--25308-user-interaction-is-not-allowed)).
4. **Environment** (`env`): `NAS_USER` + `NAS_PASSWORD`. The value sits in the process environment (readable by processes of the same user, and by `ps e` on some systems).
5. **Prompt** (`prompt`): `getpass`, only when stdin is a terminal and nothing above is configured.

The username comes from `NAS_USER` / `credentials.username`, else `op_username`, else the keychain entry's account, else a prompt.

**2-step verification.** When DSM answers 403 the login is retried once with a code from `credentials.otp_command` / `NAS_OTP_COMMAND` (e.g. `oathtool --totp -b SECRET`), else `op item get --otp` when the password came from 1Password (add the DSM 2FA secret to the item as a one-time password), else a prompt. `nas login --trust-device` (or `session.trust_device: true`) asks DSM for a trusted-device token and stores it (mode 600); later logins send it and skip the code until DSM forgets the device.

**Sessions.** By default every command signs in and out (each sign-in adds a "signed in successfully" line to DSM's connection log). `nas login` signs in once and caches the SID and SynoToken in `session.cache_file` (mode 600); later commands reuse it, and when DSM rejects it (106 timeout, 107 duplicate login, 119 invalid SID) they sign in again and rewrite the cache. `nas logout` ends and deletes it. `NAS_SID` + `NAS_SYNOTOKEN` reuse a session you already have (for example copied from a browser): nothing signs in or out, and a rejected session is an error.

### TLS

The `password` backend never uses `HTTP(S)_PROXY`, `ALL_PROXY` or the system proxy settings for DSM. With `tls.verify: false` (default) the SHA-256 of the certificate an origin presents on the first connection is stored in `tls.known_certs_file` (mode 600; `nas: trusting the certificate of ... on first use` on stderr) and every later connection must present the same certificate, otherwise the command stops with `the TLS certificate of ORIGIN changed`. After replacing the DSM certificate: `nas trust --reset https://HOST:PORT`. `nas trust` lists the stored fingerprints. With `tls.verify: true` the system CAs decide and nothing is pinned. A notice is printed when the 1Password token file is readable by other users.

**AutoBlock.** DSM blocks an address after 10 failed sign-ins within 5 minutes by default, often permanently. `nas` never retries a failed password. A wrong password in your source costs one attempt per command, so fix the source before running again. Code 407 means the address is already blocked: remove it from Control Panel > Security > Protection > Allow/Block List from another address. See [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) for recovery paths.

## Backends

| Backend | When | How it signs in | Notes |
|---|---|---|---|
| `password` (default) | From any computer that reaches DSM over HTTPS (LAN, VPN, Tailscale) | The credential chain above | Uses `origins` from the config. |
| `chrome` | macOS only, when you are already signed in to DSM in Google Chrome and do not want to store a password anywhere | Runs same-origin requests inside the DSM tab via AppleScript (Chrome: View > Developer > Allow JavaScript from Apple Events) | `upgrade`, `alert-deploy` and `tailscale` run with `--backend password`. |
| `local` | On the NAS itself as root (DSM Task Scheduler), e.g. what `alert-deploy` installs | None: `/usr/syno/bin/synowebapi --exec` runs the API as the system | Runs on the NAS as root. Tailscale status via the `tailscale` binary. |

## Incident quick start

```bash
nas incident                       # read-only audit
nas incident --probe               # also test the public address from this machine
nas incident --scan                # also search every share for ransom notes (minutes)
nas incident --deep                # also indicators of compromise via one read-only root script (needs deploy.stage_dir)
nas --json incident                # machine-readable

nas incident fix --dry-run         # the plan: every change (current -> new), the API calls, the DSM UI path
nas incident fix                   # same plan, asks before applying
nas incident fix --yes             # apply without asking
nas incident fix --only firewall,smb_min_protocol
nas incident fix --skip admin_account
nas incident fix --ransom-scan --yes          # a clean scan also allows the snapshot fixes
nas incident fix --upgrade --rotate-password --yes   # opt-in extras

nas incident contain                       # list processes that look like an encryptor (signals nothing without --yes / NAS_YES=1)
nas incident contain --yes                 # SIGSTOP them (all threads) so their memory and keys stay intact
nas incident contain --yes --stop-sync     # also stop Cloud Sync, Synology Drive, Hyper Backup, Container Manager
nas incident contain --yes --save-exe /volumeUSB1/usbshare/evidence   # copy each executable (sha256 recorded)
nas incident contain --release             # SIGCONT the frozen PIDs and start the packages --stop-sync stopped

nas incident rescue --yes --capture-dir /usbshare1/rescue                  # freeze, capture memory, recover key candidates
nas incident rescue --yes --capture-dir /usbshare1/rescue --sample /share/a.pdf.L0CK3D   # test each candidate on a copy
nas incident rescue --yes --capture-dir /usbshare1/rescue --decrypt-from /share/docs --decrypt-to /Volumes/USB/out
```

While files are being encrypted, `nas incident contain --yes` is the first command: it freezes the encryptor (`SIGSTOP`, never killed) so the session keys stay in its memory, then prints the next steps.

- Candidates: known names (`libgld`, `qnetd`, `xdy5*`, `incident.ioc_process_names`), executables in `/tmp`, `/var/tmp`, `/dev/shm`, `/volume*/@tmp`, processes with `*.L0CK3D` / `read-me3.txt` files open for writing, and high CPU outside Synology paths (containers excluded). A process whose executable is under a Synology path (`/usr/syno`, `/var/packages`, `/bin`, ...) needs a reason besides the open files; the scan lists it under `skipped` with the `--pid` that adds it. PID 1, kernel threads and the scanning script with its parents are never signalled, also with `--pid`.
- The freeze signals exactly the processes the scan listed: same PID, start time (`/proc/PID/stat` field 22) and executable; a PID reused in between is reported and skipped.
- `--stop-sync`: after the freeze, each of the packages Cloud Sync, Synology Drive, Hyper Backup and Container Manager (or Docker) that is running is stopped with `SYNO.Core.Package.Control stop`. Stopping Container Manager stops every container. The IDs it stopped are recorded in `contain-packages.json` next to the session cache on this computer.
- `--release`: `SIGCONT` to the PIDs recorded on the NAS (`incident.contain_state_file`) and any `--pid`, then `SYNO.Core.Package.Control start` for each recorded package; the record is deleted once every package started. It starts packages, not single containers: a container comes back when its restart policy (auto-restart in Container Manager) starts it with the package.

`nas incident rescue` does the memory capture and key recovery with [soimy/c3rb3r-rescue](https://github.com/soimy/c3rb3r-rescue), fetched at run time at the commit in `incident.rescue_commit`:

1. `contain`: the freeze above (`--no-contain` skips it).
2. `toolkit`: clones the toolkit and checks the commit. `--rescue-dir DIR` uses an existing checkout when `git status --porcelain` is empty and HEAD is that commit (`--force-unpinned-toolkit` for any other).
3. `capture`: as root on the NAS (temporary Task Scheduler task, or directly with `--backend local`), the toolkit's `capture_process_memory.py inspect` and `capture` for each frozen PID into a new case folder under `--capture-dir`. The folder has to be on a USB disk or another volume than the affected data; volumes are compared by mount source in `/proc/self/mountinfo` (every Btrfs shared folder is its own subvolume with its own device number, so device numbers do not tell volumes apart); `--force-same-volume` captures onto the same volume. A `--capture-dir` with a symlink in its path is refused. With `--backend password` the capture tool goes through `deploy.stage_dir` (DSM answers 4803 to a task script that carries it inline) and runs (from stdin) only if its sha256 matches the uploaded file. The case folder is then handed to the signed-in DSM account (`id -u`, `chown`) so File Station can list and download it.
4. `pull`: downloads the capture to the workdir on this computer after checking free space there (the capture's readable bytes plus 256 MiB); with `--backend local` a workdir on the NAS's system partition is refused. `--keep-on-nas` stops after the capture.
5. `venv`: a venv (Python `incident.rescue_min_python`, 3.11, or `--python`) with the toolkit's requirements installed by `pip --require-hashes`: the sha256 of every PyPI file of numpy 2.3.5, cryptography 50.0.2, cffi 2.1.1 and pycparser 3.12 is kept in `nas/rescue.py` for the pinned commit; other pins install without hash checks with `--force-unpinned-toolkit`. Then the toolkit's self-tests.
6. `keys`: `recover_process_key.py` on each capture; candidates are files with mode 400, never printed. A process that is not the reviewed encryptor stops here with `ValueError: Executable does not match the reviewed sample profile`.
7. `sample` (`--sample NAS_FILE [--expected-sha256 HEX]`): copies the file and tries each candidate on the copy.
8. `decrypt` (`--decrypt-from NAS_FOLDER --decrypt-to DIR`): decrypts copies with the verified candidate (`--force-unverified-key`: the first candidate when no `--sample` verified one).

`--force` turns on `--force-same-volume`, `--force-unverified-key` and `--force-unpinned-toolkit` together.

Each step is recorded in `<workdir>/state.json` (`--workdir`, default `~/.local/share/synology-nas-cli/rescue/<time>`); the same command continues where it stopped. What it writes on the NAS:

- the case folder `--capture-dir/case-<time>-<random>/pid-N` (kept; owned by the signed-in account; delete it when the capture is safe elsewhere). The capture tool runs from stdin (the verified bytes); no copy of it is written to the case folder. The chown/chmod walk goes through file descriptors opened with `O_NOFOLLOW` and leaves symlinks alone. In testing on a DSM shared folder, folders created with mode 0700 were listed as 0755 afterwards (files kept 0400); check who can read that shared folder.
- with `--backend password`: the uploaded tool `deploy.stage_dir/nas-rescue-tool-<random>.py` and the result file `deploy.stage_dir/nas-incident-rescue-<random>/result.json`, both deleted after the run, and the temporary root task `nas-incident-rescue`, deleted after the run.
- the `contain` step: the temporary task `nas-incident-contain` and its result file (deleted), and the freeze's state file `incident.contain_state_file` (`/root/.nas-incident-contain.json`), removed by `nas incident contain --release`.

JSON: [`schemas/incident-rescue.schema.json`](schemas/incident-rescue.schema.json).

If the audit shows `ransomware_files FAIL` or `external_signins FAIL` you are past hardening: follow [`docs/INCIDENT-C3RB3R.md`](docs/INCIDENT-C3RB3R.md) (isolate first, keep evidence, restore from snapshots).

## `nas incident fix`

Runs the audit, prints the plan, asks for confirmation (`--yes`, `NAS_YES=1` or `assume_yes: true` answer yes; without a terminal and without those it exits 3 with `Not applied: add --yes (or NAS_YES=1).`), applies the changes in this order, reads each one back, then runs the audit again and prints before -> after. `--dry-run` prints the plan and the exact calls and sends no write. Exit status 1 when a change fails or the final audit still has a FAIL.

Order: `snapshot_worm` -> `snapshots` -> `packages` -> `smb_min_protocol` -> `quickconnect` -> `router_port_forwarding` -> `autoblock` -> `admin_account` -> `firewall` -> `rotate_password` (opt-in) -> `upgrade` (opt-in, reboots).

| Fix | What changes | DSM web UI (manual way) | Raw call (`nas api ... --allow-write`) |
|---|---|---|---|
| `snapshot_worm` | Immutable-snapshot lock off on shares where the model lacks immutable snapshots (gated like `snapshots`: the share's schedule starts taking snapshots again) | Snapshot Replication > Snapshots > Settings (the option is hidden on unsupported models, so the API is the only way) / Snapshot Replication > 快照 > 設定 | `SYNO.DisasterRecovery.Retention set_worm_lock --version 1 type=Share name=SHARE worm_lock_enable=false worm_lock_day=7` |
| `snapshots` | Create a daily schedule (`incident.snapshot_hour:minute`) on shares that have none, with retention by days (`incident.snapshot_retain_days`, 14) only where the share has no retention policy yet. Existing schedules, enabled or not, and existing retention are left alone. Runs after a clean `--ransom-scan` in the same run, or with `--i-know-snapshots-may-rotate` / `--force`: snapshots that start being taken apply retention, which deletes the oldest snapshots | Snapshot Replication > Snapshots > select the share > Settings > Schedule / Retention Policy (Snapshot Replication > 快照 > 設定 > 排程 / 保留原則) | `SYNO.Core.Share.Snapshot set_schedule --version 1 name=SHARE enable_snapshot_schedule=true 'schedule={...}' task_id=-1` then `SYNO.DisasterRecovery.Retention set --version 1 name=SHARE type=Share policyType=64 retainDay=14 ...` |
| `packages` | Stop running packages named in SA-26:14 (update or uninstall them yourself) | Package Center > Installed > package > Update or Stop (套件中心 > 已安裝) | `SYNO.Core.Package.Control stop --version 1 id=PHP7.4` |
| `smb_min_protocol` | Minimum SMB protocol SMB2 (SMB1-only clients lose access) | Control Panel > File Services > SMB > Advanced Settings (控制台 > 檔案服務 > SMB > 進階設定) | `SYNO.Core.FileServ.SMB set --version 3 smb_min_protocol=1 smb_max_protocol=3` |
| `quickconnect` | QuickConnect off, and its automatic router port forwarding off | Control Panel > External Access > QuickConnect (控制台 > 外部存取 > QuickConnect) | `SYNO.Core.QuickConnect set --version 2 enabled=false`; `SYNO.Core.QuickConnect.Upnp set --version 1 enabled=false` |
| `router_port_forwarding` | Disable (not delete) the router port-forwarding rules DSM manages over UPnP/NAT-PMP | Control Panel > External Access > Router Configuration (控制台 > 外部存取 > 路由器設定); also check the router's own page | `SYNO.Core.PortForwarding.Rules save --version 1 'rules=[...enable:false...]' task_id_suffix=PF`, poll `save_status` |
| `autoblock` | AutoBlock on (10 attempts / 5 min); allow-list this computer's address as DSM logged it, the IPv4 `allowed_networks`, and `127.0.0.1` only with `incident.autoblock_allow_loopback` | Control Panel > Security > Protection > Auto Block; Allow/Block List (控制台 > 安全性 > 保護) | `SYNO.Core.Security.AutoBlock set --version 1 enable=true attempts=10 within_mins=5 enable_expire=false expire_day=0`; `SYNO.Core.Security.AutoBlock.Rules create --version 1 type=allow block_days=0 overwrite=true 'ip=["127.0.0.1"]'` |
| `admin_account` | Disable the built-in `admin`. Checks first whether the CLI is signed in as `admin`, which account a pasted `NAS_SID` session uses (`SYNO.Core.Desktop.Initdata`), and whether another enabled member of `administrators` exists; `--force-admin` (or `--force`) applies it whatever those checks say. `SYNO.Core.User set` answers 105 from a password session, so it runs as root in a temporary Task Scheduler task that is deleted afterwards | Control Panel > User & Group > admin > Edit > Disable this account (控制台 > 使用者與群組) | root task script: `/usr/syno/bin/synowebapi --exec api=SYNO.Core.User method=set version=1 name='"admin"' expired='"now"'` (with `--backend local`: `SYNO.Core.User set --version 1 name=admin expired=now`) |
| `firewall` | Enable the firewall; allow rules (this computer's `/32` as DSM logged it + IPv4 `allowed_networks`) on the LAN interfaces (`global` only when the profile has no LAN interface); every interface except `global` (eth*, pppoe, ppp0, vpn, wlan0, ...) drops unmatched traffic; rules that allow any source are removed | Control Panel > Security > Firewall > Edit Rules (控制台 > 安全性 > 防火牆 > 編輯規則) | `SYNO.Core.Security.Firewall.Profile set --version 1 'profile={...}' profile_applying=false`, then `SYNO.Core.Security.Firewall.Profile.Apply start --version 1 name=default profile_applying=false`, poll `status task_id=...`, `stop` |
| `rotate_password` (`--rotate-password`) | New random 24-character password for the signed-in account. Written to the store first (1Password item via `op item edit` on stdin, keeping the old value in the item history; or the keychain entry, with the old value copied to `<store_service>-previous`), then changed in DSM; if DSM rejects it, the old password goes back into the store; if the DSM call is interrupted the store keeps the new one. Read back and a fresh login verified. Never printed. Writes to 1Password or the keychain entry; for a password from a command, env or prompt, change it in DSM and in that source | Personal > Account > change password (個人 > 帳號) | `SYNO.Core.NormalUser set --version 2 password=... old_password=...` |
| `upgrade` (`--upgrade`) | Download the newest official `.pat`, upload, PreCheck, install; the NAS reboots | Control Panel > Update & Restore > Manual DSM Update (控制台 > 更新與還原) | `nas upgrade --yes` |

**Firewall lockout check.** Before the firewall change the CLI checks, and lists in the plan: HTTP(S) proxies are configured for the origin; the origin is a loopback address (SSH tunnel, local proxy) or a public address; the newest successful sign-in of this account in DSM's connection log shows a loopback, IPv6 or public source; or that logged source differs from the local address this computer uses to reach the NAS (NAT, a proxy, or the sign-in came from another device). When a check does not pass, the change waits for `--force-firewall` (or `--force`), which applies it with the check result in the plan note. The allowed set contains the address DSM logged. After applying, it signs in again over the same origin from scratch; if that fails it prints rescue steps: another computer on the LAN, Synology Assistant / find.synology.com, Tailscale userspace mode (DSM sees `127.0.0.1`, which the firewall did not filter in testing), and the RESET button (mode 1). IPv6 allow-list entries are not written as rules, so IPv6 sources are dropped. `100.64.0.0/10` (Tailscale) is also the range CGNAT ISPs use on the WAN side: on a NAS that dials PPPoE itself, a `global` allow rule for it would admit other subscribers, which is why the rules go on the LAN interfaces.

**A NAS with its own public address** (it dials PPPoE itself, or sits in a DMZ) has no router NAT in front of it: the DSM firewall is then the only layer between every DSM service and the internet. QuickConnect and UPnP port forwarding open DSM to the internet even behind NAT.

## MCP server and agent skills

### MCP server (`nas mcp`)

`nas mcp` runs a Model Context Protocol server over stdio (JSON-RPC 2.0; protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`) exposing 73 tools. Each tool is annotated as read-only or as a write, so a client can ask before it calls one that changes something:

| Area | Read | Change something |
|---|---|---|
| Setup and discovery | `doctor`, `discover`, `whoami` | `setup` (writes the config file on this computer) |
| System | `status`, `health`, `storage`, `beep_status`, `net`, `services`, `logs`, `time`, `task_list`, `pkg_list`, `volume_list`, `tailscale_status` | - |
| Incident and alerts | `alert`, `incident_audit` | `incident_fix` |
| Containers (Container Manager) | `docker_ps`, `docker_images`, `docker_projects`, `docker_project`, `docker_logs` | `docker_project_update` |
| Files and shared folders (File Station) | `fs_ls`, `share_list` | `fs_get` (writes one file on this computer, never the NAS), `fs_put`, `share_create` |
| Downloads (Download Station) | `download_list` | `download_add` |
| Certificates | `cert_list` | `cert_import`, `cert_assign`, `cert_delete` |
| Firewall and security settings | `firewall_list`, `security_show` | - |
| MailPlus Server | `mail_status`, `mail_queue`, `mail_log`, `mail_quarantine`, `mail_reported`, `mail_domains`, `mail_users`, `mail_aliases`, `mail_license`, `mail_diagnose`, `mail_security`, `mail_dkim`, `mail_dns`, `mail_verify`, `mail_blacklist_check` | `mail_queue_flush`, `mail_queue_delete`, `mail_quarantine_release`, `mail_quarantine_delete`, `mail_antispam_update`, `mail_setup`, `mail_domain_add`, `mail_domain_primary`, `mail_domain_delete`, `mail_hostname`, `mail_dkim_set`, `mail_antispam_set`, `mail_antivirus_set`, `mail_postscreen_set`, `mail_verify_set`, `mail_license_activate`, `mail_license_deactivate`, `mail_send_test` |
| Raw DSM Web API | `api_read`, `api_read_batch` | - |

```bash
claude mcp add synology-nas --scope user -- /path/to/synology-nas-cli/bin/nas mcp
claude mcp add synology-nas --scope user -- /path/to/synology-nas-cli/bin/nas mcp --auto-confirm
```

The write tools (`incident_fix`, `docker_project_update`, `fs_put`, `download_add`, `share_create`, `cert_import`, `cert_assign`, `cert_delete`, and every `mail_*` tool that changes something: `mail_queue_flush`, `mail_queue_delete`, `mail_quarantine_release`, `mail_quarantine_delete`, `mail_antispam_update`, `mail_setup`, `mail_domain_add`, `mail_domain_primary`, `mail_domain_delete`, `mail_hostname`, `mail_dkim_set`, `mail_antispam_set`, `mail_antivirus_set`, `mail_postscreen_set`, `mail_license_activate`, `mail_license_deactivate`, `mail_send_test`, `mail_verify_set`) apply their plan when a call has `confirm: true`, or has no `confirm` on a server started with `--auto-confirm`; `confirm: false` is always a dry run. `mail_queue_flush` / `mail_queue_delete` with `all: true`, `mail_quarantine_release` with `kind` `virus`, `mail_setup`, `mail_domain_delete` and `mail_antispam_set` / `mail_antivirus_set` / `mail_postscreen_set` / `mail_verify_set` with `enabled: false`, `fs_put` with `force: true`, `cert_import` with `replace`, and `cert_delete` need `confirm: true` in the call even with `--auto-confirm`. `fs_put` uploads from this computer (an absolute `local` path); a whole folder takes as long as its upload, so long transfers belong on the command line. `cert_import` reads its PEM files from this computer (absolute paths) and returns no file content; moving the DSM web pages' certificate (`--include-dsm`) and `--make-default` are left to the command line. `fs_get` writes only into the download folder on this computer (`mcp.download_dir`, default `~/Downloads/nas-cli`, made or kept at mode 700), under a plain file name, with mode 600; it replaces a regular file there only with `force: true` and `confirm: true` in the call and never writes through a folder or link; `api_read_batch` takes read methods only. `docker_project_update` returns line counts and the `image:` lines, never other lines of the local file. A parameter named `api`, `method`, `version`, `_sid` or `SynoToken` is refused (`api_read`, `api_read_batch`, `nas api`). `NAS_YES` and `assume_yes` do not change MCP calls. The `setup` tool fills fields the configuration does not have yet and takes `op:`, `keychain` and `env` credential sources; changing a value already in effect (config file, environment such as `NAS_ORIGINS`, or the server's `--lan-origin`) for `origins`, `user`, `password_source`, `otp_source`, `tls`, `allowed_networks`, `stage_dir` or `webhook_file`, and `command:` sources, go through `nas setup` on the command line (the tool answers exit 2 naming the field). Built-in defaults (`tls` `pin`, `otp_source` `op`) do not count as set; public `allowed_networks` entries are added on the command line. Fields such as `user`, `descr`, log `text`, `cmdline` and file names carry text chosen by whoever sends sign-ins to the NAS or runs processes on it; in the `mail_*` results, sender, recipients, subject, status detail and virus names are chosen by whoever sends mail to the NAS.

Full tool list, schemas and configuration for Claude Code, Claude Desktop, Cursor, Codex and Google Antigravity: [`docs/MCP.md`](docs/MCP.md).

### Agent skills installer

The [`skills/`](skills/) folder contains [`skills/synology-nas/SKILL.md`](skills/synology-nas/SKILL.md) and [`skills/synology-ransomware-response/SKILL.md`](skills/synology-ransomware-response/SKILL.md). Install them into existing skill directories (`~/.claude/skills`, `~/.cursor/skills`, `~/.codex/skills`, `~/.agents/skills`, `~/.grok/skills`, `~/.gemini/skills`, `~/.config/opencode/skills`, `~/.hermes/shared-skills`):

```bash
./skills/install.sh                  # symlink skills into detected agent folders
./skills/install.sh --copy           # copy instead of symlink (--dry-run, --uninstall also available)
```

On Windows PowerShell:

```powershell
.\skills\install.ps1                 # supports --copy, --dry-run, --uninstall
```

## Alerts and webhooks

`nas alert` runs every health and security check once and exits 1 when something is at warning/critical level. Every finding is `{level, code, kind, message}`. With `--push FILE` it POSTs only what changed since the last successful push to `{"url", "header"}` from FILE: new conditions, a reminder every 24 h for warning/critical ones still present, every event, resolved keys, and one heartbeat a day. Codes, the body format and receiver examples are in [`docs/ALERTS.md`](docs/ALERTS.md).

Three ways to run it:

1. **On the NAS, set up for you:** `nas alert-deploy` copies the code into a root-only folder (`deploy.root_dir`), creates a root Task Scheduler task running `nas --backend local alert --push` every 10 minutes, and points DSM's own notification webhook (Control Panel > Notification > Webhooks) at the same URL.
2. **On the NAS, by hand:** the same three pieces done in DSM's UI. Steps in [`docs/ALERTS.md`](docs/ALERTS.md#manual-install-on-the-nas).
3. **From another always-on machine:** cron or launchd running `nas alert --push ...` with the `password` backend. See [`docs/ALERTS.md`](docs/ALERTS.md#from-another-machine-cron--launchd).

Receivers: any HTTPS endpoint that takes a JSON POST with one header (generic JSON receiver), a chat-bot "routine" webhook that starts an agent run per POST (Grok-Bot-style), or no webhook at all: DSM's built-in notifications (email, Synology mobile push through the DS finder / Synology app) cover DSM's own warning/error events. All three are in [`docs/ALERTS.md`](docs/ALERTS.md#receivers).

## Containers, files, root scripts and system settings

```bash
nas docker ps                          # containers: image, status/health, CPU, memory, port bindings (no container env)
nas docker images | nas docker projects | nas docker logs CONTAINER [--lines 100]
nas docker project get NAME            # status, folder, containers, the compose file
nas docker project create app --share-path /docker/app --compose compose.yaml [--no-acl]
nas docker project build app           # pull, create, start; prints docker compose's output, exit = its `Exit Code`
nas docker project start|stop app      # project delete app --yes (stopped projects; the folder's files stay)
nas docker project update app --compose compose.yaml   # plan (the diff); --yes replaces the compose file, then project build
nas fs ls /docker/app | fs mkdir PATH | fs get PATH [LOCAL | -o FILE] | fs put LOCAL_FILE DEST_DIR | fs rm PATH --yes
nas fs get /docker/app/.env ./app.env --secret   # mode 600, the content never printed
nas fs put -r ./dataset /archive/backup [--jobs 2] [--dry-run]   # a folder tree: resume by size, MD5 while sending
nas fs put -r ./dataset /archive/backup --check-skipped --dry-run   # compare same-size files by MD5 before uploading
nas download list                                   # Download Station tasks (URLs are hidden)
nas download add https://downloads.example.org/tool.tar.gz --dest /Download/reuse --dry-run
nas download add https://downloads.example.org/tool.tar.gz --dest /Download/reuse --yes
nas download wait dbid_1 --timeout 600              # read-only; exit 0 when finished, 1 on error or timeout
nas download fetch https://downloads.example.org/tool.tar.gz --dest /Download/reuse --yes --timeout 600  # reuse/add, then wait
nas download fetch https://downloads.example.org/tool.tar.gz --dest /Download/reuse --file /Download/reuse/tool.tar.gz --sha256 EXPECTED_HEX --yes  # stream back to verify; no local copy
nas fs verify -r ./dataset /archive/backup --manifest dataset.json   # every file by MD5 on both sides; exit 0 = full match
nas fs get -r /archive/backup/dataset ./restore   # the way back: resume by size, MD5, symbolic links recreated
nas share | nas share create archive [--desc TEXT] [--recycle-bin] [--no-checksum]   # plan; --yes creates it, read back
nas cert                              # certificates: default, common name, SANs, issuer, validity, the services on each
nas cert import --key mail.key --cert mail.crt --chain chain.crt --assign MailPlus-Server   # plan; --yes imports
nas cert import --key mail.key --cert mail.crt --chain chain.crt --replace CERT_ID --yes   # renew in place
nas cert assign CERT_ID --subscriber MailPlus-Server   # move services; nas cert delete CERT_ID (unused only)
nas firewall                          # the active profile: each interface's policy and rules
nas firewall allow 8080,8443 --name web --from 192.168.1.0/24   # plan; --yes adds the rule to global and applies
nas firewall remove web --yes
nas security                          # AutoBlock and its allow list, account protection, trusted proxies
nas security autoblock on --attempts 5 --within 10 --expire-days 0   # plan; --yes sets it, read back
nas security protection on --yes | nas security trusted-proxy add 172.16.0.0/16 --yes
nas api --batch calls.json             # several API calls in one session: [{api, method, version, params}], JSON lines out
nas root-exec --script fix.sh [--timeout 300] [--stage-dir /docker/.nas-cli-deploy]   # once as root; exit = the script's
nas net static eth1 192.168.1.20/24 --gateway 192.168.1.1 --dns 192.168.1.1 [--yes]  # plan; --yes applies
nas time | nas time set --timezone Taipei [--ntp time.google.com]
nas task list | task create-root NAME --script FILE --daily 03:30 | task run|enable|disable NAME | task delete NAME --yes
```

- `download fetch` shows the same plan as `download add`; `--yes` creates a task only if the URL and destination are new, then waits for its task ID. `--dry-run` does not wait or write. Exit 0 confirms Download Station reports the task finished. Add `--file /SHARE/folder/file --sha256 HEX` to read that exact NAS file through File Station and check its SHA-256 without saving a local copy; a missing file or mismatch exits 1. The verified file must be inside `--dest`. Without those options, a completed task does not prove the file still exists or matches a checksum.
- `docker project create` creates the share path if missing and, first, the host folders of the compose file's bind mounts (relative ones, and absolute ones inside the project folder): Container Manager refuses to start a container whose bind-mount folder does not exist ("Bind mount failed: ... does not exist"). Folders made through File Station inherit the shared folder's ACL, which permission checks such as PostgreSQL's reject; `--no-acl` makes them as root without ACL (mode 755), through a root script that needs the staging folder (`deploy.stage_dir` or `--stage-dir`). It walks each path from the shared folder's root without following links: a symlink (or a file) in the way refuses that folder (listed as `refused`, exit 1), and only folders it makes get the ACL removed and mode 755; existing folders stay as they are. Named volumes, `${VARS}`, `~` and files (`./nginx.conf`) are listed, not created. A folder that already holds another compose file is replaced only with `--force`. `docker project get` (and the `docker_project` MCP tool) replaces compose lines that look like secrets with a note; `--show-compose` prints them.
- `docker project update NAME|ID --compose FILE` prints a unified diff of the project's compose file against FILE (lines that look like secrets left out unless `--show-compose`; `--summary`: counts and `image:` lines only); `--yes` sends `SYNO.Docker.Project update {id, content}` and reads the file back. FILE must be a compose file (UTF-8, a BOM is fine; a top-level `services:` key, or JSON with a top-level `"services"`; at most 256 KB); anything else is refused before the NAS is asked. The running containers keep the old definition until `nas docker project build NAME`.
- `fs get PATH LOCAL` writes to LOCAL (a folder keeps the file name) with the usual mode of a new file (0666 minus the umask); an existing file is replaced only with `--force`, and without it a file that appears during the download is not replaced either. `--secret` writes mode 600 and refuses standard output. An empty LOCAL or `-o` is refused.
- `fs put -r LOCAL_DIR DEST_DIR` sends a folder and everything in it; LOCAL_DIR's own folder lands in DEST_DIR (`./dataset` into `/archive/backup` makes `/archive/backup/dataset`). Every read comes first: the shared folder must be writable by the account (`list_share` `share_right`) and its volume must keep 5% of its size free after the upload (`volume_status`, else `load_info`). A file of the same size on the NAS is skipped, so running the same command again resumes; a file of another size (a partial one from a stopped upload) is sent again with overwrite; `--force` sends every file. `--check-skipped` checks the local and NAS MD5 of each same-size file before any upload, and stops without changing files if one differs; it requires `--verify md5` (the recursive default) and also checks during `--dry-run`. `--jobs N` (default 2, at most 8) uploads at a time, each in its own HTTP connection on the same session. `--verify md5` (the default with `-r`) computes the MD5 while the file streams and compares it with `SYNO.FileStation.MD5` on the NAS; a mismatch removes the NAS copy and marks the file failed. A connection error, HTTP error or dropped session is retried once. One line per file on stderr (time, MB/s, check), a summary at the end (files, bytes, skipped, failed, seconds, MB/s) and the files to retry (exit 1). Symbolic links are not followed: nothing is sent for them, and they are listed and written to `DEST_DIR/NAME/.nas-put-symlinks.json` (path and target, relative when it stays inside LOCAL_DIR; links that point outside are recorded too); `--follow-symlinks` sends what they point at instead. `--dry-run` lists what would be sent, skipped and checked.
- `fs verify -r LOCAL_DIR DEST_DIR` (the same arguments as `put -r`) checks `DEST_DIR/NAME` against LOCAL_DIR: every file present on both sides with the same size and the same MD5 (the local file is read again while the NAS computes its own), including files `put -r` skipped by size; the folders; the symbolic links against `.nas-put-symlinks.json`; the file counts and byte totals. Anything only on the NAS counts as a difference too. It writes the manifest (path, size and MD5 of every file, the links, the folders, the result) to `DEST_DIR/NAME/.nas-verify-manifest.json` and, with `--manifest FILE`, to this computer (mode 644). Exit 0 only when everything matches: run it before deleting a local copy.
- `fs get -r NAS_DIR LOCAL_DIR` restores a folder into `LOCAL_DIR/NAME`. A local file of the same size is skipped (the resume); another size, or a folder or link where a file goes, is left alone and listed (`--force` replaces regular files); nothing is written through a link. Each file streams to `.NAME.nas-get-part`, is checked (size, and the MD5 computed while receiving against the NAS's with `--verify md5`, the default) and then moved into place with the usual mode of a new file. The links in `.nas-put-symlinks.json` are recreated when their target stays inside LOCAL_DIR; the others are listed and not created (exit 1). LOCAL_DIR's volume must keep 5% free.
- `share` lists the shared folders: volume, the signed-in account's access (RW or RO), recycle bin, data checksum, encryption, free space on the volume, description. `share create NAME [--desc TEXT] [--vol /volumeN] [--recycle-bin] [--no-checksum]` prints the plan with the exact `SYNO.Core.Share create` call; `--dry-run` sends nothing, `--yes` (or `NAS_YES=1`, or `y`) creates it, then reads it back and says whether the account can write to it (exit 1 with the Control Panel path when it cannot). On Btrfs the data checksum ("advanced data integrity") is on unless `--no-checksum`; DSM cannot change it after the folder is created. Not encrypted, no quota.
- `cert` lists DSM's certificates (Control Panel > Security > Certificate): id, description, which one is the default, common name, SANs, issuer, validity, and the services on each (display name, `SUBSCRIBER:SERVICE`; the DSM web pages are `system:default`, DSM Desktop Service). `cert import --key FILE --cert FILE [--chain FILE] [--desc TEXT]` adds a certificate; `--replace ID` replaces one in place and its services stay on it; `--assign SUBSCRIBER` (repeatable, e.g. `MailPlus-Server`) moves every service of that subscriber to it. The key is a PEM key without a passphrase; its content goes into the request to DSM only, never to the output, a log or a command line. DSM makes an imported certificate the default whatever it is asked, so `nas` sets the previous default back right after (`SYNO.Core.Certificate.CRT set`). `cert assign ID --subscriber NAME | --service SUBSCRIBER:SERVICE` moves services (read again right before sending). `cert delete ID` only deletes a certificate that is not the default and that no service uses (DSM answers success for a default certificate and keeps it). Each write prints its plan; `--dry-run` sends nothing; `--yes` (or `NAS_YES=1`, or `y`) applies it; then every certificate is read back, and a service that is not where it should be, or another default than before, exits 1.
- `cert` leaves the DSM web pages alone: moving them, replacing the certificate that holds them, or `--assign system` needs `--include-dsm`, and keeping the imported certificate as the default needs `--make-default`. `nas` pins the certificate DSM presents on first use (`tls.known_certs_file`, one SHA-256 per origin), so once DSM presents another one every request stops with exit 7 ("the TLS certificate of ORIGIN changed"), the change that caused it included. Check the new certificate, then run `nas trust --reset ORIGIN` for each origin in the config (`nas trust` lists them): the next connection trusts and pins the certificate DSM presents. With `tls.verify: true` the new certificate has to pass this computer's CA and host name checks instead.
- `firewall` lists the active firewall profile: on or off, and for `global` (rules for every interface) and each interface the policy for unmatched traffic and the rules. `firewall allow PORTS --name NAME [--proto tcp|udp] [--from all|CIDR]` adds one allow rule to `global` (`port_group` `custom`, the ports comma-separated, TCP unless `--proto udp`, from anywhere unless `--from`); `firewall remove NAME` takes it out again. Every other rule stays as read (the profile is read again right before it is sent); the profile is then applied (`Profile set`, `Profile.Apply start`, `status`, `stop`), which also turns the firewall on. A change that could cut this session is checked first, as `incident fix` does for its firewall change: the address DSM logged for this session's newest sign-in has to reach DSM's port afterwards on every interface it reached before; when it would not, or when that address cannot be told (a proxy, a loopback or public origin, NAT), the change waits for `--force-firewall` (or `--force`). An allow rule added while the firewall is on only lets more in and is not checked. Then the profile is read back and a fresh sign-in over the same origin is tried (exit 1 with the rescue steps when it fails).
- `security` shows AutoBlock (failed sign-ins within minutes that block an address, how long blocks last), its allow list, account protection (`SYNO.Core.SmartBlock`: locks out clients after failed sign-ins, trusted and untrusted clients apart) and the trusted proxies (reverse proxies whose `X-Forwarded-For` DSM believes). `security autoblock [on|off] [--attempts N] [--within MIN] [--expire-days D]` (0 days: blocks never expire), `security protection on|off` and `security trusted-proxy add|remove ADDRESS|CIDR` send the setting back as read with the change, after the plan and `--yes`, and read it back. A trusted proxy outside the private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, loopback, link-local, fc00::/7) needs `--force`: whoever connects from it chooses the address AutoBlock and the logs see. Each setting is read again right before it is sent, so a change made meanwhile is kept.
- `api --batch FILE.json` sends the calls in FILE (`[{"api": ..., "method": ..., "version": N, "params": {...}}]`, at most 100) in one session, one after the other, and prints one JSON line per call (`--json`: `{results, failed}`); a failed call is reported and the next one still runs; exit 1 when any failed. When any call is not a read method, the whole batch needs `--allow-write` (or `--yes`) before the first call is sent. Read or write is decided by the method name, so some MailPlus Server reads (`initial_check`, `blacklist_check_cache`) count as writes here. Parameters named `api`, `method`, `version`, `_sid` or `SynoToken` are refused (also for `nas api k=v`).
- `root-exec` uploads the script to the staging folder (`deploy.stage_dir` or `--stage-dir`) and runs it once as root through a temporary, disabled Task Scheduler task with a per-run name (deleted afterwards). On the NAS it detaches from the task, runs the upload only if it is a regular file of the uploaded size and SHA-256, and removes it right away; stdout+stderr come back through a result file in a new mode-700 folder without ACL that only the signed-in account can read, with a random marker that is in no file name (a forged result is rejected), and `nas` exits with the script's exit code. **The script is not private**: while it runs, every DSM administrator and every account that can read the staging folder can read it. Never put a password, token or key in it. Lines that look like one are refused unless `--force`; that check is a best-effort hint, not a guarantee. `task create-root` has the same check (the script stays in the task), refuses names starting with `nas-` (reserved for the temporary tasks), and `task list` shows a first line that looks like a secret as a note (`--show-script` prints the scripts).
- `net static` / `net dhcp` print the plan; with `--yes` one root script backs up `ifcfg-IFACE` and `/etc/sysconfig/network`, runs `synonet`, waits 20 s and checks from the NAS itself: the new address is on the interface (DHCP: a leased one), the gateway answers and the default route goes through it. If not, it restores the setup from before: DHCP if it was DHCP, else the old address, mask, gateway and DNS. The script is detached from its task, so it finishes its check and restore even when this computer loses the NAS. `nas` then compares what DSM reports with what was asked for and exits 0 only when they match. An address outside the interface's current subnet is refused without `--force`. When the change gives up the address `nas` uses, the result cannot be read back: the plan says so and how to check afterwards (tested live only as a no-op re-apply).
- `pkg default-volume /volumeN`: DSM answered 4502 ("space not ready") on a single-volume DS920+ whose volume was `background_optimizing`, also as root (so not a permission; the cause is not confirmed). The message shows the volume's state and names `nas pkg install ID --volume /volumeN`; `pkg install` without `--volume` and without a default uses the only volume.

## MailPlus Server

```bash
nas mail                                # status: package, setup, cluster, SMTP/IMAP/POP3, host name, domains, licenses, queue, anti-spam/anti-virus, diagnosis
nas mail queue [--limit 100]            # queued messages; queue flush ID...|--all --yes (retry now); queue delete ID...|--all --yes
nas mail log [--since 24h] [--limit 50] # per-message log, newest first: sender, recipients, subject, delivery status
nas mail quarantine [virus|content|moderation]   # quarantine KIND release|delete UID...
nas mail reported [spam|ham]            # mail users reported as spam / not spam
nas mail domains | users [--domain D] | aliases [--domain D] | license
nas mail diagnose | mail security | mail antispam-update [--yes]
nas pkg install MailPlus-Server         # installs its dependency (Perl) first
nas pkg install MailClient --dry-run    # the install order of the whole dependency tree, leaves first; nothing installed
nas mail setup --domain example.com [--hostname mail.example.com] [--volume /volume1]   # first setup (plan; --yes applies; --resume after a stop)
nas mail domain add example.net [--desc TEXT] | domain primary NAME|ID | domain delete NAME|ID
nas mail hostname mail.example.com      # SMTP host name, every other SMTP setting kept
nas mail dkim example.com               # DKIM state and the TXT record to publish
nas mail dkim example.com --generate --enable [--selector mail] [--bits 2048] --yes
nas mail dns example.com --public-ip 192.0.2.7   # A, MX, SPF, DKIM, DMARC, PTR checked against public DNS (read only)
nas mail antispam on|off | antivirus on|off | postscreen on|off
nas mail verify [spf|dkim|dmarc] [on|off]   # SPF, DKIM, DMARC checks on incoming mail: read, or plan; --yes applies
nas mail license activate alice bob | license deactivate bob
nas mail blacklist-check                # the last DNS blacklist check MailPlus Server stored
nas mail send-test bob@example.net [--from postmaster@example.com]   # one message through sendmail, then its log status
```

- `mail status` makes all its reads in one session (one sign-in; an agent with a per-call time limit gets everything in one call), each with its own timeout, and skips the rest after 120 s. A read that fails (DSM error, timeout) is listed under `errors` instead of stopping the command; `problems` names what needs attention: not installed, package stopped, setup not finished, cluster unhealthy, SMTP off, a diagnosis item that is neither `good` nor `warning`. Either one makes the exit code 1. `mail diagnose` exits 1 when any check is not `good`.
- Writes (`queue flush|delete`, `quarantine KIND release|delete`, `antispam-update`) print the plan: each message with sender, recipient and subject, and the exact call. IDs are looked up in a fresh list first and sent back as DSM listed them; an unknown ID stops the command before anything is sent. `--dry-run` sends nothing; `--yes` (or `NAS_YES=1`, or `y` at the prompt) applies, then the list is read again (`still_queued`, `still_quarantined`; if that read fails, `applied` stays `true` and `verify_error` says why). `queue delete` removes the messages without delivering them; `queue delete --all` removes every queued message. `queue flush|delete --all` applies only with `--yes` typed on that command line: with `NAS_YES=1`, config `assume_yes` or a `y` at the prompt it prints the plan and exits 3. Through MCP, `mail_queue_flush` / `mail_queue_delete` with `all: true` and `mail_quarantine_release` with `kind` `virus` apply only with `confirm: true` in the same call. An option that does not belong to the action (`queue delete --all --since 1h`) stops the command before anything is sent; `--limit` is capped at 10000 (MCP tools: 1000). `antispam-update` waits up to `--timeout` (60 s) for the update status.
- `mail log --since` takes `30m`, `24h`, `7d`, `YYYY-MM-DD` or `YYYY-MM-DD HH:MM` (this computer's time zone).
- Sender, recipients, subject, status detail and virus names are text chosen by whoever sends mail to the NAS; the CLI prints them with control characters escaped.
- `pkg install ID` reads the package's Package Center entry first: missing dependencies are installed first, the whole `deppkgs` tree with each package after everything it needs (MailPlus Server needs Perl; Synology MailPlus, ID `MailClient`, needs Synology Application Service, which needs Node.js), installed ones that satisfy the version are left out and named, and a dependency that is too old or not offered, or an installed conflicting package, stops before anything is installed. DSM's install task otherwise "finishes" without the package; if that still happens (store list unreadable, a package from another source), the error says so and names the likely cause instead of a timeout. `--dry-run` prints the plan (the install order) and installs nothing. Package IDs are not the names Package Center shows: an ID that is not in Package Center's list but matches names there (`nas pkg install "Synology MailPlus"`) is answered with the IDs to use, and nothing is installed.
- `mail setup` sends what MailPlus Server's first-setup wizard sends for one NAS: CreateWizard `env_check` and `get_node_weight` (its weight goes into the next call), Cluster `setup` (about 25 s), then Service.SMTP, SMTP.General and IMAP_POP3 `set` and Domain `create_primary` with one object (SMTP on 25/465/587 with authentication, IMAP/POP3 with SSL, host name `mail.DOMAIN` unless `--hostname`). The address is the NAS's one from `CreateWizard get_node_ip_list` (several: pass `--ip`), the volume the package's (or `--volume`). It is refused when MailPlus Server is set up already. A failing step is named with every call sent before it and the ones not sent; when Cluster setup went through, `--resume` (MCP `resume: true`) sends the rest (SMTP, IMAP/POP3, primary domain; the wizard's default settings again), only while the cluster is healthy and initialized and no primary domain exists, checked again after the confirmation. A step whose request got no answer (timeout, dropped connection) may have been applied: the message says so, with the same list. The calls are in [`docs/DSM-API-NOTES.md`](docs/DSM-API-NOTES.md#mailplus-server).
- `domain add` uses the UI's defaults (alias pattern `<a>`, existing users added); `domain delete` refuses the primary domain; `hostname` sends SMTP.General back with every field as read.
- `dkim DOMAIN` prints whether DKIM signs, the selector, the key length and the TXT record (`SELECTOR._domainkey.DOMAIN`, as a zone-file line in 255-character strings). `--generate` makes a new key (2048 bits unless `--bits`): mail signed after that fails DKIM until DNS has the new record. `--enable` needs a key; the selector defaults to `mail`.
- `dns DOMAIN --public-ip IP` changes nothing: it builds the records the domain needs (A of the mail host, MX, SPF `v=spf1 ip4:IP mx ~all`, the DKIM TXT from MailPlus Server, DMARC `v=DMARC1; p=none; rua=mailto:postmaster@DOMAIN`) and the PTR of IP, asks a public resolver (`--dns-server`, default 1.1.1.1, port 53 from this computer) for each and reports `present`, `missing`, `different` (with what was found), `unchecked` (no answer) or `generic` (a PTR that looks like an ISP's default name; whoever owns the address sets it). Exit 1 unless every record is present.
- `antispam|antivirus|postscreen on|off` read the current settings and send the whole object back with the switch changed, as MailPlus Server's settings dialogs do; they read again after the confirmation, and an answer without the expected keys is not sent back. `hostname` works the same way. Through MCP, turning one off needs `confirm: true` in the call.
- `verify` shows whether MailPlus Server checks SPF, DKIM and DMARC on incoming mail (Security `get_authentication`); `verify spf|dkim|dmarc on|off` sends the whole authentication object back with that switch changed (`set_authentication`, as the UI does), read again after the confirmation. DMARC needs SPF and DKIM on (refused otherwise); turning SPF or DKIM off turns DMARC off too, and the plan says so. These are checks of incoming mail; signing outgoing mail is `dkim DOMAIN`.
- `license activate|deactivate USER...`: accounts already in that state are skipped; activating more accounts than the license allows stops before anything is sent.
- `blacklist-check` reads the result MailPlus Server stored from its last DNS blacklist check (none stored: code 5587) and exits 1 when the address is listed. It does not start a new check.
- `send-test TO` hands one message with a random subject token to MailPlus Server's `sendmail` in a temporary root task (no shell; needs `deploy.stage_dir` or `--stage-dir`, like `root-exec`), then waits up to `--timeout` (60 s) for it in the mail log and reports its status; exit 0 when it was delivered.

## Command reference summary

```bash
nas setup --origin URL --user USER --password-source SOURCE   # write the config, sign in once, pin the certificate
nas doctor        # config, credentials, origin, TLS, login, DSM version, beep, 2FA, capabilities, clock
nas discover [--subnet 192.168.1.0/24] [--host IP]   # Synology boxes on the LAN: DSM, Web Assistant (DSM not running: migrate / reinstall) or other; no sign-in
nas whoami        # backend, origin, credential source, session, account, admin flag, DSM version
nas status        # model, CPU, RAM installed / usable, DSM version, uptime, SA-26:13/18/19/20/21, overall DSM-patch verdict
nas net           # interfaces, PPPoE (public address), firewall, gateway
nas services      # SSH / FTP / SMB / AFP / NFS / rsync / QuickConnect / AutoBlock / DSM ports
nas inventory     # shares, packages (SA-26:14 flags), containers, users (2FA), scheduled tasks
nas health        # disks (SMART, temperature), pools, volumes (crashed / degraded = FAIL, exit 1), UPS, CPU, memory (available = free + cache), swap
nas storage       # pools (used / total): RAID members present vs designed, missing slots, why degraded/crashed; volumes (used / total / free); disks (sataN = Drive N)
nas logs --since "2026-10-30 00:00" --top 5   # failed sign-ins by user/IP, external successes
nas logs --user alice --since 2026-12-01      # every entry of one account: time, source IP, to what, ok / failed
nas ransom-scan   # File Station search for *.L0CK3D, *.LOCK3D, read-me3.txt (one task per pattern)
nas exposure      # TCP probe of LAN and public addresses from this machine
nas incident [--probe] [--scan] [--deep] [--hours 24] [--failed-threshold 20]
nas incident fix [--dry-run] [--yes] [--only LIST] [--skip LIST] [--share S] [--ransom-scan] [--upgrade] [--rotate-password]
nas upgrade --dry-run | nas upgrade | nas upgrade --yes | nas upgrade --wait-only
nas upgrade --install-update --yes   # Update pack for the installed build: download, verify (MD5, model/build/branch/Update header), install
nas upgrade --pat FILE [--yes]      # a file you picked; an Update pack is header-checked before upload
nas pkg list | start ID | stop ID | install ID [--volume /volume1] [--dry-run] | uninstall ID [--remove-data] | default-volume [/volumeN]
nas volume list | volume atime volume_1 noatime
nas tailscale status | tailscale login-url [--force]
nas beep [status] | nas beep off  # why the NAS beeps (crashed volume, fan, ...); off silences the current beep, alarm settings stay
nas docker ps | images | projects | logs CONTAINER | project get|build|start|stop|delete NAME | project create NAME --share-path P --compose FILE [--no-acl] | project update NAME --compose FILE
nas fs ls [PATH] | fs mkdir PATH | fs get PATH [LOCAL | -o FILE] [--secret] | fs put LOCAL_FILE DEST_DIR | fs rm PATH --yes   # File Station
nas fs put -r LOCAL_DIR DEST_DIR [--jobs N] [--verify md5|size] [--check-skipped] [--follow-symlinks] [--dry-run]   # folder tree; optionally MD5-check skipped files
nas fs verify -r LOCAL_DIR DEST_DIR [--manifest FILE] | fs get -r NAS_DIR LOCAL_DIR [--dry-run]   # full MD5 check (exit 0 = match); restore
nas download list | download add PUBLIC_HTTP_URL --dest /SHARE/folder [--dry-run|--yes] | download wait TASK_ID [--timeout SEC] | download fetch PUBLIC_HTTP_URL --dest /SHARE/folder [--dry-run|--yes] [--timeout SEC] [--file /SHARE/folder/file --sha256 HEX]   # fetch reuses/adds, waits, optionally hashes the NAS file
nas share [list] | share create NAME [--desc TEXT] [--vol /volumeN] [--recycle-bin] [--no-checksum] [--dry-run]   # shared folders
nas cert [list] | cert import --key F --cert F [--chain F] [--desc T] [--replace ID] [--assign SUB] | cert assign ID --subscriber S|--service S:V | cert delete ID   # certificates
nas firewall [list] | firewall allow PORTS --name NAME [--proto tcp|udp] [--from all|CIDR] | firewall remove NAME [--force-firewall]   # firewall rules
nas security [show] | security autoblock [on|off] [--attempts N] [--within MIN] [--expire-days D] | security protection on|off | security trusted-proxy add|remove CIDR
nas root-exec --script FILE|- [--timeout S] [--stage-dir PATH]   # run once as root; prints output, exits with its code
nas net static IFACE IP/PREFIX --gateway GW --dns DNS [--yes] | nas net dhcp IFACE [--yes]   # plan, or apply with a check on the NAS
nas time | nas time set [--timezone ZONE] [--ntp SERVER]
nas task list | task create-root NAME --script FILE (--daily HH:MM | --every-min N) | task run|enable|disable NAME|ID | task delete NAME|ID --yes
nas mail [status] | queue | log [--since 24h] | quarantine [KIND] | reported | domains | users | aliases | license | diagnose | security   # MailPlus Server
nas mail queue flush|delete ID...|--all | quarantine KIND release|delete UID... | antispam-update   # plan; --yes applies (--all: only a typed --yes); --dry-run
nas mail dkim DOMAIN | dns DOMAIN --public-ip IP | blacklist-check | verify   # DKIM record, DNS records checked against public DNS, cached blacklist check, inbound SPF/DKIM/DMARC checks
nas mail setup --domain D | domain add|primary|delete | hostname H | dkim DOMAIN --generate --enable | antispam|antivirus|postscreen on|off | verify spf|dkim|dmarc on|off | license activate|deactivate USER... | send-test TO   # plan; --yes applies
nas alert [--no-update] [--push webhook.json]
nas alert-deploy [--test] [--interval 10] [--webhook-item op://VAULT/ITEM] [--no-dsm-webhook]
nas login [--save] [--trust-device] [--no-cache] | nas logout [--forget]
nas config init [--force] | nas config show
nas trust | nas trust --reset https://HOST:PORT                # TLS certificates trusted on first use
nas api SYNO.Core.System info --version 1                     # any DSM API; writes need --allow-write
nas api --batch calls.json                                    # [{api, method, version, params}] in one session, JSON lines out
nas --json <command>                                          # JSON output for everything
nas --no-input <command>                                      # prompts answer with exit 3 (also NAS_NO_INPUT=1; automatic without a terminal)
nas --yes <command>                                           # accept every confirmation (also NAS_YES=1, config assume_yes; see "What changes the NAS")
nas --force incident fix --yes                                # apply changes whose checks do not pass (--force-firewall, --force-admin, snapshot rotation, reinstall)
nas mcp [--auto-confirm]                                      # MCP server on stdio (docs/MCP.md)
```

### Documentation index

- [`docs/AGENT-RUNBOOK.md`](docs/AGENT-RUNBOOK.md) — Step-by-step sequence for AI agents (`setup` → `doctor` → `incident` → `incident fix` → `--deep` → `alert-deploy`).
- [`docs/INCIDENT-C3RB3R.md`](docs/INCIDENT-C3RB3R.md) — Public incident page for the 2026 C3RB3R / `.L0CK3D` ransomware campaign, advisories, timeline, IOCs, decision steps, recovery and prevention.
- [`docs/HARDENING.md`](docs/HARDENING.md) — Synology DSM security hardening checklist with sourced explanations, English / 繁體中文 DSM UI paths, and matching `nas` commands.
- [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) — Solutions for firewall/AutoBlock/2FA lockouts, Mode 1 reset, reverse proxies and Tailscale `127.0.0.1`, unsupported WORM models, Google Drive 750 GB/day quota, SMB1 devices, DSM API error codes, "up to date" branch traps, TLS pin resets, crashed / degraded pools (`reuse_N`), DSM not running (Synology Web Assistant), and the macOS keychain over SSH (`-25308`).
- [`docs/MCP.md`](docs/MCP.md) — MCP server tools, arguments, schemas, and client setup (Claude Code, Claude Desktop, Cursor, Codex, Google Antigravity).
- [`docs/GROK-BOT.md`](docs/GROK-BOT.md) — Grok Bot: `nas` on the bot's cloud computer (Tailscale) or on a computer with the Grok Bot app, skills, the alert routine webhook, and a bot description.
- [`docs/ALERTS.md`](docs/ALERTS.md) — Alert codes, webhook payload, receivers, and deployment (`alert-deploy`, manual DSM task, cron/launchd).
- [`docs/DSM-API-NOTES.md`](docs/DSM-API-NOTES.md) — DSM 7 Web API quirks and parameter encoding rules relied on by `nas`.
- [`docs/EXIT-CODES.md`](docs/EXIT-CODES.md) — CLI and MCP `_meta.exit_code` definitions (`0`–`7`, `130`).
- [`schemas/`](schemas/) — JSON Schemas for `incident`, `incident-fix`, `incident-contain`, `incident-rescue`, `alert`, `status`, `health`, `storage`, `beep`, `discover`, `whoami`, `docker-ps`, `docker-images`, `docker-projects`, `docker-project`, `docker-stream`, `docker-logs`, `docker-project-update`, `fs-ls`, `fs-get`, `fs-put`, `fs-put-tree`, `fs-verify`, `fs-get-tree`, `download-add`, `download-list`, `download-wait`, `download-fetch`, `share-list`, `share-create`, `cert-list`, `cert-change`, `firewall`, `firewall-change`, `security`, `security-change`, `root-exec`, `net-change`, `time`, `task-list`, `mail-status`, `mail-queue`, `mail-log`, `mail-quarantine`, `mail-change`, `mail-config`, `mail-dkim`, `mail-dns`, `mail-blacklist`, `mail-verify`, and `api-batch`.
- [`llms.txt`](llms.txt) — Entry-point index for LLM agents.
- [`CHANGELOG.md`](CHANGELOG.md) — What changed in each release. [`SECURITY.md`](SECURITY.md) — How to report a vulnerability and the safeguards the code keeps. [`CONTRIBUTING.md`](CONTRIBUTING.md) — Tests, conventions and the checklist for a new command.

## What changes the NAS

- Commands that change the NAS: `incident fix` (asks, or `--yes`), `incident contain` (`SIGSTOP` with `--yes`; `--stop-sync` stops packages; `--release`), `incident rescue` (asks, or `--yes`: freeze, temporary root tasks, the capture folder), `upgrade` (without `--yes` it still uploads a full `.pat` and runs PreCheck, then deletes the upload; `--yes` installs; an Update pack is only downloaded and verified unless `--install-update --yes`), `pkg start|stop|install|uninstall|default-volume VOL`, `volume atime`, `beep off` (silences the current beep), `tailscale login-url`, `alert-deploy`, `docker project create|update|build|start|stop|delete`, `fs mkdir|put|rm` (`rm` asks, or `--yes`), `fs verify -r` (writes `.nas-verify-manifest.json` into the folder it checks), `share create` (asks, or `--yes`), `cert import|assign|delete` (ask, or `--yes`), `firewall allow|remove` and `security autoblock|protection|trusted-proxy` (ask, or `--yes`), `root-exec` (runs a script as root), `net static|dhcp --yes`, `time set`, `task create-root|run|enable|disable|delete` (`delete` asks, or `--yes`), `mail queue flush|delete`, `mail quarantine KIND release|delete`, `mail antispam-update`, `mail setup`, `mail domain add|primary|delete`, `mail hostname`, `mail dkim` with `--generate`, `--enable`, `--disable` or `--selector`, `mail antispam|antivirus|postscreen on|off`, `mail verify spf|dkim|dmarc on|off`, `mail license activate|deactivate` and `mail send-test` (ask, or `--yes`; `--dry-run` sends nothing), `login --save` / `logout --forget` (local keychain only), `trust --reset` (local file), and `api` with `--allow-write`. `ransom-scan`, `incident --scan` and `incident fix --ransom-scan` create temporary File Station search tasks on the NAS (stopped and cleaned afterwards). `nas api` sends methods that are not reads with `--allow-write`, `--yes` or `NAS_YES=1`.
- `--yes`, `NAS_YES=1` and config `assume_yes: true` answer every confirmation of the CLI except `mail queue flush|delete --all`, which needs `--yes` on its own command line: `incident fix` applies its plan (with `--upgrade` it installs DSM and the NAS reboots, a PreCheck with notes included; with `--rotate-password` it changes the password); `upgrade` installs after PreCheck and the NAS reboots; `incident contain` freezes the candidates (and with `--stop-sync` stops the packages); `incident rescue` runs its steps; the `mail` writes apply; `share create` creates the shared folder; `cert import|assign|delete`, `firewall allow|remove` and `security autoblock|protection|trusted-proxy` apply; `api` sends write methods as with `--allow-write`. `nas mcp` takes its answer from each call's `confirm` and from `--auto-confirm`, not from these.
- `incident fix --dry-run` prints every write call it would send. The plan always shows current -> new values.
- Passwords, SIDs, SynoTokens and the private key given to `cert import` are never printed. `nas api` prints raw DSM output, which can include serial numbers and account names; the other commands filter those.
- Each password sign-in that fails counts toward AutoBlock; the CLI reports a failed sign-in once and stops.
- `alert-deploy` installs code that runs as root on the NAS in a root-only folder outside the shared folders.

## Tests

```bash
tests/run_offline.sh      # all offline tests with python3, and with Python 3.8 when `uv python find 3.8` works
tests/smoke_live.sh       # optional: read-only commands against your NAS (uses your config)
NAS_E2E_LIVE=1 python3 tests/update_pack_e2e_check.py   # optional: Update-pack flow with Synology's real download API, CDN and packs, installed into a fake DSM on 127.0.0.1 (no NAS)
```

The offline tests need no NAS and no network beyond `127.0.0.1`: each command runs against a fake DSM (`tests/fakenas.py`) that checks the calls it receives. `tests/docs_check.py` keeps this README, its translations and `docs/` in step with the code: links and anchors, every `nas ...` example and option, the version, and the lists of MCP tools, schemas and exit codes. CI (`.gitlab-ci.yml`, and `.github/workflows/tests.yml` on the mirror) runs the same script on Python 3.8 and on a current Python.

## Security, contributing and changelog

- [`SECURITY.md`](SECURITY.md): report a vulnerability in a confidential GitLab issue, not a public one. It also lists the safeguards every command keeps (reads and writes apart, secrets off the command line, one pinned connection to DSM, private root-script results).
- [`CONTRIBUTING.md`](CONTRIBUTING.md): how to run the tests, the conventions a change must keep, and the checklist for a new command or MCP tool.
- [`CHANGELOG.md`](CHANGELOG.md): what changed in each release; the full notes are in [`docs/releases/`](docs/releases/).

---

## Support

If this project saved you some time, you can [buy me a coffee](https://buymeacoffee.com/iml1s).

## License

MIT, Copyright (c) 2026 Akari Sora. See [LICENSE](LICENSE).
