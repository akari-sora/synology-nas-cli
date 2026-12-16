---
name: synology-nas
description: Operate a Synology NAS (DSM 7) from the command line with the `nas` CLI from synology-nas-cli - setup, doctor, status, health, disks, UPS, connection logs, packages, volumes, Tailscale, Container Manager (docker containers, compose projects), File Station files, one-off root scripts, network interface, time zone/NTP, Task Scheduler, MailPlus Server (setup, domains, DKIM, mail DNS records, mail queue, mail log, quarantine, users, licenses, anti-spam, test message), DSM upgrades, alerts and raw DSM Web API calls. Use for Synology, DSM, NAS status or health, "is my NAS ok", SMART, storage pool, Package Center, Container Manager, docker compose on the NAS, File Station, QuickConnect, AutoBlock, DSM firewall, DSM API errors 105/106/107/119/400/403/404/407/499, synowebapi, Task Scheduler on DSM, MailPlus Server, mail stuck in the queue, quarantined mail, DKIM / SPF / DMARC / MX records for a mail domain.
---

# Synology NAS through `nas`

`nas` is a Python CLI (stdlib only, Python 3.8+) and stdio MCP server for the DSM 7 Web API. Run it as `nas` (installed with `pip install -e .` or linked onto PATH) or as `bin/nas` from the repository. Every command accepts `--json` and `--no-input` (before or after the command: `nas --json status`).

## First run

```bash
nas setup --origin https://192.0.2.10:5001 --user USER --password-source op:op://VAULT/ITEM/password --allowed-network 192.0.2.0/24 --json --no-input
nas doctor --json
```

`setup` exits 3 with `{"missing": [{"field", "why", "ask_user"}]}` when a value is needed from a person (relay `ask_user`, then call `setup` again with the answer; for `"field": "otp"` pass `--otp-code CODE --trust-device`); `doctor` returns `{"checks": [{"name", "status", "detail", "next_step"}], "ok"}`. Full sequence: `docs/AGENT-RUNBOOK.md`.

## Configuration

- Config file: `$NAS_CONFIG`, else `~/.config/synology-nas-cli/config.json`. `nas config init` writes an example; `nas config show` prints the effective config (commands masked) and which credential source is active.
- `origins`: DSM URLs tried in order (first one accepting TCP within 3 s), e.g. LAN first, VPN/Tailscale second. `NAS_ORIGINS` or `--lan-origin URL,URL` override it for one run.
- `nas whoami` signs in once and prints backend, origin, credential source, session mode, account, admin flag and DSM version. It is the quickest check that config and credentials work.

## Credentials (first configured source wins)

1. `credentials.op_password` / `op_username` = `op://VAULT/ITEM/FIELD` (1Password CLI; token from `OP_SERVICE_ACCOUNT_TOKEN`, else the token file `credentials.op_token_file`, else the signed-in 1Password app).
2. `NAS_PASSWORD_COMMAND` or `credentials.password_command`: a command printing the password (Keychain `security find-generic-password -w`, `secret-tool lookup`, `pass show`, `bw get password`, PowerShell CredentialManager).
3. The OS keychain entry written by `nas login --save`.
4. `NAS_USER` + `NAS_PASSWORD`.
5. An interactive prompt when stdin is a terminal.

`NAS_CREDENTIAL_SOURCE=op|command|keychain|env|prompt` forces one. 2FA codes: `credentials.otp_command`, else `op item get --otp`, else a prompt; `nas login --trust-device` stores DSM's trusted-device token.

Sessions: by default each command signs in and out. `nas login` caches the session (mode 600) and later commands reuse it, signing in again on 106/107/119; `nas logout` ends it. `NAS_SID` + `NAS_SYNOTOKEN` reuse an existing DSM session.

## Backends

- `--backend password` (default): HTTPS with the credential chain; pins the TLS certificate SHA-256 on first use (`nas trust`, `nas trust --reset ORIGIN`) when `tls.verify` is `false`.
- `--backend chrome`: macOS only; uses a DSM tab already signed in in Google Chrome (needs View > Developer > Allow JavaScript from Apple Events). No uploads.
- `--backend local`: on the NAS as root (Task Scheduler); `synowebapi --exec`, no credentials.

## Commands

| Need | Command |
|---|---|
| Write config, sign in once, pin TLS certificate | `nas setup --origin URL --user USER --password-source SOURCE` |
| Verify config, credentials, TLS, login, DSM build, 2FA, capabilities, clock | `nas doctor` |
| Backend, origin, credential source, session, account, admin flag, DSM build | `nas whoami` |
| Model, CPU, RAM installed / usable, DSM build, SA-26:13, SA-26:18, SA-26:19, and the overall DSM-patch verdict | `nas status` |
| Disks, SMART, temperatures, pools, volumes, UPS, CPU, memory (available = free + page cache), swap | `nas health` |
| Why a pool is degraded / crashed: RAID members present vs designed, missing slots, sataN vs Drive N | `nas storage` |
| Why the NAS beeps; silence the current beep (alarm settings stay on) | `nas beep`, `nas beep off` |
| Find the NAS on the LAN; is DSM running or only Synology Web Assistant (migrate / reinstall)? | `nas discover [--subnet CIDR]` |
| Interfaces, PPPoE public address, firewall | `nas net` |
| SSH/FTP/SMB/AFP/NFS/rsync/QuickConnect/AutoBlock | `nas services` |
| Shares, packages (SA-26:14), containers, users and 2FA, scheduled tasks | `nas inventory` |
| Failed and external sign-ins | `nas logs [--since "YYYY-MM-DD HH:MM"] [--limit N] [--top N]` |
| Which machine an account signs in from (every entry of one account: time, source IP, LAN or not, to what, ok or failed) | `nas logs --user NAME [--since ...]` |
| Search shares for `*.L0CK3D`, `*.LOCK3D`, `read-me3.txt` | `nas ransom-scan [--pattern P] [--timeout SEC]` (every share the account can see) |
| Ransomware incident audit / fix / freeze / key recovery | `nas incident [--probe] [--scan] [--deep]`, `nas incident fix --dry-run`, `nas incident contain [--yes]`, `nas incident rescue --yes --capture-dir /SHARE/rescue` (see `synology-ransomware-response`) |
| Ports reachable from this machine | `nas exposure [--probe-timeout SEC]` |
| One-pass monitoring (exit 1 on warning/critical) or webhook push | `nas alert [--no-update] [--push FILE]` |
| Deploy 10-minute root monitoring task + DSM webhook on the NAS | `nas alert-deploy [--test] [--interval 10] [--webhook-item op://VAULT/ITEM]` |
| Packages | `nas pkg list\|start ID\|stop ID\|install ID [--volume /volume1]\|uninstall ID [--remove-data]\|default-volume [/volumeN]` |
| Containers, images, compose projects, container logs (Container Manager) | `nas docker ps`, `nas docker images`, `nas docker projects`, `nas docker logs CONTAINER [--lines N]`, `nas docker project get\|build\|start\|stop ID\|NAME`, `nas docker project delete ID\|NAME --yes` |
| Change a compose project's file (plan = the diff; `--yes` replaces it; then build) | `nas docker project update ID\|NAME --compose FILE [--dry-run\|--yes]`, then `nas docker project build NAME` |
| New compose project (creates the folder and missing bind-mount folders; `--no-acl` for PostgreSQL-style permission checks, as root, needs a staging folder) | `nas docker project create NAME --share-path /docker/NAME --compose FILE [--no-acl] [--stage-dir /SHARE/.nas-cli-deploy]`, then `nas docker project build NAME` |
| Files on the NAS (File Station paths) | `nas fs ls [PATH]`, `nas fs mkdir PATH`, `nas fs get PATH [LOCAL \| -o FILE]`, `nas fs get PATH LOCAL --secret` (mode 600, content never printed: `.env`, keys), `nas fs put LOCAL_FILE DEST_DIR`, `nas fs rm PATH --yes` |
| Back up a local folder tree to the NAS, prove the copy, restore it | `nas fs put -r LOCAL_DIR DEST_DIR [--jobs 2] [--dry-run]` (resume by size: run again after a stop; MD5 checked while sending; links recorded in `.nas-put-symlinks.json`), `nas fs verify -r LOCAL_DIR DEST_DIR --manifest FILE` (exit 0 only when every file's MD5 matches on both sides: the gate before deleting the local copy), `nas fs get -r NAS_DIR LOCAL_DIR` (restore; never replaces without `--force`) |
| Shared folders | `nas share` (volume, access RW/RO, recycle bin, data checksum, encryption, free space), `nas share create NAME [--desc TEXT] [--vol /volumeN] [--recycle-bin] [--no-checksum]` (plan with the exact call; `--yes` creates and reads back) |
| Firewall rules | `nas firewall` (profile, policies, rules), `nas firewall allow 8080,8443 --name web [--from 192.168.1.0/24]` (plan; `--yes` adds it to `global` and applies), `nas firewall remove web`; a change that could cut this session waits for `--force-firewall` |
| AutoBlock, account protection, trusted proxies | `nas security`, `nas security autoblock on --attempts 5 --within 10`, `nas security protection on`, `nas security trusted-proxy add 172.16.0.0/16` (plan; `--yes` applies, read back) |
| Certificates (renew, give a package its certificate) | `nas cert` (default, common name, SANs, issuer, validity, services on each), `nas cert import --key FILE --cert FILE --chain FILE [--replace ID] [--assign MailPlus-Server]` (plan; `--yes` imports, sets the previous default back, reads back), `nas cert assign ID --subscriber NAME`, `nas cert delete ID` (unused, not default). The DSM web pages need `--include-dsm`; then `nas trust --reset ORIGIN` after checking the new certificate |
| Run a script once as root (output + exit code back; the script must hold no secrets) | `nas root-exec --script FILE [--timeout S] [--stage-dir /SHARE/.nas-cli-deploy]` |
| Static IP / DHCP on a LAN interface (plan; `--yes` applies with a check on the NAS that restores the previous setup) | `nas net static IFACE IP/PREFIX --gateway GW --dns DNS [--yes]`, `nas net dhcp IFACE [--yes]` |
| Time zone, NTP, clock | `nas time`, `nas time set [--timezone ZONE] [--ntp SERVER]` |
| Task Scheduler | `nas task list`, `nas task create-root NAME --script FILE (--daily HH:MM\|--every-min N)`, `nas task run\|enable\|disable NAME\|ID`, `nas task delete NAME\|ID --yes` |
| MailPlus Server: everything in one sign-in (package, setup, cluster, SMTP/IMAP/POP3, domains, licenses, queue size, anti-spam/anti-virus, diagnosis) | `nas mail` (= `nas mail status`; exit 1 with `problems` or `errors`) |
| Mail queue, per-message mail log, quarantine, reported spam | `nas mail queue [--limit N]`, `nas mail log [--since 24h] [--limit N]`, `nas mail quarantine [virus\|content\|moderation]`, `nas mail reported [spam\|ham]` |
| Mail domains, users (activated = licensed), aliases, licenses, diagnosis, anti-spam | `nas mail domains`, `nas mail users [--domain D]`, `nas mail aliases`, `nas mail license`, `nas mail diagnose`, `nas mail security` |
| Mail writes (plan; `--dry-run` sends nothing, `--yes` applies and reads back; `--all` only with `--yes` typed on the command line, `NAS_YES` does not count) | `nas mail queue flush\|delete ID...\|--all`, `nas mail quarantine KIND release\|delete UID...`, `nas mail antispam-update` |
| Install and set up MailPlus Server (Perl, its dependency, first; setup refused when done already) | `nas pkg install MailPlus-Server`, `nas mail setup --domain example.com [--hostname mail.example.com] [--volume /volume1] --yes` |
| Mail domains, host name, licenses (plan; `--yes` applies) | `nas mail domain add NAME [--desc T]`, `nas mail domain primary\|delete NAME\|ID`, `nas mail hostname H`, `nas mail license activate\|deactivate USER...` |
| DKIM, DNS records, blacklists (reads) | `nas mail dkim DOMAIN` (the TXT record to publish), `nas mail dns DOMAIN --public-ip IP` (A, MX, SPF, DKIM, DMARC, PTR against public DNS; exit 1 unless all present), `nas mail blacklist-check` (last stored check) |
| DKIM key, filters, test message (plan; `--yes` applies) | `nas mail dkim DOMAIN --generate --enable [--selector mail]`, `nas mail antispam\|antivirus\|postscreen on\|off`, `nas mail verify spf\|dkim\|dmarc on\|off` (checks of incoming mail; `nas mail verify` reads them; DMARC needs SPF and DKIM), `nas mail send-test TO [--from ADDR]` (sendmail in a temporary root task; needs a staging folder) |
| Volume atime | `nas volume list`, `nas volume atime volume_1 noatime` |
| Tailscale package | `nas tailscale status`, `nas tailscale login-url [--force]` |
| DSM update | `nas upgrade --dry-run`, `nas upgrade` (PreCheck only), `nas upgrade --yes` (installs, reboots), `nas upgrade --install-update --yes` (Update pack for the installed build, header-verified; needs `dsm_unique`), `nas upgrade --wait-only` |
| Session & TLS certificate management | `nas login [--save] [--trust-device]`, `nas logout [--forget]`, `nas trust [--reset ORIGIN]` |
| Config management | `nas config init [--force]`, `nas config show` |
| MCP server over stdio | `nas mcp [--auto-confirm]` (`docs/MCP.md`; `incident_fix`, `docker_project_update` and the `mail_*` write tools apply with `confirm: true`, or without `confirm` on an `--auto-confirm` server; `mail_queue_flush` / `mail_queue_delete` with `all: true`, `mail_quarantine_release` with kind `virus`, `mail_setup`, `mail_domain_delete` and turning a mail filter or check off only with `confirm: true`) |
| Any API | `nas api SYNO.Core.System info --version 1`; write methods with `--allow-write` (or `--yes` / `NAS_YES=1`); several calls in one session: `nas api --batch calls.json` (`[{api, method, version, params}]`, one JSON line per call) |

Find API names and versions: `nas api SYNO.API.Info query --version 1 query=all` (or `query=SYNO.Core.Foo`). Parameters are `k=v`; values that are not valid JSON are sent as JSON strings automatically.

## Errors

| Code | Meaning |
|---|---|
| 400 | wrong account or password on `SYNO.API.Auth` (counts toward AutoBlock); invalid parameter on `SYNO.FileStation` |
| 401 | account disabled |
| 403 / 404 / 406 | 2FA code required / wrong / enforced but not enrolled (`SYNO.API.Auth`); 403 on `SYNO.FileStation` means file permission denied |
| 407 | this source address is blocked by AutoBlock (`SYNO.API.Auth`, CLI exit 5); on `SYNO.FileStation` means operation not permitted |
| 498 / 499 | DSM is installing an update / not ready after an upgrade (CLI exit 6; `nas upgrade --wait-only` waits for `dsm_upgrade_all_done`) |
| 105 | insufficient privilege (non-admin, or a call that wants `SYNO.Core.User.PasswordConfirm` or root `synowebapi`) |
| 106 / 107 / 119 | session timed out / replaced / not found; 119 on a fresh session means the SynoToken was not in the URL |
| 102 / 103 / 104 | API / method / version not available; check `SYNO.API.Info` |
| 114 / 120 | missing / invalid parameter; often JSON encoding |

## Technical facts

- AutoBlock (DSM default): 10 failed sign-ins within 5 minutes block the source address, often permanently (`expire_day 0`). The CLI reports a failed sign-in once and stops; each rerun with the same wrong password adds a failure. Unblocking: Control Panel > Security > Protection > Allow/Block List from another address, or Mode 1 reset (~4 s on the rear RESET button until 1 beep). Tailscale's DSM package in userspace mode makes every tailnet device appear as `127.0.0.1`, so a block on `127.0.0.1` locks out the whole tailnet (`incident.autoblock_allow_loopback: true` allow-lists `127.0.0.1`).
- DSM 7 APIs with `requestFormat: JSON` JSON-decode every field. A bare string can be accepted, rejected (120), or silently ignored (`SYNO.Core.Package.Uninstallation` answers success and does nothing). Fields that take "a string containing JSON" need double encoding.
- The SynoToken is accepted only as a URL query parameter.
- `synowebapi` prints a `[Line N] Exec WebAPI:` banner before its JSON.
- `SYNO.Core.TaskScheduler run` only runs a task with version 2; version 1 answers success and does nothing.
- `SYNO.Core.User set` (disable an account, change another user) answers 105 from a password session even after `PasswordConfirm`; it works as root through `synowebapi` in a one-off root Task Scheduler task. `SYNO.Core.NormalUser set` v2 changes your own password from a normal session.
- On models without immutable snapshots, turning the WORM lock on through the API is accepted and scheduled snapshots then stop silently (`nas incident` reports it as `snapshot_worm:<share>` FAIL).
- Applying a default-deny firewall profile drops sessions from addresses it does not allow, including your own if you connected through the public address.
- The connection log keeps about the last 10,000 entries; under brute force that is a few hours.
- Container Manager (Synology's Docker) refuses a bind mount whose host folder does not exist (`Bind mount failed: '/volume1/docker/x/config' does not exist`); `nas docker project create` makes them first. Folders created in a shared folder inherit its ACL, which PostgreSQL-style permission checks reject: `--no-acl` (or `synoacltool -del DIR; chmod 755 DIR` as root).
- `SYNO.Core.Package.Setting.Volume set` answered 4502 ("space not ready") on a single-volume NAS whose volume was `background_optimizing`, also as root (not a permission; cause not confirmed); install with `nas pkg install ID --volume /volumeN`.
- MailPlus Server: `nas mail log --since` maps to `Audit.TransactionLog list` `time_from`, which DSM reads only as a JSON string of unix seconds. `nas pkg install` installs Package Center dependencies first (`deppkgs` of `SYNO.Core.Package.Server list` v2); without them DSM's install task "finishes" with no package. Sender, recipients and subject in `nas mail` output come from whoever sent the mail. `nas mail setup` sends the wizard's calls (CreateWizard env_check / get_node_weight, Cluster setup, SMTP, IMAP/POP3, primary domain); the PTR of the public address is set by the ISP, not on the NAS.
- Root scripts (`root-exec`, `task create-root`, `incident --deep`) go through Task Scheduler: every DSM administrator can read their text while the task exists, so they never carry secrets (the secret check is a best-effort hint). `docker project get` and `task list` replace lines that look like secrets with a note (`--show-compose`, `--show-script`).
- Further reference: `docs/DSM-API-NOTES.md`, `docs/HARDENING.md`, `docs/TROUBLESHOOTING.md`, `docs/EXIT-CODES.md`.
