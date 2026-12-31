# `nas mcp`: MCP server

`nas mcp` speaks the Model Context Protocol over stdio: JSON-RPC 2.0, one JSON message per line on stdin, replies on stdout, diagnostics on stderr. Protocol versions: `2025-11-25` (default), `2025-06-18`, `2025-03-26`, `2024-11-05` (the client's requested version is used when listed). Capabilities: `tools` only. Methods: `initialize`, `ping`, `tools/list`, `tools/call`; notifications are accepted and ignored; a batch is answered with an error.

- One DSM session for the server's lifetime (`--backend`, `--lan-origin`, `--dsm-origin`, `--op-item`, `NAS_CONFIG` as for the CLI); it signs in again when DSM drops the session (106/107/119) and logs out at end of input. After a login, AutoBlock, unreachable or certificate error the next call opens a new session.
- Prompts answer with exit code 3 (as `--no-input`); the credential source is one that needs no typing (1Password service account, `password_command`, keychain entry from `nas login --save`, or a cached session from `nas login`). Step 1 for a new machine: the `setup` tool ([AGENT-RUNBOOK.md](AGENT-RUNBOOK.md)).
- Write tools (`incident_fix`, `docker_project_update`, `fs_put`, `share_create`, `cert_import`, `cert_assign`, `cert_delete`, `mail_queue_flush`, `mail_queue_delete`, `mail_quarantine_release`, `mail_quarantine_delete`, `mail_antispam_update`, `mail_setup`, `mail_domain_add`, `mail_domain_primary`, `mail_domain_delete`, `mail_hostname`, `mail_dkim_set`, `mail_antispam_set`, `mail_antivirus_set`, `mail_postscreen_set`, `mail_license_activate`, `mail_license_deactivate`, `mail_send_test`, `mail_verify_set`; annotated `readOnlyHint: false`, `destructiveHint: true`): `confirm: true` applies the plan; `confirm: false` is always a dry run that returns the plan; without `confirm` it applies only on a server started with `nas mcp --auto-confirm`. `mail_queue_flush` / `mail_queue_delete` with `all: true` (every queued message), `mail_quarantine_release` with `kind` `virus` (mail flagged as malware), `mail_setup`, `mail_domain_delete` and `mail_antispam_set` / `mail_antivirus_set` / `mail_postscreen_set` / `mail_verify_set` with `enabled: false`, `fs_put` with `force: true`, `cert_import` with `replace` (the old certificate and key are gone) and `cert_delete`, apply only with `confirm: true` in the call, also on an `--auto-confirm` server. `fs_get` writes one file (mode 600) on the computer running `nas mcp`, only into `mcp.download_dir` (default `~/Downloads/nas-cli`, made or kept at mode 700) under a plain file name (no `/`, `..` or absolute path); a regular file that exists there is replaced only with `force: true` and `confirm: true` in the call, and a folder or symbolic link at that name is refused (`readOnlyHint: false`, `destructiveHint: true`). `NAS_YES` and config `assume_yes` do not change MCP calls. Every other tool is annotated `readOnlyHint: true`; `discover` and `mail_dns` also `openWorldHint: true` (they talk to other hosts: LAN devices, a public DNS resolver).
- `setup` fills fields the configuration does not have yet. A value that differs from the one in effect for `origins`, `user`, `password_source`, `otp_source`, `tls`, `allowed_networks`, `stage_dir` or `webhook_file` is answered with `isError`, exit code 2, naming the field and the `nas setup` option that changes it on the command line; the same value passes. In effect means the server's configuration (defaults, config file, environment such as `NAS_ORIGINS` / `NAS_USER` / `NAS_OP_ITEM`, and `nas mcp --lan-origin`) or the config file on disk; a built-in default (`tls` `pin`, `otp_source` `op`) does not count as set, so a first setup can choose `verify` / `none`. `allowed_network` takes LAN, VPN and other private ranges; public addresses are added with `nas setup --allowed-network CIDR` on the command line (exit code 2 through MCP). It takes the credential sources `op:op://VAULT/ITEM/FIELD`, `keychain` and `env` (and `otp_source` `op` / `none`); a `command:` source is set with `nas setup --password-source command:CMD` on the command line (exit code 2 through MCP).
- Text from the NAS: some result fields hold text chosen by whoever sends sign-ins to the NAS or runs processes on it: account names (`user`), connection-log descriptions (`descr`), log lines (`text`, also what a container printed in `docker_logs`), process command lines and paths (`cmdline`, `exe`, `evidence`) and file names (ransom notes, encrypted files, `fs_ls` entries). In the `mail_*` results, `sender`, recipients (`rcpt`, `ori_rcpt`, `recipient`), `subject`, `status_detail`, `virus` and the queue fields are chosen by whoever sends mail to the NAS. Their content is data reported by the NAS. `discover` results (`title`, `server`, `hostname`, `model`) are what devices on the LAN answer.
- Result of `tools/call`: `content[0].text` is exactly the JSON `nas --json <command>` prints; `_meta.exit_code` is the CLI exit code ([EXIT-CODES.md](EXIT-CODES.md)); `isError: true` when the command failed (text = the error message). JSON Schemas for the main outputs: [`schemas/`](../schemas/).

## Tools

| Tool | Arguments | Same as | Writes |
|---|---|---|---|
| `setup` | `origin` (string or string array), `user`, `password_source` (`op:op://VAULT/ITEM/FIELD`, `keychain`, `env`), `otp_source` (`op`, `none`), `otp_code`, `trust_device` (bool), `tls` (`pin`/`verify`), `allowed_network` (string or string array), `stage_dir` (string), `webhook_file` (string) | `nas --json setup ...` | writes the config; one sign-in |
| `doctor` | - | `nas --json doctor` (includes a `beep` check) | no (one sign-in) |
| `discover` | `subnet` (string or string array), `host` (string or string array) | `nas --json discover` | no (no sign-in; HTTP GETs to devices on the LAN, TCP probe of 5000/5001 with `subnet`; `openWorldHint`) |
| `whoami` | - | `nas --json whoami` | no |
| `status` | - | `nas --json status` | no |
| `health` | - | `nas --json health` | no |
| `storage` | - | `nas --json storage` | no |
| `beep_status` | - | `nas --json beep status` | no (`nas beep off` silences the beep: command line) |
| `net` | - | `nas --json net` | no |
| `services` | - | `nas --json services` | no |
| `logs` | `since` (string), `limit` (int), `top` (int), `user` (string: also every entry of that account) | `nas --json logs` | no |
| `alert` | `window` (int), `failed_threshold` (int) | `nas --json alert --no-update` | no |
| `incident_audit` | `probe` (bool), `scan` (bool), `deep` (bool), `hours` (int), `failed_threshold` (int) | `nas --json incident` | no (`scan` creates temporary File Station search tasks; `deep` a temporary root task and one private result folder, both deleted) |
| `incident_fix` | `confirm` (bool), `only` / `skip` (string or string array of fix names), `share` (string array), `ransom_scan`, `i_know_snapshots_may_rotate`, `upgrade`, `rotate_password`, `force_firewall`, `force_admin`, `force` (bool) | `nas --json incident fix --dry-run`; with `confirm: true`, or no `confirm` and `--auto-confirm`: `... --yes` | with `confirm: true`, or no `confirm` on an `--auto-confirm` server |
| `pkg_list` | - | `nas --json pkg list` | no |
| `volume_list` | - | `nas --json volume list` | no |
| `tailscale_status` | - | `nas --json tailscale status` | no |
| `time` | - | `nas --json time` | no (`nas time set` on the command line) |
| `task_list` | - | `nas --json task list` | no (`nas task create-root\|run\|enable\|disable\|delete` on the command line) |
| `docker_ps` | - | `nas --json docker ps` | no (no container environment in the result) |
| `docker_images` | - | `nas --json docker images` | no |
| `docker_projects` | - | `nas --json docker projects` | no |
| `docker_project` | `project` (string, required: id or exact name) | `nas --json docker project get PROJECT` (compose lines that look like secrets replaced by a note; `--show-compose` is left out) | no (create, build, start, stop, delete: `nas docker project ...` on the command line) |
| `docker_project_update` | `project` (string, required: id or exact name), `compose` (string, required: a local compose file: UTF-8, a top-level `services:` key, at most 256 KB; anything else is refused), `confirm` | `nas --json docker project update PROJECT --compose FILE --summary --dry-run` / `--yes`: line counts (`hunks`, `added`, `removed`) and the `image:` lines, never other lines of the local file | replaces the project's compose file; the containers change at the next `nas docker project build` (command line) |
| `docker_logs` | `container` (string, required), `lines` (int) | `nas --json docker logs CONTAINER --lines N` | no |
| `fs_ls` | `path` (string; default `/`, the shared folders) | `nas --json fs ls PATH` | no (mkdir, rm, verify -r, get -r: `nas fs ...` on the command line) |
| `download_list` | - | `nas --json download list` | no; task URLs are hidden, with SHA-256 fingerprints instead |
| `download_add` | `url` (public HTTP(S) URL without credentials or query, required), `dest` (NAS shared folder path, required), `confirm` (bool) | `nas --json download add URL --dest /SHARE/folder --dry-run` / `--yes` | creates a Download Station task only when confirmed; reuses a task with the same URL and destination |
| `fs_put` | `local` (string, required: an absolute path on the computer running `nas mcp`), `dest` (string, required: the NAS folder it goes into), `recursive` (bool: local is a folder, which lands as `dest/NAME`), `jobs` (int, 1-8), `verify` (`md5` or `size`), `follow_symlinks` (bool), `force` (bool), `confirm` (bool) | `nas --json fs put LOCAL DEST [-r] [--jobs N] [--verify V] [--follow-symlinks] --dry-run`; with `confirm: true` (or no `confirm` on `--auto-confirm`): `... --yes` | uploads; same-size files are skipped, other sizes replaced; `force: true` (sends every file again) only with `confirm: true` in the call. A folder takes as long as its upload: long transfers belong on the command line (`nas fs put -r`), where a re-run resumes |
| `share_list` | - | `nas --json share list` | no |
| `share_create` | `name` (string, required), `desc` (string), `vol` (string, e.g. `/volume1`), `recycle_bin` (bool), `checksum` (bool: data checksum, Btrfs only, default on there; fixed at creation), `confirm` (bool) | `nas --json share create NAME [--desc T] [--vol V] [--recycle-bin] [--checksum\|--no-checksum] --dry-run` / `--yes` | creates a shared folder, reads it back; exit 1 when the account cannot write to it |
| `cert_list` | - | `nas --json cert list` | no |
| `cert_import` | `key`, `cert` (strings, required: absolute paths of PEM files on the computer running `nas mcp`; the key without a passphrase), `chain` (string, path), `desc` (string), `replace` (string: id of the certificate to replace in place), `assign` (string array of subscribers, e.g. `MailPlus-Server`), `confirm` (bool) | `nas --json cert import --key K --cert C [--chain F] [--desc T] [--replace ID] [--assign S]... --dry-run` / `--yes` | imports a certificate (DSM makes it the default; the previous default is set back), moves the subscribers' services to it, reads every certificate back; the file contents go to DSM only, never into the result; `replace` only with `confirm: true`. The DSM web pages (`--include-dsm`) and `--make-default`: command line only |
| `cert_assign` | `id` (string, required), `subscriber` (string array), `service` (string array of `SUBSCRIBER:SERVICE`), `confirm` (bool) | `nas --json cert assign ID [--subscriber S]... [--service S:V]... --dry-run` / `--yes` | moves services to the certificate and reads them back; the DSM web pages (`system:default`) only with `nas cert assign --include-dsm` on the command line |
| `cert_delete` | `id` (string, required), `confirm` (bool) | `nas --json cert delete ID --dry-run` / `--yes` | deletes a certificate that is not the default and that no service uses, then reads the list back (`still_listed`); only with `confirm: true` |
| `firewall_list` | - | `nas --json firewall list` | no (`nas firewall allow\|remove` on the command line) |
| `security_show` | - | `nas --json security show` | no (`nas security autoblock\|protection\|trusted-proxy` on the command line) |
| `fs_get` | `path` (string, required: File Station path), `local` (string: a file name in `mcp.download_dir`; default the NAS file's name), `force` (bool), `confirm` (bool) | `nas --json fs get PATH DOWNLOAD_DIR/LOCAL --secret --no-follow [--force]` | writes one local file (never the NAS) with mode 600, only in the download folder (kept at mode 700); an existing regular file only with `force: true` and `confirm: true` in the call (`--auto-confirm` does not count); a folder or link at that name is refused; the content stays out of the result |
| `mail_status` | - | `nas --json mail status` | no (every read in one session; `problems`, `errors`) |
| `mail_queue` | `limit` (int, 1-1000), `offset` (int) | `nas --json mail queue` | no |
| `mail_queue_flush` | `ids` (string array) or `all` (bool), `confirm` (bool) | `nas --json mail queue flush IDS\|--all --dry-run`; with `confirm: true` (or no `confirm` on `--auto-confirm`): `... --yes` | retries delivery; `all: true` only with `confirm: true` (on the command line `--all` needs a typed `--yes`) |
| `mail_queue_delete` | `ids` (string array) or `all` (bool), `confirm` (bool) | `nas --json mail queue delete IDS\|--all --dry-run` / `--yes` | removes queued mail (not delivered); `all: true` only with `confirm: true` (on the command line `--all` needs a typed `--yes`; `NAS_YES` does not count) |
| `mail_log` | `limit` (int, 1-1000), `since` (string: `30m`, `24h`, `7d`, `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`) | `nas --json mail log` | no |
| `mail_quarantine` | `kind` (`virus`, `content`, `moderation`; default all three), `limit`, `offset` | `nas --json mail quarantine [KIND]` | no |
| `mail_quarantine_release` | `kind` (required), `uids` (string array, required), `confirm` | `nas --json mail quarantine KIND release UIDS --dry-run` / `--yes` | delivers quarantined mail to its recipients; `kind` `virus` only with `confirm: true` |
| `mail_quarantine_delete` | `kind` (required), `uids` (string array, required), `confirm` | `nas --json mail quarantine KIND delete UIDS --dry-run` / `--yes` | deletes quarantined mail |
| `mail_reported` | `kind` (`spam`, `ham`), `limit`, `offset` | `nas --json mail reported [KIND]` | no |
| `mail_domains` | - | `nas --json mail domains` | no |
| `mail_users` | `domain` (id or name) | `nas --json mail users [--domain D]` | no |
| `mail_aliases` | `domain` (id or name) | `nas --json mail aliases [--domain D]` | no |
| `mail_license` | - | `nas --json mail license` | no |
| `mail_diagnose` | - | `nas --json mail diagnose` | no |
| `mail_security` | - | `nas --json mail security` | no |
| `mail_antispam_update` | `confirm` (bool), `timeout` (int, 5-120 s, default 60) | `nas --json mail antispam-update --dry-run` / `--yes` | downloads new anti-spam rules |
| `mail_setup` | `domain` (string, required), `hostname`, `volume` (`/volumeN`), `ip` (string), `resume` (bool), `confirm` | `nas --json mail setup --domain D ... --dry-run` / `--yes` | first MailPlus Server setup (cluster of one, SMTP, IMAP/POP3, primary domain); only with `confirm: true`; refused when set up already; `resume: true` (`--resume`) sends only the steps after Cluster setup, when the cluster is healthy and initialized and no primary domain exists |
| `mail_domain_add` | `name` (string, required), `desc`, `confirm` | `nas --json mail domain add NAME [--desc T] --dry-run` / `--yes` | adds a mail domain (returns `domain_id`) |
| `mail_domain_primary` | `domain` (string, required: name or id), `confirm` | `nas --json mail domain primary D --dry-run` / `--yes` | makes it the primary domain |
| `mail_domain_delete` | `domain` (string, required), `confirm` | `nas --json mail domain delete D --dry-run` / `--yes` | deletes a domain that is not the primary one; only with `confirm: true` |
| `mail_hostname` | `hostname` (string, required), `confirm` | `nas --json mail hostname H --dry-run` / `--yes` | the SMTP host name (other SMTP settings sent back as read) |
| `mail_dkim` | `domain` (string, required) | `nas --json mail dkim DOMAIN` | no (DKIM state and the TXT record to publish) |
| `mail_dkim_set` | `domain` (string, required), `generate` (bool), `enabled` (bool), `selector` (string), `bits` (1024, 2048, 4096), `confirm` | `nas --json mail dkim DOMAIN [--generate] [--enable\|--disable] [--selector S] [--bits N] --dry-run` / `--yes` | generates a key / turns DKIM signing on or off / sets the selector; a new key replaces the published one |
| `mail_dns` | `domain` (string, required), `public_ip` (string, required), `hostname`, `dns_server` | `nas --json mail dns DOMAIN --public-ip IP` | no (DNS queries from this computer to a public resolver; `openWorldHint`) |
| `mail_antispam_set` / `mail_antivirus_set` / `mail_postscreen_set` | `enabled` (bool, required), `confirm` | `nas --json mail antispam\|antivirus\|postscreen on\|off --dry-run` / `--yes` | turns the filter on or off (other settings sent back as read); `enabled: false` only with `confirm: true` |
| `mail_license_activate` / `mail_license_deactivate` | `users` (string array, required: account names), `confirm` | `nas --json mail license activate\|deactivate USERS --dry-run` / `--yes` | gives / takes MailPlus licenses |
| `mail_verify` | `check` (`spf`, `dkim`, `dmarc`; default all three) | `nas --json mail verify [CHECK]` | no (the SPF, DKIM and DMARC checks on incoming mail, on or off) |
| `mail_verify_set` | `check` (`spf`, `dkim`, `dmarc`; required), `enabled` (bool, required), `confirm` | `nas --json mail verify CHECK on\|off --dry-run` / `--yes` | turns that check of incoming mail on or off (Security `set_authentication` with the whole authentication object as read); DMARC needs SPF and DKIM on; SPF or DKIM off turns DMARC off too; `enabled: false` only with `confirm: true` |
| `mail_blacklist_check` | - | `nas --json mail blacklist-check` | no (the last check MailPlus Server stored) |
| `mail_send_test` | `to` (string, required), `from` (string), `timeout` (int, 5-120 s), `confirm` | `nas --json mail send-test TO [--from A] --dry-run` / `--yes` | sends one test message through MailPlus Server's sendmail (a temporary root task; needs `deploy.stage_dir`) |
| `api_read` | `api` (string, required), `method` (string, required), `params` (object), `version` (int) | `nas --json api API METHOD k=v ...` | no (writes: `nas api ... --allow-write` on the command line) |
| `api_read_batch` | `calls` (array of `{api, method, version, params}`, at most 100) | `nas --json api --batch FILE` (the calls go to a mode-600 temporary file, removed afterwards) | no: a call whose method is not a read refuses the whole batch before anything is sent (`nas api --batch FILE --allow-write` on the command line) |

Unknown arguments, wrong types, values outside an `enum` or a `minimum`/`maximum` (`limit` at most 1000), and a string that becomes a positional CLI argument starting with `-` (`fs_ls` `path`, `fs_get` `path` / `local`, `fs_put` `local` / `dest`, `share_create` `name` / `desc` / `vol`, `cert_import` `key` / `cert` / `chain` / `desc` / `replace` / `assign`, `cert_assign` `id` / `subscriber` / `service`, `cert_delete` `id`, `docker_logs` `container`, `docker_project` / `docker_project_update` `project` / `compose`, `api_read` `api` / `method` / parameter names, mail `ids` / `uids` / `kind` / `users` / `domain` / `name` / `hostname` / `to` / `from` and the other string arguments of the mail configuration tools) are a JSON-RPC error `-32602`, and so is a check that fails unexpectedly (the server keeps running). Parameter names `api`, `method`, `version`, `_sid` and `SynoToken` (any case) in `api_read` `params` or an `api_read_batch` call are refused the same way: they are the request's own fields. The CLI arguments are parsed with stdout redirected, so nothing but JSON-RPC reaches stdout. `api_read` checks the parsed method and refuses `--allow-write`. `tools/list` returns each tool's `inputSchema` and `annotations` (`readOnlyHint`, `destructiveHint`).

## Client configuration

Replace `/path/to/synology-nas-cli` with the checkout (or use `nas` if installed with `pip`). `NAS_CONFIG` is optional when the config is at `~/.config/synology-nas-cli/config.json`.

Claude Code:

```bash
claude mcp add synology-nas --scope user -e NAS_CONFIG=$HOME/.config/synology-nas-cli/config.json -- /path/to/synology-nas-cli/bin/nas mcp
claude mcp add synology-nas --scope user -- /path/to/synology-nas-cli/bin/nas mcp --auto-confirm   # incident_fix calls without confirm apply
claude mcp list
```

Claude Desktop (`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS, `%APPDATA%\Claude\claude_desktop_config.json` on Windows), and Cursor (`~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project) use the same shape:

```json
{
  "mcpServers": {
    "synology-nas": {
      "command": "/path/to/synology-nas-cli/bin/nas",
      "args": ["mcp"],
      "env": {"NAS_CONFIG": "/Users/YOU/.config/synology-nas-cli/config.json"}
    }
  }
}
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.synology-nas]
command = "/path/to/synology-nas-cli/bin/nas"
args = ["mcp"]
env = { NAS_CONFIG = "/Users/YOU/.config/synology-nas-cli/config.json" }
```

Windows: `"command": "python"`, `"args": ["C:\\path\\to\\synology-nas-cli\\bin\\nas", "mcp"]`.

Check the server by hand:

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | nas mcp
```

### Google Antigravity

Antigravity reads MCP servers from a JSON file. In the Agent panel open the "…" menu, then **Manage MCP Servers** > **View raw config**; that opens the global file `~/.gemini/config/mcp_config.json`. A workspace can have its own `.agents/mcp_config.json`. Same shape as above:

```json
{
  "mcpServers": {
    "nas": {
      "command": "/path/to/synology-nas-cli/bin/nas",
      "args": ["mcp"]
    }
  }
}
```

- Credentials stay in the CLI's own config and credential chain (`~/.config/synology-nas-cli/config.json`, 1Password, the keychain entry from `nas login --save`, a cached session from `nas login`); put no password or token in `env`. Run `nas setup` and `nas doctor` on that computer first. `env` may carry `NAS_CONFIG` when the config is somewhere else.
- Optional per server: `"disabledTools": [...]` / `"enabledTools": [...]` lists of tool names (the table above says which tools write).
- Antigravity stops a tool call after 3 minutes by default. Each server signs in once and keeps the session for later calls; the first call carries the sign-in (about 20 s on a busy NAS). `mail_status` makes all its reads in that one call (each with its own timeout; after 120 s the rest are skipped and listed in `errors`), and `mail_antispam_update` waits at most `timeout` seconds (default 60). `mail_setup` with `confirm: true` takes about 30 s (Cluster setup is synchronous); `mail_send_test` runs a temporary root task and then waits up to its `timeout` (default 60) for the mail log.
- Writes need `confirm: true` in the call (or a server started with `"args": ["mcp", "--auto-confirm"]`); without it they return the plan. `mail_queue_flush` / `mail_queue_delete` with `all: true` and `mail_quarantine_release` with `kind` `virus` always need `confirm: true`.
