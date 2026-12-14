# `nas mcp`: MCP server

`nas mcp` speaks the Model Context Protocol over stdio: JSON-RPC 2.0, one JSON message per line on stdin, replies on stdout, diagnostics on stderr. Protocol versions: `2025-11-25` (default), `2025-06-18`, `2025-03-26`, `2024-11-05` (the client's requested version is used when listed). Capabilities: `tools` only. Methods: `initialize`, `ping`, `tools/list`, `tools/call`; notifications are accepted and ignored; a batch is answered with an error.

- One DSM session for the server's lifetime (`--backend`, `--lan-origin`, `--dsm-origin`, `--op-item`, `NAS_CONFIG` as for the CLI); it signs in again when DSM drops the session (106/107/119) and logs out at end of input. After a login, AutoBlock, unreachable or certificate error the next call opens a new session.
- Prompts answer with exit code 3 (as `--no-input`); the credential source is one that needs no typing (1Password service account, `password_command`, keychain entry from `nas login --save`, or a cached session from `nas login`). Step 1 for a new machine: the `setup` tool ([AGENT-RUNBOOK.md](AGENT-RUNBOOK.md)).
- Write tools (`incident_fix`, `mail_queue_flush`, `mail_queue_delete`, `mail_quarantine_release`, `mail_quarantine_delete`, `mail_antispam_update`; annotated `readOnlyHint: false`): `confirm: true` applies the plan; `confirm: false` is always a dry run that returns the plan; without `confirm` it applies only on a server started with `nas mcp --auto-confirm`. `mail_queue_flush` / `mail_queue_delete` with `all: true` (every queued message) and `mail_quarantine_release` with `kind` `virus` (mail flagged as malware) apply only with `confirm: true` in the call, also on an `--auto-confirm` server. `NAS_YES` and config `assume_yes` do not change MCP calls. Every other tool is annotated `readOnlyHint: true`.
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
| `logs` | `since` (string), `limit` (int), `top` (int) | `nas --json logs` | no |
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
| `docker_logs` | `container` (string, required), `lines` (int) | `nas --json docker logs CONTAINER --lines N` | no |
| `fs_ls` | `path` (string; default `/`, the shared folders) | `nas --json fs ls PATH` | no (mkdir, get, put, rm: `nas fs ...` on the command line) |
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
| `api_read` | `api` (string, required), `method` (string, required), `params` (object), `version` (int) | `nas --json api API METHOD k=v ...` | no (writes: `nas api ... --allow-write` on the command line) |

Unknown arguments, wrong types, values outside an `enum` or a `minimum`/`maximum` (`limit` at most 1000), and a string that becomes a positional CLI argument starting with `-` (`fs_ls` `path`, `docker_logs` `container`, `docker_project` `project`, `api_read` `api` / `method` / parameter names, mail `ids` / `uids` / `kind`) are a JSON-RPC error `-32602`. The CLI arguments are parsed with stdout redirected, so nothing but JSON-RPC reaches stdout. `api_read` checks the parsed method and refuses `--allow-write`. `tools/list` returns each tool's `inputSchema` and `annotations` (`readOnlyHint`, `destructiveHint`).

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
- Antigravity stops a tool call after 3 minutes by default. Each server signs in once and keeps the session for later calls; the first call carries the sign-in (about 20 s on a busy NAS). `mail_status` makes all its reads in that one call (each with its own timeout; after 120 s the rest are skipped and listed in `errors`), and `mail_antispam_update` waits at most `timeout` seconds (default 60).
- Writes need `confirm: true` in the call (or a server started with `"args": ["mcp", "--auto-confirm"]`); without it they return the plan. `mail_queue_flush` / `mail_queue_delete` with `all: true` and `mail_quarantine_release` with `kind` `virus` always need `confirm: true`.
