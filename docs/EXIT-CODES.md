# Exit codes

| Code | Meaning | Raised by |
|---|---|---|
| 0 | Success; for `alert` no warning/critical finding; for `incident` no FAIL item; for `incident fix` dry run, nothing to change, or every change applied and verified with no FAIL left | all commands |
| 1 | Command failed (DSM API error, HTTP failure after login, unreadable file), or the result needs attention: `alert` has a warning/critical finding, `incident` has a FAIL item, `incident fix` had a failed change, a change waiting for an override flag, or a FAIL remains | all commands |
| 2 | Usage error (unknown option or argument) or invalid config file (`NAS_CONFIG` missing, bad JSON, unknown key, wrong type) | argument parser, config loader |
| 3 | Input needed: a value or confirmation that was not given and input is off (`--no-input`, `NAS_NO_INPUT=1`, or stdin is not a terminal). `setup` with missing fields (JSON `missing` list), no credential source, `incident fix`, `incident contain` (freeze) or `incident rescue` without `--yes`/`NAS_YES=1`, `incident rescue` without `--capture-dir` (or `--decrypt-from` without `--decrypt-to`), `api` write method without `--allow-write`/`--yes`, `fs rm`, `docker project delete` and `task delete` without `--yes`, the `mail` writes (`queue flush\|delete`, `quarantine KIND release\|delete`, `antispam-update`, `setup`, `domain add\|primary\|delete`, `hostname`, `dkim` with a change, `antispam\|antivirus\|postscreen on\|off`, `verify CHECK on\|off`, `license activate\|deactivate`, `send-test`) and `docker project update` without `--yes` or `--dry-run`, `api --batch` with a write method and no `--allow-write`, `share create` without `--yes` or `--dry-run`, and `mail queue flush\|delete --all` without `--yes` on its command line (also with `NAS_YES=1`, `assume_yes` or a terminal) | `setup`, credentials, `incident fix`, `incident contain`, `incident rescue`, `api`, `login`, `fs rm`, `docker project update\|delete`, `task delete`, `mail` writes |
| 4 | DSM rejected the sign-in: 400 wrong account/password, 401 disabled, 402, 403 2-step code needed and none available, 404 2-step code wrong, 406 2-step enforced but not enrolled, 408/409/410 password expired | `password` backend login |
| 5 | DSM AutoBlock has blocked this address (login error 407) | `password` backend login |
| 6 | NAS unreachable (no origin accepted a TCP connection) or not ready (login error 498 upgrading, 499 post-upgrade tasks) | `password` backend |
| 7 | The DSM TLS certificate differs from the one trusted on first use (`nas trust --reset ORIGIN` after a deliberate change) | `password` backend |
| 130 | Interrupted (Ctrl-C) | all commands |

Per command:

| Command | Codes |
|---|---|
| `alert` | 0 clear, 1 warning/critical present or failure, 3-7 as above. With `--push`, a run skipped because another is still going exits 0. |
| `incident` | 0 no FAIL, 1 any FAIL or failure, 3-7 |
| `health` | 0 no FAIL, 1 a pool or volume is crashed or degraded (`problems[].level` `fail`), the NAS beeps for a volume / cache crash (`beep.level` `fail`), or failure; WARN-only states (e.g. `background_optimizing`) exit 0. 3-7 |
| `beep` | 0 (also while beeping: `status` reports, `off` stops the beep), 1 failure (no BeepControl API on the model), 3-7 |
| `storage` | 0 no fail-level finding, 1 a pool or volume is crashed, degraded or incomplete (`findings[].level` `fail`) or failure, 3-7 |
| `incident fix` | 0 dry run / nothing to do / all applied with no FAIL left, 1 a change failed, a change waits for an override flag (with nothing else to apply) or FAIL remains, 3 not confirmed and no input possible, 4-7 |
| `incident contain` | 0 scan with nothing to freeze; every listed process frozen (all threads `T`) and every `--stop-sync` package stopped; `--release` with every PID running again and every recorded package started. 1 a candidate exited, was skipped as a reused PID, or still has threads not stopped (`D` = waiting on I/O), a package did not stop/start, the root task failed, or not confirmed at the prompt. 3 candidates listed, not confirmed and no input possible (JSON has `candidates`). 4-7 |
| `incident rescue` | 0 every requested step done (or already done in `state.json`). 1 a step failed (`failed_step` names it, `steps.<name>.message` says why, `next_steps` what to do; the same command continues from there) or not confirmed at the prompt. 3 `--capture-dir` / `--decrypt-to` missing, or not confirmed and no input possible (JSON has `plan`). 4-7 |
| `setup` | 0 config written and one sign-in succeeded, 3 missing fields or a 2-step code needed (JSON `missing`), 4 sign-in rejected (reported once), 5, 6 (also: the origin answers as Synology Web Assistant, JSON `web_assistant`; no sign-in), 7 |
| `discover` | 0 (also when nothing is found), 1 invalid `--subnet` (or more than 4096 addresses) |
| `doctor` | 0 no check failed, 1 at least one check failed (JSON `checks[].next_step` says what to do) |
| `upgrade` | 0 including "already newest" and "PreCheck notes not confirmed" (`--json` field `action`), 1 failure |
| `root-exec` | the script's own exit code (124: killed at `--timeout`; 128+N: killed by signal N). Before the script ran: 1 failure (no staging folder, a line that looks like a secret without `--force`, chrome backend, the root task wrote no result), 3-7 |
| `docker project build` / `start` / `stop` | 0 the stream ended with `Exit Code: 0`, 1 any other exit code, none, or failure, 3-7 |
| `fs put -r`, `fs get -r` | 0 every file sent / fetched and checked (skipped files count as done), 1 a file failed or a link was not recreated (listed; the same command retries), a refusal before anything was written (free space, a link or file in the way, a name that cannot be sent), 4-7 (the run stops; the same command resumes) |
| `fs verify -r` | 0 every file, folder and link matches (MD5 on both sides), 1 any difference or a check that failed, 4-7 |
| `share create` | 0 created, read back and writable by the account, 1 refused, a read-back that differs, or the account cannot write to it, 3 not confirmed and no input possible, 4-7 |
| `docker project delete`, `fs rm`, `task delete` | 0 deleted, 1 failure (`docker project delete`: the project is running), 3 not confirmed (`--yes`) and no input possible, 4-7 |
| `net static` / `net dhcp` | 0 plan printed (no `--yes`) or applied with the NAS's own check passing and DSM reporting what was asked for (`result` `ok`), 1 `reverted` (the check failed: the previous setup is back), `revert_failed`, `mismatch` (DSM reports something else), `unconfirmed` (could not read it back), `backup_failed` (nothing changed), the result could not be read, a refused change without `--force`, or failure, 4-7 |
| `docker project create` | 0 created, 1 a bind-mount folder was refused (`refused`: a symlink or file in its path; the project is created) or failure, 3-7 |
| `mail status` | 0 nothing to report, 1 `problems` (not installed, package stopped, not set up, cluster unhealthy, SMTP off, a diagnosis item neither `good` nor `warning`) or `errors` (a read that failed) is not empty, or failure, 3-7 |
| `mail diagnose` | 0 every check `good`, 1 a check is not `good` (`not_good`) or failure, 3-7 |
| `mail security`, `mail quarantine`, `mail reported` | 0, 1 a read failed (`errors` / `lists[].error`) or failure, 3-7 |
| `mail queue flush\|delete`, `mail quarantine KIND release\|delete`, `mail antispam-update` | 0 plan (`--dry-run`) or applied and read back, 1 an unknown ID (nothing sent), a deleted / released message still listed afterwards, an anti-spam update that reports a failure, not confirmed at the prompt, or failure, 3 not confirmed (`--yes`) and no input possible (JSON has the plan), 4-7 |
| `mail setup`, `mail domain add\|primary\|delete`, `mail hostname`, `mail dkim` (with a change), `mail antispam\|antivirus\|postscreen on\|off`, `mail verify CHECK on\|off`, `mail license activate\|deactivate`, `docker project update` | 0 plan (`--dry-run`), nothing to do, or applied and read back as asked, 1 refused before sending (set up already, primary domain, unknown domain or user, no DKIM key for `--enable`, licenses exhausted, DMARC without SPF and DKIM), a step that failed (the message names what was sent before it), a read-back that differs, not confirmed at the prompt, or failure, 3 not confirmed (`--yes`) and no input possible (JSON has `calls`), 4-7 |
| `mail send-test` | 0 the mail log shows the message delivered, 1 sendmail refused it, it is not in the log within `--timeout`, another log status, no staging folder, or failure, 3 not confirmed, 4-7 |
| `mail dkim` (read), `mail verify` (read), `mail dns`, `mail blacklist-check` | `dkim`, `verify`: 0; `dns`: 0 every record present, 1 one is missing, different, generic or unchecked; `blacklist-check`: 0 not listed or nothing stored (5587), 1 listed; all: 1 failure, 3-7 |
| `api --batch` | 0 every call answered `ok`, 1 at least one failed (each result says why; later calls still ran) or the file is invalid, 3 a write method without `--allow-write` / `--yes` (nothing sent), 4-7 |
| `login` / `logout` / `trust` / `config` | 0, 1, 2, 3-7 |
| `mcp` | 0 at end of input; tool failures are reported inside the protocol (`isError`, `_meta.exit_code` with the codes above) |
| every other command | 0, 1, 2, 3-7 |

`--yes`, `NAS_YES=1` and config `assume_yes` answer every CLI confirmation except `mail queue flush|delete --all` (only a `--yes` on that command line): `incident fix` applies (with `--upgrade`: install and reboot, PreCheck notes included), `upgrade` installs and reboots, `incident contain` freezes (and `--stop-sync` stops packages), `incident rescue` runs, `api` sends write methods. `nas mcp` does not read them: `incident_fix`, `docker_project_update` and the `mail_*` write tools apply with `confirm: true`, or without `confirm` on a server started with `--auto-confirm` (`mail_queue_flush` / `mail_queue_delete` with `all: true`, `mail_quarantine_release` with kind `virus`, `mail_setup`, `mail_domain_delete` and `mail_antispam_set` / `mail_antivirus_set` / `mail_postscreen_set` / `mail_verify_set` with `enabled: false` only with `confirm: true`).

On 4: correct the credential source, then run again (each failed sign-in counts toward AutoBlock: 10 within 5 minutes by DSM default; `nas` reports a failure once and stops). On 5: remove the address from Control Panel > Security > Protection > Allow/Block List from another address.
