# DSM Web API notes

Behaviour of the DSM 7 Web API that this tool depends on, observed on DSM 7.1.1 and 7.4.1. Any call here can be made with `nas api NAME METHOD [k=v ...] [--version N] [--allow-write]`.

## Sign-in and requests

- `SYNO.API.Info query query=all` (no session needed) lists every API with its path, min/max version and `requestFormat`. When no version is given, `nas` tries the highest and steps down on 103/104 (method/version not supported).
- Login: `SYNO.API.Auth` v6 `login` with `account`, `passwd`, `session`, `format=sid`, `enable_syno_token=yes`. Every later request carries `_sid`; **the SynoToken is only accepted as a URL query parameter** (`...entry.cgi?SynoToken=...`). As an `X-SYNO-TOKEN` header or a form field DSM answers 119. Every login adds "User [x] from [ip] signed in to [DSM] successfully" to the connection log.
- 2-step verification: the first login answers 403; repeat it with `otp_code`. Add `enable_device_token=yes` and `device_name` to get `did` in the response; later logins send `device_id=<did>` + `device_name` and skip the code.
- `logout` with `session` and `_sid` ends the session.
- Logins right after a DSM upgrade answer 499 until post-upgrade tasks finish (`SYNO.Core.Desktop.SessionData getjs`, readable without a session, reports `dsm_upgrade_all_done`). 498 means an update is being installed.

Error codes (common / `SYNO.API.Auth`):

| Code | Meaning | What to do |
|---|---|---|
| 102 / 103 / 104 | API / method / version does not exist | Check `SYNO.API.Info`; try another `--version` |
| 105 | insufficient privilege | Use an administrator; some calls also need `SYNO.Core.User.PasswordConfirm` |
| 106 / 107 / 119 | session timeout / duplicate login / SID not found | Log in again. 119 on a fresh session usually means the SynoToken was not in the URL |
| 114 / 120 | missing / invalid parameter | Check names and JSON encoding (below) |
| 400 | wrong account or password | Fix the credential source; each failure counts toward AutoBlock |
| 401 | account disabled | |
| 403 | 2-step verification code required | Send `otp_code` |
| 404 | 2-step verification code wrong | Check clocks and the code source |
| 406 | 2-step verification enforced but not set up for the account | Enroll in the browser first |
| 407 | source address blocked by AutoBlock | Remove it from the block list from another address |
| 498 / 499 | upgrading / system not ready | Wait |

## Parameter encoding

- APIs whose `requestFormat` is `JSON` (almost all on DSM 7.4) JSON-decode every form field. A bare string such as `id=Tailscale` is not valid JSON: some APIs fall back to the raw text, others answer success and do nothing (`SYNO.Core.Package.Uninstallation`) or answer 120. `nas` quotes every value that does not parse as JSON, so `id=Tailscale` and `'id="Tailscale"'` both send `"Tailscale"`; numbers, `true`/`false`, lists and objects go as given.
- A field whose value must be *a string containing JSON* (for example `extra_values` of `Package.Uninstallation`, `req_param` of the notification webhook) has to be encoded twice. Sending the JSON object directly gives 120 or 4681.
- `synowebapi --exec` (below) JSON-decodes every field whatever `requestFormat` says.

## Running as root on the NAS: `synowebapi`

- DSM 7 ships `/usr/syno/bin/synowebapi`. As root: `synowebapi --exec api=SYNO.Core.System method=info version=1 [key=<JSON> ...]` runs the API without a session (runner `SYSTEM_ADMIN`). stdout starts with a banner line `[Line N] Exec WebAPI: ...`; the JSON reply starts at the first `{`.
- DSM 7 has Python 3.8 (`/bin/python3`, 3.8.15 on DSM 7.4.1). Code that runs on the NAS must avoid 3.9+ APIs.
- Root Task Scheduler tasks: `SYNO.Core.TaskScheduler.Root create` v4 with `name`, `owner=root`, `real_owner=root`, `enable`, `type=script`, `schedule` (a JSON *string*), `extra` (JSON string with `script`, `notify_enable`, `notify_mail`, `notify_if_error`) and `SynoConfirmPWToken`, which comes from `SYNO.Core.User.PasswordConfirm auth` v2 (`password`). Every N minutes all day: `{"date_type": 0, "week_day": "0,1,2,3,4,5,6", "hour": 0, "minute": 0, "repeat_hour": 0, "repeat_min": N, "last_work_hour": 23, "repeat_date": 1001, "monthly_week": "[]"}`.
- Script tasks that exit non-zero are marked failed (and DSM may mail about it): end scripts with `exit 0` when a non-zero status is not an error.
- `SYNO.Core.TaskScheduler run` **version 2** with `tasks=[{"id": N, "real_owner": "root"}]` runs a task now. Version 1 answers success and does not run it. Tasks whose `can_run` is false in `list` still run this way.
- `SYNO.Core.TaskScheduler delete` v2 `tasks=[{"id": N, "real_owner": "root"}]`.
- `SYNO.Core.TaskScheduler.Root create` answered 4803 for a task script of about 18.7 KB (a 11 KB Python file carried inline as base64); scripts of 4-5 KB are accepted. `incident rescue` uploads the capture tool to `deploy.stage_dir` with File Station and the root script checks its sha256 instead.
- `synoacltool -del /proc/self/fd/N` (the folder passed as an open descriptor, `pass_fds`) removes the ACL a new folder inherited from its shared folder; `synoacltool -get` then answers "It's Linux mode" (DSM 7.4.1). `nas` uses it for root-script result folders (`drwx------` owned by the signed-in account, no ACL) and `docker project create --no-acl` folders, so a renamed or swapped path cannot redirect it.
- `nas` detaches root-exec and `net` scripts from their task (`fork`, `setsid`, stdio on `/dev/null`), so they do not depend on the task or on this computer staying connected; that they survive a deleted task was tested offline only.
- Shared folders on a Btrfs volume are subvolumes: each has its own `st_dev` (in testing `/volume1` 38 and three shared folders on it 39, 41 and 42), while `/proc/self/mountinfo` shows the same mount source (`/dev/mapper/cachedev_N`) for the volume and its subvolume mounts.

## Firewall

- The connection log records each sign-in's source (`User [x] from [ip] signed in to [DSM] successfully via [password]`); that is the address the firewall has to allow for the current client. `SYNO.Core.CurrentConnection list_by_user username=X` lists live connections (the UI uses it before kicking sessions).

- `SYNO.Core.Security.Firewall get`: `enable_firewall`, `profile_name` (the active profile).
- `SYNO.Core.Security.Firewall.Profile list`: `profile_names`. `get` v1 takes `name` (with `profile_name` it answers 120) and returns one object per interface plus `name`: `{"global": {"policy": "none", "rules": [...]}, "eth0": {"policy": "drop", "rules": []}, "pppoe": {...}, "ppp0": {...}, "vpn": {...}, "wlan0": {...}}`. `SYNO.Core.Security.Firewall.Adapter list profile_name=...` lists the interface names.
- `policy` is what happens to traffic no rule matches: `allow` or `drop` (`none` on `global`). Rules in `global` apply to every interface.
- A rule: `{"enable": true, "log": false, "name": "", "policy": "allow", "port_direction": "destination", "port_group": "all", "ports": "all", "protocol": "all", "source_ip": "192.0.2.0/255.255.255.0", "source_ip_group": "netmask"}`. `source_ip_group` is `all` (with `source_ip: "all"`), `ip` (one address), `iprange` (`a-b`) or `netmask` (`address/mask`). The PPPoE "allow services" dialog writes rules with `source_ip: "all"`, which allow those ports from anywhere.
- Changing it: `SYNO.Core.Security.Firewall.Profile set` v1 `profile={...}` `profile_applying=false`, then `SYNO.Core.Security.Firewall.Profile.Apply start` v1 `name=<profile>` `profile_applying=false` (returns `task_id`), poll `status task_id=...` until `finish` / `success`, then `stop`. Applying the profile also turns the firewall on.
- Applying a default-deny profile cuts any session that reaches the NAS from an address the profile does not allow, including your own session through the public address. Apply it from an allowed address.
- Tailscale's DSM package in userspace networking mode (its default) delivers tailnet connections to DSM from `127.0.0.1`; the DSM firewall did not filter them in testing.

## AutoBlock

- `SYNO.Core.Security.AutoBlock get` / `set` v1: `enable`, `attempts`, `within_mins`, `enable_expire`, `expire_day` (`0` = blocks never expire). DSM's default is 10 attempts in 5 minutes.
- `SYNO.Core.Security.AutoBlock.Rules`: `list` (`type`, `offset`, `limit`; entries under `ip_info`), `get ip=...` (returns `type`: `allow`, `deny`, ...), `create` with `type=allow|deny`, `block_days` (0 = permanent), `overwrite=true`, `ip=[...]` (single addresses or `address/mask`).
- Allow-list `127.0.0.1` when using Tailscale in userspace mode: every tailnet device reaches DSM as `127.0.0.1`, so ten failed logins from any of them would block all of them.

## QuickConnect, router configuration

- `SYNO.Core.QuickConnect get` (`enabled`, `server_alias`, `region`); `set` v2 `enabled=false` turns it off (the UI uses v2 on DSM 7).
- `SYNO.Core.QuickConnect.Upnp get` / `set` v1 `enabled`: QuickConnect's automatic router port forwarding.
- `SYNO.Core.PortForwarding.Rules load` v1 lists the router rules DSM manages (UPnP/NAT-PMP, Control Panel > External Access > Router Configuration); errors when no router is configured. `save` v1 `rules=[{id, enable, rule_id, ds_port, router_port, router_protocol, serviceid, service_name, force}]` `task_id_suffix=PF` returns `task_id`; poll `save_status task_id=...`. (`serviceid` is the service's id string.)

## File services and accounts

- `SYNO.Core.FileServ.SMB get` / `set` v3: `smb_min_protocol` / `smb_max_protocol` with 0 = SMB1, 1 = SMB2, 2 = SMB2 + Large MTU, 3 = SMB3.
- `SYNO.Core.User list` v1 (`type=local`, `additional=["expired","2fa_status"]`): `expired` is `normal`, `now` (disabled) or a date `YYYY/M/D`. `SYNO.Core.User set` v1 `name=X expired=now` disables an account (the UI sends the same field).
- **`SYNO.Core.User set` answers 105 (insufficient privilege) from a password-login session, even for an administrator and even after `SYNO.Core.User.PasswordConfirm auth`.** As root it works: `/usr/syno/bin/synowebapi --exec api=SYNO.Core.User method=set version=1 name='"X"' expired='"now"'` inside a one-off `SYNO.Core.TaskScheduler.Root` task (create disabled, `SYNO.Core.TaskScheduler run` v2, delete). Reading it back with `SYNO.Core.User get` v1 `name=X additional=["expired"]` works from a normal session. `incident fix` disables the built-in `admin` this way (`selfmon.run_root_script`).
- Members of a group: `SYNO.Core.Group.Member list` v1 `group=administrators ingroup=true` (the UI's group dialog); `admin_check name=X` reports `is_admin` per user. `SYNO.Core.Desktop.Initdata get` v1 returns the session's account under `Session.user`.
- Your own password: `SYNO.Core.NormalUser set` v2 `password=<new>` `old_password=<old>` works from a normal session; `SYNO.Core.User set` answers 105 there too.
- `op read` (1Password CLI) fails on item names with non-ASCII characters; reference the item by ID.

## Snapshots (Snapshot Replication, Btrfs volumes)

- **Immutable-snapshot trap.** `SYNO.DisasterRecovery.Retention info` lists the model's `adv_features`; immutable snapshots (WORM) need `worm` in it. On models without it (an older model without immutable-snapshot support listed only `lun_uuid_name`, `trigger_by_time`, `space_reclaim`) the UI hides the option, yet `set_worm_lock` turns the lock on and answers success. From then on scheduled snapshots for that share are not taken and nothing is logged. Turning the lock off (`set_worm_lock type=Share name=SHARE worm_lock_enable=false worm_lock_day=7`) makes the next scheduled run work again.
- `SYNO.DisasterRecovery.Retention get_worm_lock` v1 `name=SHARE type=Share`: `worm_lock_enable`, `worm_lock_day`.
- Schedule: `SYNO.Core.Share.Snapshot get_schedule` v1 `name=SHARE` returns `enable_snapshot_schedule`, `schedule` and `task_id` (-1 when no schedule exists; a never-scheduled share and a disabled one can look alike). `set_schedule` v1 `name`, `enable_snapshot_schedule`, `schedule={"date": "YYYY/MM/DD", "date_type": 0, "week_name": "0,1,2,3,4,5,6", "hour": H, "min": M, "repeat": 0, "repeat_hour": 0, "repeat_min": 0, "last_work_hour": H, "monthly_week": []}`, `task_id` (-1 creates, the existing id updates). Do not send back `next_trigger_time` or the `*_store_config` fields from `get_schedule`.
- Retention: `SYNO.DisasterRecovery.Retention get` v1 `name=SHARE`; `set` v1 with `name`, `type=Share` and the fields `get` returned, `policyType=64` = keep by days, `retainDay=N`.
- Scheduled snapshots run as Task Scheduler tasks (owner root); `SYNO.Core.TaskScheduler run` v2 on that task id takes one now.
- `SYNO.Core.Share.Snapshot list` v2 `name=SHARE additional=["schedule_snapshot"]`: scheduled ones have `schedule_snapshot: true`; names are the NAS's local time, `GMT+01-2026.10.30-03.30.01`.

## Packages

- `SYNO.Core.Package list` (`additional=["status","installed_info","startable","dsm_apps","install_type"]`). `SYNO.Core.Package.Control start|stop id=...`. System packages (`startable=false`, e.g. SMBService, QuickConnect, SecureSignIn, StorageManager, FileStation) cannot be stopped.
- Install from Package Center: `SYNO.Core.Package.Installation install` (`name`, `volume_path`, `blqinst`, `is_syno`, `installrunpackage`), poll `status task_id=@SYNOPKG_DOWNLOAD_<id>`.
- Dependencies: Package Center's own list, `SYNO.Core.Package.Server list` v2 (no parameters; `packages`, `beta_packages`, `banners`, `categories`; about 100 entries), gives each entry's `deppkgs` and `conflictpkgs`: `null`, `{"Node.js_v20": ""}` (any version) or `{"Perl": {">=": "5.34.1-0300"}}` (versions with the build number; compare upstream parts number by number, missing parts as 0, then the build; `nas` ignores letters, so a pre-release tag is not ordered before its release). MailPlus-Server 4.1.2 has `deppkgs {"Perl": {">=": "5.34.1-0300"}}` and `conflictpkgs {"HighAvailability": {"<": "2.0.2-0125"}, "Zarafa": ""}`. `Installation install` does not install dependencies: on a NAS without Perl the task for MailPlus-Server reported `finished` without an error and the package never appeared. `nas pkg install` installs the missing dependencies first and refuses a too-old one or an installed conflict.
- Uninstall: `SYNO.Core.Package get id=X additional=["uninstall_pages"]` shows the wizard's checkboxes (e.g. "also delete images and containers"); `SYNO.Core.Package.Uninstallation uninstall` with `id`, `dsm_apps` and, for packages with a wizard, `extra_values` as a JSON string containing a JSON object (`"{\"key\":true}"`).
- Default install volume: `SYNO.Core.Package.Setting.Volume get|set default_vol=/volumeN` (what Package Center's install wizard sends, `PkgManApp.js`; the Settings dialog sends it inside `SYNO.Core.Package.Setting set` together with every other setting, and hides the field when there is only one volume). `libsynopkg.so` names the setting `pkg_def_intall_vol` (sic; not seen in `/etc/synoinfo.conf` while unset, so where it is stored is not verified). `get` answers 4501 with `{"errors": {"volume_status": "unknown"}}` when none is set. `set` answered 4502 (`pkgmgr_space_not_ready`, "space not ready") on a DS920+ whose only volume was `background_optimizing`, from a password session and as root through `synowebapi` alike: not a permission. The cause is not confirmed: the volume's state, or a single-volume NAS not taking a default at all (the Settings dialog hides the field then). Installs with an explicit `volume_path` worked.

## DSM upgrade

- Newest build for a model: `https://www.synology.com/api/support/findDownloadInfo?lang=en-global&product=<model>&major=7&minor=N` (`pubVers`, then the `.pat` URL under `system.detail[].items[].files[]`).
- `SYNO.Core.Upgrade.Patch upload` v1: multipart, with `api`, `method`, `version`, `target=active` **before** the `file` part. `SYNO.Core.Upgrade.PreCheck start` v1 `type=patch`: code 5223 with `can_continue=true` is the normal "read the notes" answer. `SYNO.Core.Upgrade start` v1 `force=true type=patch` installs and reboots. `SYNO.Core.Upgrade.Patch clean` removes an uploaded patch.

## Notifications

- DSM webhook: `SYNO.Core.Notification.Push.Webhook.Provider create|set` v2 with `type=custom`, `url`, `req_method=post`, `req_header` = `Name:value\r` lines joined, `req_param` = the body template as a JSON string (`"{\"text\": \"@@TEXT@@\"}"`; a JSON object gives 4681), `template_id` (from `SYNO.Core.Notification.Advance.FilterSettings.Template list`, e.g. the built-in "Warning"), `provider`, `prefix`, `sepchar`, `needssl`, `port`, `interval`, `use_default_lang`. `list`, `send_test profile_id=N`.

## Storage pools, RAID members, disks (`SYNO.Storage.CGI.Storage load_info` v1)

`nas storage` and `nas health` read this one call. Records seen on a DS920+ (DSM 7) on 2026-12-11, after DSM was reinstalled on disks from different old arrays:

- `storagePools[]`: `id` (`pool_N`; `reuse_N` for an array DSM found on the disks after a reinstall or migration), `status` / `summary_status` (`normal`, `degrade`, `crashed`), `device_type` (`shr_with_1_disk_protect`, `raid_5`, ...; `nas` also maps `raid_0/1/6/10`, `raid_f1`, `basic`, `jbod`, `shr_without_disk_protect`, `shr_with_2_disk_protect`, names not checked on a real box, and handles it missing), `space_path` (`/dev/vgN` = LVM on top of the array, `/dev/mdN` = no LVM), `uuid`, `repair_action` (`degrade`, `rebuild`), `pool_child` (`nas` reads `[{"id": "volume_N"}]` and falls back to the volumes whose `pool_path` is the pool; element shape not confirmed), `can_do`, `size`.
- `storagePools[].raids[]`, one per md array (an SHR pool over mixed disk sizes has several): `{"designedDiskCount": 3, "devices": [{"id": "sata4", "slot": 0, "status": "normal"}, {"id": "sata2", "slot": 1, "status": "normal"}], "normalDevCount": 2, "raidPath": "/dev/md3", "raidStatus": 2, "raidCrashedReason": 0, "hasParity": true}`. `slot` is the member's position in the array (0 .. designedDiskCount-1): the missing slots are the positions no device holds. `nas storage` compares `normalDevCount` with `designedDiskCount` against what the RAID type can lose (RAID 5 / SHR-1: 1, RAID 6 / SHR-2: 2, RAID 1: all but one, RAID 0 / basic / JBOD: 0, RAID 10 counted as 1; an unknown type with `hasParity` is taken as 1, an unknown type without it is reported as unknown).
- Several `reuse_N` pools that each hold one member of a 3-disk array are three different old arrays (md would assemble members of one array into one pool): none can be read without its other members. One pool with 2 of 3 members is degraded and readable.
- `volumes[]`: a crashed volume came back as `{"id": "volume_2", "status": "crashed", "fs_type": null, "size": {"free_inode": "0", "total": "0", "total_device": "7991698259968", "total_inode": "0", "used": "0"}, "pool_path": "reuse_2", "summary_status": "crashed", "is_writable": false, "readonly": null, "desc": "", "deploy_path": "volume_2"}` (no `vol_path`, no `atime_opt`); a degraded one had `"status": "degrade"`, `"fs_type": "ext4"`, `"deploy_path": null` (its other fields were not recorded). Fields can be `null` or absent: code that pads them in a table has to handle that.
- `disks[]`: `id` (`sataN`), `name` / `longName` (`Drive N`, the bay number DSM's UI shows, 硬碟 N in Chinese; it need not match N in `sataN`), `model` (trailing spaces), `status`, `smart_status`, `temp`, `size_total` (bytes, string), `used_by` (pool id, empty when unused), `unc` (bad sectors), `serial` (not printed by `nas`).
- `raidStatus` and `raidCrashedReason` are reported as numbers; their meanings are not documented (`nas storage --json` passes them through as `raid_status` / `crashed_reason`).

## Synology Web Assistant (DSM not running) and discovery

- When DSM is not installed or not booted (disks from another model, after a Mode 2 reset, a new box), port 5000 serves "Synology Web Assistant". `GET http://IP:5000/webman/get_state.cgi` (no session) returns `{"success": true, "data": {"has_disk": true, "dsinfo": {"model": "DS920+", "status": "sys_migrat", "build_ver": "6.2.4-25556", "ip_addr": "...", "mac_addr": "00:11:32:..", "disk_count": 4, "is_installing": false, "internet_install_version": "DSM 7.4.1-90080", "disk_sysinfo": {"model": "DS918+", "version": "6.2.3", "build_num": 25426, "admin_port": 5000}, "hostname": "SynologyNAS", ...}}}`.
- `dsinfo.status` values seen (the only two known): `sys_migrat` (the disks come from another model / DSM version; Web Assistant offers Migrate; `disk_sysinfo` says from what), `sys_crash` (after a RESET-button Mode 2 reset: "DSM has been reset", reinstall). Other values are shown as they are, with "open http://IP:5000".
- With DSM up, `/webman/get_state.cgi` returns an HTML error page and `webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.API.Auth` returns `{"success": true, ...}` JSON. DSM's port 5000 may answer with a redirect to HTTPS 5001 instead.
- AirPlay receivers (macOS, Apple TV, speakers) also listen on TCP 5000 (`Server: AirTunes/...`): an open 5000 says nothing; `nas discover` classifies by the answer.
- Synology MAC prefixes (OUI): `00:11:32`, `90:09:d0`. macOS `arp -an` prints MAC bytes without leading zeros (`0:11:32:a:b:4f`). A NAS with two LAN ports has two MACs that differ in the last byte (…:4f, …:50) and two addresses.
- `nas setup` and `nas doctor` look at `/webman/get_state.cgi` on an `http://` origin before signing in, and on `http://HOST:5000` when the origin does not answer or its API cannot be read. Only plain-HTTP answers count: an `https://` origin is pinned, so it goes through the pinned sign-in (a different certificate stays a FAIL) instead of being trusted unchecked; a Web Assistant answer is reported as "DSM is not running on HOST: Web Assistant status ... — disks from MODEL DSM VERSION" with the next step, and no sign-in is attempted.

## Beep (`SYNO.Core.Hardware.BeepControl`)

- `get` v1: the alarm settings as booleans (seen: `fan_fail`, `volume_or_cache_crash`, `poweron_beep`, ...), `support_*` flags for what the model has, and `beep_reason` only while the NAS beeps, e.g. `{"beep_reason": "reason_volume_or_cache_crash", "fan_fail": true, "volume_or_cache_crash": true, "poweron_beep": true, ...}`.
- Reasons `nas` names: `reason_volume_crash`, `reason_volume_or_cache_crash` (FAIL in `health` / `doctor`, pointing at `nas storage`), `reason_fan_fail`, `reason_power_on`, `reason_power_off`, `reason_reset_btn` (only `reason_volume_or_cache_crash` was seen on a real box; the others are expected names, not observed); any other `reason_x_y` is printed as "x y".
- `stop_beep` v1 without parameters is what the "Beep off" button in DSM's Control Panel sends (`onBeepOff` in `admin_center.js`): it silences the current beep and leaves the settings as they are. It is a write (`is_read_method` is false, so `nas api` wants `--allow-write` and MCP `api_read` refuses it); `nas beep off` sends it on purpose.

## Other quirks

- `SYNO.Core.System.Utilization`: load averages are multiplied by 100 (13 means 0.13). `memory` is in KB: `total_real` (what the kernel can use, 3856556 on a 4 GB DS920+), `memory_size` (installed, 4194304), `avail_real` (MemFree, without page cache), `cached`, `buffer`, `real_usage` (% used without cache and buffers), `total_swap`, `avail_swap`, `swap_usage` (%). `nas health` prints available = `avail_real + cached + buffer`, an upper bound: `cached` includes shared memory (tmpfs, shm) that cannot be dropped, so Linux `free -m` "available" (MemAvailable, not in the API) is lower (998 MB vs 760 MB with 185 MB shared on a DS920+ running GitLab). Swap used = `total_swap - avail_swap`.
- Memory hardware: `SYNO.Core.System info` has `ram_size` (MB installed) and `cpu_vendor`, `cpu_family`, `cpu_series`, `cpu_cores`, `cpu_clock_speed`; no API reports the memory modules (Info Center shows `ram_size` only; `SYNO.Core.Hardware.MemoryLayout` is the DS216play transcoding memory setting and returns `null` elsewhere). Module details need `dmidecode` as root.
- File Station search (`SYNO.FileStation.Search start`): a comma-separated pattern list returns 0 hits; start one task per pattern. Only shares the signed-in account can see are searched.
- `SYNO.Storage.CGI.Smart.Scheduler set`: `id` inside `basic`/`app` must be the string `"-1"` (a number makes DSM answer HTTP 502); the schedule uses the old format `{date_type: 0, week_name: "0", hour: 3, min: 0, ...}`.
- `SYNO.Core.Storage.Disk deactivate_disk` (needs a `PasswordConfirm` token) answered success and did nothing for a disk outside the system RAID.
- `SYNO.Storage.CGI.Volume set_setting` (atime): send `desc` and `capacity_warn_percent` back unchanged with `atime_opt`, or they reset.
- A NAS that dials PPPoE itself uses it as the default gateway. Before disabling PPPoE set a gateway and DNS on the LAN interface, or the NAS loses internet access (updates, Cloud Sync).
- Cloud Sync: one connection per cloud account (a second answers 417); remote paths of tasks in one connection cannot overlap (424); an exclusion list means "everything not excluded syncs", including folders created later.
- Containers on the bridge network do not get UDP replies some P2P protocols need; `network_mode: host` does.

## Container Manager (`SYNO.Docker.*`, ContainerManager 24.0.2 on DSM 7.4.1)

All v1, from `ContainerManager/MainVue.js`. Before the package is installed the APIs are not registered (`nas inventory` says so).

- `SYNO.Docker.Container list` `{limit: -1, offset: 0, type: "all"}`: `containers[]` with `name`, `id`, `image`, `status`, `up_status` ("Up 31 minutes (healthy)"), `State` (Docker's: `Status`, `Health.Status`, `StartedAt`, ...), `Labels` (compose labels), `NetworkSettings`; no ports. `get {name}`: `details` (`docker inspect`, including `Config.Env`, `HostConfig.PortBindings`, `Mounts`) and `profile` (also env): secrets can be in both. `delete {name, force: false, preserve_profile: false}`.
- `SYNO.Docker.Container.Resource get`: `resources[]` `{name, cpu (%), memory (bytes), memoryPercent}`.
- `SYNO.Docker.Container.Log get {name, from: "", to: "", level: "", keyword: "", sort_dir: "DESC", offset, limit}`: `logs[]` `{created, docid, stream, text}` newest first, `total`.
- `SYNO.Docker.Image list {limit: -1, offset: 0, show_dsm: false}`: `images[]` `{repository, tags, id, size, created, upgradable}`.
- `SYNO.Docker.Project list`: an object keyed by project id (`{id, name, status, share_path, path, containerIds, ...}`; `status` `RUNNING`, `STOPPED`, `CREATED`, `BUILD_FAILED`). `get {id}`: the same plus `content` (the compose file) and `containers` (`docker inspect` records). `get_share_info {path}`: `{is_docker_compose_yml_exist, content, compose_path}` for a folder. `delete {id}`: removes the project and its containers (seen: a container left in state `created` by a failed build stayed once), not the folder's files.
- `SYNO.Docker.Project create`: exactly `{name, content, share_path, enable_service_portal: false, service_portal_name: "", service_portal_port: 0, service_portal_protocol: ""}`; `share_path` is the File Station path of an existing folder; DSM writes `compose.yaml` there and answers `{id, ...}`. The project is not built: `build_stream` does that.
- `build_stream`, `start_stream`, `stop_stream` (also `restart_stream`, `clean_stream`) `{id}`: a text stream (`responseFormat: "text"`), the docker compose output, last line `Exit Code: N`. A GET `/webapi/entry.cgi?api=SYNO.Docker.Project&version=1&method=build_stream&id="<id>"` with the session cookie and the `X-Syno-Token` header works; an unknown id answers a JSON error instead.
- Container Manager refuses a bind mount whose host folder does not exist: the build stream ends with `Error response from daemon: Bind mount failed: '/volume1/docker/x/cfg/app.conf' does not exist` and `Exit Code: 1`. Folders created through File Station inside a shared folder carry its ACL (`is_acl_mode: true`); `synoacltool -del DIR` as root removes it, then the Unix mode applies.

## File Station, Task Scheduler, time, network

- `SYNO.FileStation.List getinfo` v2 `{path: [...], additional: ["size", "owner", "time", "perm", "real_path"]}`: one record per path, `{"code": 408, "path": ...}` for a missing one; `perm` is `{posix: 755, is_acl_mode, acl: {...}}`. `SYNO.FileStation.Delete start` v2 `{path: [...], recursive: true}` -> `{taskid}`, then `status {taskid}` until `finished`. `SYNO.FileStation.Upload upload` v2 multipart: `path`, `create_parents`, `overwrite` before the file; the file keeps its local name. A GET of `SYNO.FileStation.Download` with the session cookie streams the file.
- Task Scheduler: `SYNO.Core.TaskScheduler list` v3 (`id`, `name`, `owner`, `real_owner`, `enable`, `type`, `next_trigger_time`, `action` = "Run: " + the script on one line), `get` v4 `{id, real_owner}` (`extra.script`, `schedule`), `run` v2 `{tasks: [{id, real_owner}]}`, `set_enable` v2 `{status: [{id, real_owner, enable}]}`, `delete` v2 `{tasks: [{id, real_owner}]}`; `SYNO.Core.TaskScheduler.Root create` v4 with a `SynoConfirmPWToken` from `SYNO.Core.User.PasswordConfirm`. A daily schedule: `{"date_type": 0, "week_day": "0,1,2,3,4,5,6", "hour": 3, "minute": 30, "repeat_hour": 0, "repeat_min": 0, "last_work_hour": 3, "repeat_date": 1001, "monthly_week": "[]"}` (as a JSON string); every N minutes: `hour: 0, minute: 0, repeat_min: N, last_work_hour: 23`.
- Time: `SYNO.Core.Region.NTP get|set` v3 (the UI's version; v1 `get` has no `date_format` / `time_format`): `{timezone: "Taipei", enable_ntp: "ntp", server, date_format: "Y-m-d", time_format: "H:i"}`; `get` adds `now`, `timestamp`, `date`, `hour`, `minute`, `second`. `listzone` v1: `zonedata[]` `{value: "Taipei", display, offset}`.
- Network: `SYNO.Core.Network.Interface list` (`ifname`, `ip`, `mask`, `use_dhcp`, `type`, `status`), `SYNO.Core.Network get` (`gateway`, `gateway_info.ifname`, `dns_primary`, `dns_secondary`). As root: `/usr/syno/sbin/synonet --manual IFACE IP MASK`, `--set_gateway GW`, `--set_dns DNS`, `--dhcp IFACE`; the files are `/etc/sysconfig/network-scripts/ifcfg-IFACE` and `/etc/sysconfig/network`.
- Tailscale package UI: `/webman/3rdparty/Tailscale/index.cgi/api/data` with the DSM session cookie (`id=<sid>`) returns status plus an `X-Csrf-Token` header and `_gorilla_csrf` cookie; `POST /api/up` with both and `{"Reauthenticate": true}` returns a login URL within seconds (`false` hangs). Node keys expire after 180 days unless key expiry is disabled in the Tailscale admin console. Outbound connections from the NAS into the tailnet need `tailscale configure-host` (root).

## MailPlus Server

`SYNO.MailPlusServer.*` of MailPlus Server 4.1.2, seen on a DS920+ (DSM 7.4.1) on 2026-12-14. Every API is `SYNO.MailPlusServer.<name>`; error 5566 = missing or invalid parameters, 5604 = not available on this server, 103/104 = method/version not in that API. Read calls (all answered with these parameters):

| API | v | method | params | data |
|---|---|---|---|---|
| `Util` | 2 | `initial_check` | - | `plusserver_initialized` (bool; set up or not), `is_migrating`; `mailserver_initialized` is the old Mail Server's, ignore |
| `ServerList` | 1 | `list` | - | `server_list: [{ip, server_name, deletable}]`, `balancer_enabled`, `cluster_syncing` |
| `Cluster` | 1 | `check_health` | - | `cluster_is_health` |
| `Version` | 1 | `check` | - | `need_upgrade` |
| `Service.SMTP` | 1 | `get` | - | `enable_smtp`, `smtp_port`, `enable_smtp_ssl`, `smtp_ssl_port`, `enable_smtp_tls`, `smtp_tls_port`, `account_type` |
| `SMTP.General` | 3 | `get` | - | `hostname`, `message_size_limit` (MB), `max_recipients`, `enable_smtp_auth`, ... |
| `IMAP_POP3` | 1 | `get` | - | `enable_imap`, `enable_imaps`, `enable_pop3`, `enable_pop3s` |
| `Domain` | 1 | `list` | `offset`, `limit` | `domains: [{domain_id, name, is_primary, user_num, ...}]`, `total` |
| `Domain.User` | 1 | `list` | `offset`, `limit`, `domain_id` | `users: [{id, name, is_activated, role, aliases: [{alias}]}]`, `total` |
| `Alias` | 2 | `list` | `offset`, `limit`, `alias: ""`, `query: ""`, `domain_id` | `alias_list`, `total` |
| `License` | 1 | `get_user_limit` / `get_active_user_num` | - | `limit` / `total` |
| `License` | 1 | `list_active_member` | `offset`, `limit`, `type: "user"` | `member_list: [{name, type}]`: `name` held the uid and `type` the account name; no `total` |
| `Queue` | 1 | `list` | `offset`, `limit` | `items` (each with `id`), `total`; `conf_get`: `maximal_queue_lifetime` (hours) |
| `Audit.TransactionLog` | 1 | `list` | `offset`, `limit`, optional `time_from` | `items: [{log_id, msgid, sender, rcpt, ori_rcpt, subject, status, status_detail, src_ip, timestamp, sec_type, sec_event, attachment_count}]`, `total`: the per-message mail log |
| `SecurityDashboard` | 1 | `get_threat_info` | - | `anti_spam_status`, `anti_virus_status` (`disabled` when off), `threat_count: {spam, virus, dnsbl, content, attachment, blacklist, spf, dkim, dmarc, mcp}`, `last_updated_time` (unix) |
| `Security.VirusQuarantine` | 2 | `list` | `offset`, `limit` | `mail_list: [{mail_uid, time, sender, recipient, subject, virus}]`, `total` |
| `Security.MCPQuarantine` / `Security.ModerationQuarantine` | 1 | `list` | `offset`, `limit` | `mail_list` (content policy adds `mcp_score`, `mcp_required`, `mcp_report`), `total` |
| `Spam.ReportedSpam` / `Spam.ReportedHam` | 1 | `list` | `offset`, `limit` | `mail_list`, `total` |
| `Diagnosis` | 2 | `mailserver_check` | - | `settings: [{key, status}]`, status `good` or `warning` (e.g. `spam_enable`, `anti_virus_enable`, `enable_dkim`, `enable_dmarc`, `postscreen_enable` while those are off) |
| `Security` | 4 | `get_spam` | - | `enable`, `enable_auto_update`, `enable_auto_learn`, `enable_greylist`, `enable_postscreen`, `move_spam_into_junk`, ... |
| `Security` | 1 | `get_anti_spam_update_status` | - | `status` (`none` when idle) |

- `Audit.TransactionLog list` `time_from` must be a JSON **string** of unix seconds (`time_from="\"1797000000\""`, what the UI sends): sent as a number it is ignored and every entry comes back. The UI also sends `action: "enum"`; not needed. The order of the items was not observable (one entry); `nas mail log` sorts newest first and, when the first page is oldest first, reads the last page.
- Not usable here: `Log.Mail list` and `Log.Security list` (5604; `Audit.TransactionLog` replaces them), `Statistic get` (needs `scale`, `shift`, `date`), `Statistic get_analysis` v4 (needs `type`, `group_by`, `date_from`, `date_to`, `keywords`), `SecurityDashboard list_blocked_address` (needs `mail_type`, `address_type`, `period`), `Diagnosis blacklist_check_status` (5566 without parameters), `Security get` v2 (104), `Security get_antivirus` v4 (103).
- Writes (parameters from the MailPlus Server UI; `nas mail` sends these, not exercised on a real queue or quarantine yet): `Queue flush` / `delete` v1 `{queue_list: [id, ...]}` (retry / delete the selected messages), `Queue flush_all` / `delete_all` v1 `{}` (the UI adds `search_key`, `search_type` when its search box is used); `Security.VirusQuarantine` v2, `Security.MCPQuarantine` v1, `Security.ModerationQuarantine` v1 `release` / `delete` `{mail_uid_list: [uid, ...]}`; `Security update_anti_spam` v1 without parameters, then poll `get_anti_spam_update_status` (the values while it runs and when it ends were not observed). `License edit_activate_member` v1 `{activate_list: [{name: ACCOUNT, type: "user"}], deactivate_list: [], unselect_list: []}` answered `{default_active, total}`.
- First setup (what the wizard sends; single server, worked from the API): `CreateWizard` v7 `env_check {peer_info: [{server: IP, account: "", password: ""}]}`; `CreateWizard` v1 `get_node_weight {server: IP, account: "", password: ""}` gives the weight W; `Cluster` v3 `setup {peer_info: [same], role: {mailer: [IP], storager: [IP], balancer: [IP]}, mapping_info: [{client: IP, server: IP}], mailer_info: [{ip: IP, weight: W}], storage_info: [{server: IP, volume: "volume1"}]}` (synchronous, about 25 s); then `Service.SMTP` v1 `set`, `SMTP.General` v3 `set`, `IMAP_POP3` v1 `set` and `Domain` v1 `create_primary`, each with the same merged object: `{enable_smtp: true, account_type: "local", smtp_port: 25, enable_smtp_ssl: true, smtp_ssl_port: 465, enable_smtp_tls: true, smtp_tls_port: 587, account_domain_name: "", hostname: "mail.example.com", message_size_limit: 10, enable_smtp_auth: true, ignore_lan_auth: false, security_auth: true, reject_login_name_mismatch: true, skip_login_mismatch_check: false, reject_header_from_mismatch: true, max_recipients: 1000, max_hops: 50, enable_imap: true, enable_imaps: true, enable_pop3: true, enable_pop3s: true, security_imappop3_auth: true, name: "example.com", desc: "", default_alias_pattern: "<a>", is_automatically_adding_users: true}`. Afterwards `Util initial_check` v2 answers `plusserver_initialized: true`. IP is the NAS's own LAN address. The package needs Perl >= 5.34.1-0300 installed first (see Packages).
