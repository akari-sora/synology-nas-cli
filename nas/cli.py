"""Argument parsing and output for `nas`."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import traceback

from . import (__version__, alert, cert, commands, config, discover, docker, download, fs, incident, mail, manage, onboard,
               rootexec, security, selfmon, share, storage, tasks, upgrade)
from .backends import NasError, PasswordBackend, open_session
from .errors import set_no_input
from .credentials import Credentials

COMMANDS = {
    "setup": (None, "write the config and sign in once; reports missing information as JSON (exit 3)"),
    "doctor": (None, "check config, credentials, origin, TLS, login, DSM version, beep, 2FA, capabilities, clock"),
    "discover": (None, "find Synology boxes on the LAN (ARP, --subnet, --host) and tell DSM from Web Assistant "
                       "(DSM not installed / migratable / reset) from other devices; sends no credentials"),
    "whoami": (commands.whoami, "log in and show backend, origin, credential source, account, admin flag, DSM version"),
    "status": (commands.status, "model, DSM version, uptime, SA-26:13/18/19/20/21 and overall DSM-patch verdict"),
    "net": (commands.net, "interfaces, PPPoE, firewall | net static IFACE IP/PREFIX --gateway GW --dns DNS | "
                          "net dhcp IFACE (plan; --yes applies, with a check on the NAS that reverts to DHCP)"),
    "services": (commands.services, "SSH/FTP/SMB/AFP/NFS/rsync/QuickConnect/AutoBlock"),
    "inventory": (commands.inventory, "shares, packages (SA-26:14), containers, users, scheduled tasks"),
    "ransom-scan": (commands.ransom_scan, "search all shares for .L0CK3D / read-me3.txt"),
    "exposure": (commands.exposure, "TCP probe of the LAN and public addresses from this machine"),
    "health": (commands.health, "disks/SMART/temps, pools, volumes, UPS, CPU and memory"),
    "storage": (storage.storage, "pools with their RAID members (present vs designed, missing slots), volumes, "
                                 "disks (sataN and Drive N); why a pool is degraded or crashed"),
    "logs": (commands.logs, "connection-log summary: failed sign-ins, external successful sign-ins; --user NAME: "
                            "every entry of one account with its source IP"),
    "incident": (incident.incident, "C3RB3R/.L0CK3D audit (read-only); `incident fix` applies the hardening"),
    "upgrade": (upgrade.upgrade, "DSM manual update: download .pat, upload, PreCheck, install with --yes"),
    "pkg": (manage.pkg, "packages: list | start ID | stop ID | install ID [--dry-run] (dependencies first, the "
                        "whole tree) | uninstall ID | default-volume [VOL]"),
    "volume": (manage.volume, "volumes: list | atime VOLUME_ID {noatime|relatime}"),
    "tailscale": (manage.tailscale, "Tailscale package: status | login-url"),
    "beep": (manage.beep, "beep status (why the NAS beeps) | beep off (silence the current beep; alarm settings stay)"),
    "docker": (docker.docker, "Container Manager: ps | images | projects | logs CONTAINER | project get|build|start|"
                              "stop|delete ID|NAME | project create NAME --share-path P --compose FILE | "
                              "project update ID|NAME --compose FILE (plan; --yes applies)"),
    "task": (tasks.task, "Task Scheduler: list | create-root NAME --script FILE (--daily HH:MM | --every-min N) | "
                         "run | enable | disable | delete (--yes) NAME|ID"),
    "time": (manage.time_cmd, "time zone, NTP server and the NAS clock | time set [--timezone ZONE] [--ntp SERVER]"),
    "fs": (fs.fs, "File Station: ls [PATH] | mkdir PATH | get PATH [LOCAL | -o FILE] [--secret] | get -r NAS_DIR "
                  "LOCAL_DIR | put LOCAL_FILE DEST_DIR | put -r LOCAL_DIR DEST_DIR [--jobs N] [--verify md5|size] "
                  "[--check-skipped] [--dry-run] | verify -r LOCAL_DIR DEST_DIR [--manifest FILE] | rm PATH --yes"),
    "download": (download.download, "Download Station: list tasks | add one public HTTP(S) URL --dest /SHARE/folder "
                                    "(plan; --yes creates, then checks the task list) | wait TASK_ID [--timeout SEC] "
                                    "| fetch URL --dest /SHARE/folder [--timeout SEC] [--file /SHARE/folder/file --sha256 HEX] "
                                    "(reuse/add, wait, optionally verify bytes)"),
    "share": (share.share, "shared folders: list (volume, access, recycle bin, data checksum, encryption, free "
                           "space) | create NAME [--desc TEXT] [--vol /volumeN] [--recycle-bin] [--no-checksum] (plan; "
                           "--yes applies, then read back)"),
    "cert": (cert.cert, "DSM certificates: list | import --key FILE --cert FILE [--chain FILE] [--desc TEXT] "
                        "[--replace ID] [--assign SUBSCRIBER] | assign ID --subscriber NAME | --service SUBSCRIBER:SERVICE "
                        "| delete ID (writes: plan, --yes applies, then read back)"),
    "firewall": (security.firewall, "firewall rules: list | allow PORTS [--proto tcp|udp] [--from all|CIDR] --name NAME "
                                    "| remove NAME (a rule in global; plan, --yes applies the profile, then read back)"),
    "security": (security.security, "Control Panel > Security: show | autoblock [on|off] [--attempts N] [--within MIN] "
                                    "[--expire-days D] | protection on|off | trusted-proxy add|remove CIDR (plan; "
                                    "--yes applies, then read back)"),
    "mail": (mail.mail, "MailPlus Server: status | queue [flush|delete ID...|--all] | log [--since] | quarantine "
                        "[virus|content|moderation [release|delete UID...]] | reported | domains | users | aliases | "
                        "license [activate|deactivate USER...] | diagnose | security | antispam-update | setup "
                        "--domain D | domain add|primary|delete | hostname H | dkim DOMAIN | dns DOMAIN --public-ip IP | "
                        "antispam|antivirus|postscreen on|off | verify [spf|dkim|dmarc] [on|off] | blacklist-check | "
                        "send-test TO (writes: plan, --yes applies)"),
    "alert": (alert.alert, "health/security checks for a scheduler; exit 1 when something needs attention"),
    "root-exec": (rootexec.root_exec, "run a shell script once as root on the NAS (temporary root task); prints its "
                                      "output, exits with its exit code. The script must hold no secrets; Ctrl-C stops the wait, not the "
                                      "script, which runs until --timeout"),
    "alert-deploy": (selfmon.deploy, "run `alert --push` on the NAS itself (root task every N min) and point "
                                     "DSM's notification webhook at the same URL"),
    "login": (None, "log in once and cache the DSM session; --save stores the password in the OS keychain"),
    "logout": (None, "end the cached session; --forget also removes the keychain entry and trusted-device token"),
    "config": (None, "config init (write an example file) | config show (effective config, secrets masked)"),
    "trust": (None, "list the DSM certificates trusted on first use; --reset ORIGIN forgets one"),
    "mcp": (None, "Model Context Protocol server on stdin/stdout (for AI agents; see docs/MCP.md)"),
    "api": (commands.raw_api, "raw DSM API call, or --batch FILE.json (writes need --allow-write)"),
}

EPILOGS = {
    "share": """  nas share [list]       every shared folder the account can see: volume, the account's access (RW / RO),
                         recycle bin, data checksum, encryption, free space on its volume, description
  nas share create NAME [--desc TEXT] [--vol /volumeN] [--recycle-bin] [--no-checksum] [--dry-run] [--yes]
                         prints the plan (the exact SYNO.Core.Share create call, as JSON); --dry-run sends nothing; --yes,
                         NAS_YES=1 or y at the prompt creates it; without a terminal or with --no-input and without
                         --yes it exits 3. Then the list is read again: volume, description and recycle bin are
                         compared with what was asked, and File Station's share_right tells whether the signed-in
                         account can write to it (exit 1 with the Control Panel path when it cannot).
                         Data checksum (Btrfs volumes): on unless --no-checksum; DSM cannot change it after the
                         shared folder is created. Not encrypted, no quota; --vol may be left out when only one
                         volume is writable.""",
    "cert": """  nas cert [list]        every certificate: id, description, default, common name, SANs, issuer, validity,
                         and the services that use it (display name, SUBSCRIBER:SERVICE)
  nas cert import --key FILE --cert FILE [--chain FILE] [--desc TEXT] [--replace ID] [--assign SUBSCRIBER]...
                         adds a certificate, or with --replace ID replaces one in place (its services stay on it).
                         The key must be a PEM key without a passphrase; its content goes into the request to DSM
                         only. DSM makes an imported certificate the default whatever it is asked: nas sets the
                         previous default back right after and reads it back. --assign moves every service of that
                         subscriber (e.g. a package name such as MailPlus-Server) to the imported certificate.
  nas cert assign ID --subscriber NAME | --service SUBSCRIBER:SERVICE   (each repeatable)
                         moves those services to certificate ID (the services are read again right before sending)
  nas cert delete ID     only a certificate that is not the default and that no service uses (DSM answers success
                         for a default certificate and keeps it; the list is read back)
Every write prints its plan; --dry-run sends nothing; --yes, NAS_YES=1 or y at the prompt applies it; without a
terminal or with --no-input and without --yes it exits 3. Afterwards every certificate is read back: a service that
is not where it should be, or another default than before, exits 1.

The DSM web pages (DSM Desktop Service, system:default) are left alone: moving them, replacing the certificate that
holds them, or --assign system needs --include-dsm, and keeping the imported certificate as the default needs
--make-default. nas pins the certificate DSM presents on first use (tls.known_certs_file, one SHA-256 per origin);
once DSM presents another one, every request stops with exit 7 ("the TLS certificate of ORIGIN changed"), the
change itself included. Check the new certificate, then nas trust --reset ORIGIN for each origin in the config
(nas trust lists them): the next connection trusts and pins the certificate DSM presents. With tls.verify true the
new certificate has to pass this computer's CA and host name checks instead.""",
    "firewall": """  nas firewall [list]    the active profile: on/off, every interface's policy for unmatched traffic and its rules
  nas firewall allow 8080,8443 --name web [--proto tcp|udp] [--from all|192.168.1.0/24]
                         adds one allow rule to the profile's global rules (port_group custom; --proto default tcp;
                         --from default all); every other rule stays as read
  nas firewall remove web
                         takes the global rules of that name out again
The profile is then applied (Profile set, Profile.Apply start, status, stop); applying also turns the firewall on.
Before that, a change that could cut this session is checked: the address DSM logged for this session's newest
sign-in (the same check as incident fix's firewall change) must still reach DSM's port on every interface it reached
before. When it would not, or when that address cannot be told (a proxy, a loopback or public origin, NAT), the
change waits for --force-firewall (or --force). Adding an allow rule while the firewall is on is not checked: it only
lets more in. --dry-run sends nothing; --yes, NAS_YES=1 or y applies; afterwards the profile is read back and a fresh
sign-in over the same origin is tried.""",
    "security": """  nas security [show]    AutoBlock, its allow list, account protection, trusted proxies
  nas security autoblock [on|off] [--attempts N] [--within MIN] [--expire-days D]   (0 days: blocks never expire)
  nas security protection on|off   account protection (SYNO.Core.SmartBlock): locks out clients after failed sign-ins
  nas security trusted-proxy add|remove ADDRESS|CIDR
                         reverse proxies whose X-Forwarded-For DSM believes; outside the private
                         ranges (10/8, 172.16/12, 192.168/16, 100.64/10, loopback, link-local) it needs --force
Each setting is read again right before sending and sent back with the change; --dry-run sends nothing; --yes, NAS_YES=1 or y applies; then it is
read back (exit 1 when it differs).""",
    "fs": """put -r LOCAL_DIR DEST_DIR: LOCAL_DIR's own folder goes into DEST_DIR (a/ into /SHARE/backup makes
/SHARE/backup/a), with every folder and regular file under it. Before anything is sent: the shared folder must be
writable by the signed-in account and its volume must keep 5% of its size free after the upload (list_share
volume_status, else load_info). Then:
  same size on the NAS      skipped (that is the resume: run the same command again after a stop)
  different size on the NAS sent again, replacing the NAS copy (a partial file from a stopped upload); --force
                            sends every file again
  missing                   sent
--jobs N (default 2, at most 8) uploads at a time, each in its own HTTP connection on the same session.
--verify md5 (default with -r): the MD5 of each file is computed while it is sent and compared with the MD5 the NAS
computes (SYNO.FileStation.MD5); a mismatch removes the NAS copy and marks the file failed. --verify size: sizes only.
--check-skipped: before any upload, compare local and NAS MD5 for every same-size file that would be skipped. If one
differs, stop without uploading or replacing anything. Requires --verify md5; the check also runs with --dry-run.
The next upload starts while the NAS checks the previous file (at most N checks at a time; an upload waits for one),
so even --jobs 1 has the NAS take two streams: one upload and one MD5. An MD5 the NAS does not give (in time, or
at all) keeps the copy and marks the file failed (not verified); the NAS gets more time for a bigger file and for
more checks at once (the extra for checks at once stops at 2 hours per MD5; also with get -r and verify -r).
A connection error, HTTP error or dropped session is retried once per file. Failed files are listed at the end
(exit 1); running the same command again sends them, except files left on the NAS at full size without a matching
MD5 (a stop before their check ended, an MD5 the NAS did not give, a copy that could not be removed): the same size
is skipped, so check them with nas fs verify -r and the same arguments (Ctrl-C, exit 130, names them too). One line
per file on stderr: time, MB/s, check.
Symbolic links are not followed: nothing is sent for them; they are listed and written to
DEST_DIR/NAME/.nas-put-symlinks.json (path -> target, relative when it stays inside LOCAL_DIR) so a restore can
recreate them, also links that point outside LOCAL_DIR. --follow-symlinks sends what they point at instead.
--dry-run: what would be sent, skipped and checked; sends nothing.

verify -r LOCAL_DIR DEST_DIR: the same two arguments as put -r; checks DEST_DIR/NAME against LOCAL_DIR. Every
file: present on both sides, same size, and the local MD5 (read again from disk) equal to the NAS's MD5, also for
files put -r skipped by size. Also the folders, the symbolic links against .nas-put-symlinks.json, the file counts
and byte totals; files or folders only on the NAS count as differences. The manifest (path, size, MD5 of every file,
the links, the folders, the result) is written to DEST_DIR/NAME/.nas-verify-manifest.json and, with --manifest
FILE, here (mode 644). Exit 0 only when everything matches: the check to pass before deleting the local copy.

get -r NAS_DIR LOCAL_DIR: NAS_DIR's folder goes into LOCAL_DIR (LOCAL_DIR/NAME). A file here with the same size is
skipped (the resume); another size, or a folder or link in its place, is left alone and reported (--force replaces
regular files); nothing is written through a link. Each file is streamed to .NAME.nas-get-part, checked (size, and
--verify md5 by default: the MD5 computed while receiving against the NAS's) and then moved into place. The links in
.nas-put-symlinks.json are recreated when their target stays inside LOCAL_DIR; the others are listed (exit 1).
LOCAL_DIR's volume must keep 5% of its size free. --dry-run lists what would be fetched.""",
    "root-exec": """  nas root-exec --script fix-perms.sh [--stage-dir /docker/.nas-cli-deploy]
  echo 'synoacltool -get /volume1/docker/app/db' | nas root-exec --script -

--backend password: the script is uploaded to the staging folder; a temporary, disabled root Task Scheduler task
runs it with /bin/sh only if its SHA-256 matches, and is deleted afterwards (needs the account password, from the
credential chain). stdout and stderr come back together through a result file readable only by the signed-in
account (mode 600, no ACL), deleted after reading; nas exits with the script's exit code (124: killed at
--timeout). --backend local (on the NAS as root): runs it directly.

The script text is NOT private: while it runs, every DSM administrator (Control Panel > Task Scheduler, the
staging folder) and every account that can read the staging folder's shared folder can read it. Never put a
password, token or key in it; read secrets from a root-only file on the NAS instead. Lines that look like
secrets (password=..., --password X, token=..., PRIVATE-TOKEN, curl -u user:pass, https://user:pass@host,
mysql -pX, sshpass -p X, private keys) are refused unless --force: a best-effort hint, not a guarantee.""",
    "mail": """reads (one sign-in each; status makes all its reads in that one session):
  nas mail [status]                    package, setup, cluster, SMTP/IMAP/POP3, host name, domains, licenses,
                                       queue size, anti-spam/anti-virus, diagnosis; exit 1 with problems or a
                                       read that failed (listed under errors)
  nas mail queue [--limit 100] [--offset 0]
  nas mail log [--limit 50] [--since 24h|7d|YYYY-MM-DD|'YYYY-MM-DD HH:MM']   per-message log, newest first
  nas mail quarantine [virus|content|moderation] [--limit 50]
  nas mail reported [spam|ham]         mail users reported as spam / not spam
  nas mail domains | users [--domain ID|NAME] | aliases [--domain ID|NAME] | license
  nas mail diagnose                    MailPlus Server's own checks; exit 1 when one is not good
  nas mail security                    anti-spam settings, threat counts, rule update status
  nas mail dkim DOMAIN                 DKIM on/off, selector, key length and the TXT record to publish
  nas mail dns DOMAIN --public-ip IP [--hostname mail.DOMAIN] [--dns-server 1.1.1.1]
                                       the A, MX, SPF, DKIM, DMARC records and the PTR the domain needs,
                                       each checked against public DNS (UDP/TCP 53 from this computer):
                                       present, missing, different, generic (ISP-style PTR); exit 1 unless
                                       all are present
  nas mail blacklist-check             the last DNS blacklist check MailPlus Server stored; exit 1 if listed
  nas mail verify [spf|dkim|dmarc]     the SPF, DKIM and DMARC checks on incoming mail (on/off)

writes (print the plan; --dry-run sends nothing; --yes, NAS_YES=1 or y at the prompt applies; --no-input
without --yes exits 3; IDs are looked up in a fresh list first, an unknown one stops the command):
  nas mail queue flush ID... | queue flush --all --yes       retry delivery now
  nas mail queue delete ID... | queue delete --all --yes     remove queued mail (it is not delivered)
  --all (every queued message) applies only with --yes typed on that command line: with NAS_YES=1, config
  assume_yes or a yes at the prompt it prints the plan and exits 3.
  nas mail quarantine KIND release UID...              deliver quarantined mail to its recipients
  nas mail quarantine KIND delete UID...
  nas mail antispam-update [--timeout 60]              download new anti-spam rules, wait for the status
  nas mail setup --domain D [--hostname mail.D] [--volume /volumeN] [--ip A]
                                                       first setup on this NAS (single server): CreateWizard
                                                       env_check, get_node_weight, Cluster setup (~25 s), SMTP,
                                                       IMAP/POP3, primary domain; refused when set up already;
                                                       --resume: only the steps after Cluster setup
  nas mail domain add NAME [--desc TEXT] | domain primary NAME|ID | domain delete NAME|ID (not the primary)
  nas mail hostname mail.example.com                   SMTP host name (every other SMTP setting kept)
  nas mail dkim DOMAIN [--generate [--bits 2048]] [--enable|--disable] [--selector mail]
  nas mail antispam on|off | antivirus on|off | postscreen on|off   the other settings are sent back as read
  nas mail license activate USER... | license deactivate USER...
  nas mail verify spf|dkim|dmarc on|off               checks on incoming mail; DMARC needs SPF and DKIM on,
                                                       SPF or DKIM off turns DMARC off too
  nas mail send-test TO [--from ADDR] [--timeout 60]   one message through MailPlus Server's sendmail (a
                                                       temporary root task: needs deploy.stage_dir or --stage-dir),
                                                       then its status in the mail log
An option that does not belong to the action (e.g. --since on queue delete) stops the command.
MCP: mail_queue_flush / mail_queue_delete with all: true, mail_quarantine_release with kind virus,
mail_setup, mail_domain_delete, turning anti-spam, anti-virus or postscreen off and mail_verify_set
with enabled: false apply only with confirm: true in that call (--auto-confirm does not cover them).""",
    "incident": """contain (first response while files are being encrypted):
  nas incident contain                 list candidate encryptor processes (known names, executables in
                                       /tmp, /dev/shm, /volume*/@tmp, *.L0CK3D / read-me3.txt files open
                                       for writing, high CPU outside Synology paths,
                                       incident.ioc_process_names). Executables under Synology paths need
                                       a reason besides the open files. PID 1, kernel threads and the
                                       scanning script with its parents are never signalled.
  nas incident contain --yes           SIGSTOP each candidate whose start time and executable still
                                       match the scan; verify every thread is stopped (T); D =
                                       waiting on I/O, check again. Memory and keys stay in place for a
                                       memory capture (https://github.com/soimy/c3rb3r-rescue)
  --pid N (repeatable)                 add explicit PIDs (same exclusions; a note for Synology paths)
  --stop-sync                          also stop the running Cloud Sync, Synology Drive, Hyper Backup and
                                       Container Manager packages (every container stops with Container
                                       Manager); the stopped ones are recorded for --release
  --save-exe DIR                       copy each candidate's executable into DIR on the NAS (root-only, 700)
  --release                            SIGCONT the PIDs the last freeze recorded; start paused packages
Runs as root through a temporary Task Scheduler task (--backend password, needs deploy.stage_dir) or
directly with --backend local. JSON: schemas/incident-contain.schema.json.

rescue (memory capture and key recovery with https://github.com/soimy/c3rb3r-rescue, fetched at
incident.rescue_commit):
  nas incident rescue --yes --capture-dir /usbshare1/rescue
        contain -> clone + verify the toolkit -> capture_process_memory.py for each frozen PID (as root,
        into a new case folder; refused on the volume holding the encrypted data, override
        --force-same-volume) -> download -> venv (pip --require-hashes) + self-tests
        -> recover_process_key.py candidates. --force-unverified-key, --force-unpinned-toolkit; --force = all
  ... --sample /share/file.L0CK3D [--expected-sha256 HEX]   test every candidate on a copy
  ... --decrypt-from /share/folder --decrypt-to /mnt/usb/out  decrypt copies with the verified candidate
  --workdir DIR keeps state.json; the same command continues where it stopped. --keep-on-nas stops after
  the capture. JSON: schemas/incident-rescue.schema.json.""",
}

NO_SESSION = ("config", "login", "logout", "trust", "mcp", "setup", "doctor", "discover")


def build_parser() -> argparse.ArgumentParser:
    cfg = config.get()
    p = argparse.ArgumentParser(prog="nas", description="CLI for a Synology NAS (DSM 7) and the C3RB3R/.L0CK3D "
                                "incident. Config: " + (config.loaded_from() or "built-in defaults") + ".")
    p.add_argument("--version", action="version", version=f"nas {__version__}")
    p.add_argument("--backend", choices=["chrome", "password", "local"], default=config.default_backend(),
                   help="password: log in over HTTPS with the credential chain (default); chrome: reuse a logged-in "
                        "DSM tab in Google Chrome (macOS); local: on the NAS as root, via synowebapi (no login)")
    p.add_argument("--origin", action="append",
                   help="DSM origin of the Chrome tab (repeatable; default: chrome_origins from the config)")
    p.add_argument("--lan-origin", "--dsm-origin", dest="lan_origin", action="append",
                   help="origin(s) for --backend password, tried in order (repeatable or comma-separated; default: "
                        + (", ".join(cfg["origins"]) or "origins from the config") + ")")
    p.add_argument("--op-item", help="1Password item op://VAULT/ITEM with fields username/password "
                                     "(overrides credentials.op_username/op_password)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--no-input", action="store_true",
                   help="answer prompts with exit code 3 instead of waiting (also NAS_NO_INPUT=1, and automatic when "
                        "stdin is not a terminal)")
    p.add_argument("--yes", dest="global_yes", action="store_true",
                   help="accept every confirmation (also NAS_YES=1 or config assume_yes)")
    p.add_argument("--force", dest="global_force", action="store_true",
                   help="apply every override at once (--force-firewall, --force-admin, snapshot rotation, reinstall)")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")
    for name, (_, help_text) in COMMANDS.items():
        sp = sub.add_parser(name, help=help_text, description=help_text, epilog=EPILOGS.get(name),
                            formatter_class=argparse.RawDescriptionHelpFormatter)
        if name == "ransom-scan":
            sp.add_argument("--timeout", type=int, default=3600, help="give up polling after N seconds")
            sp.add_argument("--pattern", help="override the glob list (comma-separated, one search task each), "
                                              "e.g. '*.html' as a positive control")
        if name == "discover":
            sp.add_argument("--subnet", action="append", metavar="CIDR",
                            help="also TCP-probe ports 5000/5001 on every address of this network (repeatable; at most "
                                 f"{discover.MAX_SUBNET} addresses each), e.g. 192.168.1.0/24")
            sp.add_argument("--host", action="append", metavar="IP", help="also classify this address (repeatable)")
            sp.add_argument("--probe-timeout", type=float, default=0.5, help="seconds per TCP connect (--subnet)")
            sp.add_argument("--timeout", type=float, default=discover.HTTP_TIMEOUT, help="seconds per HTTP request")
        if name == "exposure":
            sp.add_argument("--probe-timeout", type=float, default=1.5, help="seconds per TCP connect")
        if name == "net":
            sp.add_argument("action", nargs="?", choices=["show", "static", "dhcp"], default="show")
            sp.add_argument("iface", nargs="?", metavar="IFACE", help="static/dhcp: LAN interface, e.g. eth1")
            sp.add_argument("address", nargs="?", metavar="IP/PREFIX", help="static: e.g. 192.168.1.20/24")
            sp.add_argument("--gateway", metavar="GW", help="static: default gateway")
            sp.add_argument("--dns", metavar="DNS", help="static: DNS server")
            sp.add_argument("--stage-dir", metavar="PATH",
                            help="static/dhcp: File Station folder for the root script and its result "
                                 "(default: deploy.stage_dir)")
        if name == "logs":
            sp.add_argument("--since", help="only entries at/after this time: YYYY-MM-DD or 'YYYY-MM-DD HH:MM'")
            sp.add_argument("--limit", type=int, default=20000, help="max entries to fetch (newest first)")
            sp.add_argument("--top", type=int, default=10, help="how many users/IPs to list")
            sp.add_argument("--user", metavar="NAME", help="also every entry of this account (case-insensitive): "
                                                           "when, from which IP (LAN or not), to what, ok or failed")
        if name == "upgrade":
            sp.add_argument("--pat", help="use this .pat instead of downloading the latest official one")
            sp.add_argument("--dry-run", action="store_true", help="only show current/target versions")
            sp.add_argument("--yes", action="store_true", help="install after PreCheck (the NAS reboots)")
            sp.add_argument("--install-update", action="store_true",
                            help="also install a DSM Update pack for the current build (explicit opt-in: "
                                 "the Update-pack install has not yet run on a real NAS; the NAS reboots)")
            sp.add_argument("--force", action="store_true", help="proceed even if already on the latest build")
            sp.add_argument("--wait-only", action="store_true",
                            help="just wait until DSM is back and dsm_upgrade_all_done is true")
            sp.add_argument("--download-dir", default=config.path(cfg["upgrade"]["cache_dir"]),
                            help="where downloaded .pat files go")
            sp.add_argument("--lang", default=cfg["upgrade"]["lang"], help="language of PreCheck notes (enu, cht, ...)")
            sp.add_argument("--timeout", type=int, default=3600, help="seconds to wait for the reboot")
        if name == "pkg":
            sp.add_argument("action", choices=["list", "start", "stop", "install", "uninstall", "default-volume"])
            sp.add_argument("pkg_id", nargs="?", metavar="ID", help="package ID (for default-volume: /volumeN)")
            sp.add_argument("--volume", help="install: target volume (default: Package Center default)")
            sp.add_argument("--remove-data", action="store_true",
                            help="uninstall: tick the wizard's 'also delete data' options")
            sp.add_argument("--dry-run", action="store_true",
                            help="install: print the plan (the whole dependency tree, leaves first); install nothing")
            sp.add_argument("--timeout", type=int, default=900, help="seconds to wait for the operation")
        if name == "volume":
            sp.add_argument("action", choices=["list", "atime"])
            sp.add_argument("volume_id", nargs="?", metavar="VOLUME_ID", help="e.g. volume_1")
            sp.add_argument("mode", nargs="?", choices=["noatime", "relatime"])
        if name == "beep":
            sp.add_argument("action", nargs="?", choices=["status", "off"], default="status")
        if name == "docker":
            sp.add_argument("action", choices=["ps", "images", "projects", "project", "logs"])
            sp.add_argument("ref", nargs="?", metavar="SUB|CONTAINER",
                            help="logs: container name; project: get, create, update, build, start, stop or delete")
            sp.add_argument("name", nargs="?", metavar="ID|NAME", help="project id or exact name (create: the new name)")
            sp.add_argument("--share-path", metavar="PATH",
                            help="project create: File Station folder for the project, e.g. /docker/NAME "
                                 "(created if missing)")
            sp.add_argument("--compose", metavar="FILE", help="project create / update: local compose file")
            sp.add_argument("--no-acl", action="store_true",
                            help="project create: make missing bind-mount folders as root without ACL (mode 755), "
                                 "for images that check folder permissions (PostgreSQL)")
            sp.add_argument("--stage-dir", metavar="PATH",
                            help="project create --no-acl: File Station folder for the root script's result "
                                 "(default: deploy.stage_dir)")
            sp.add_argument("--show-compose", action="store_true",
                            help="project get / update: print lines that look like secrets too (redacted by default)")
            sp.add_argument("--dry-run", action="store_true", help="project update: print the plan (the diff); send nothing")
            sp.add_argument("--summary", action="store_true",
                            help="project update: counts and image: lines only, no diff lines (what nas mcp returns)")
            sp.add_argument("--lines", type=int, metavar="N",
                            help="logs: last N lines (default 100); build/start/stop: tail lines to print (default 20)")
            sp.add_argument("--timeout", type=int, default=3600,
                            help="build/start/stop: longest wait for more output, seconds")
        if name == "task":
            sp.add_argument("action", choices=["list", "create-root", "run", "enable", "disable", "delete"])
            sp.add_argument("name", nargs="?", metavar="NAME|ID", help="task name (exact) or id; create-root: the new name")
            sp.add_argument("--script", metavar="FILE", help="create-root: shell script for the task (- reads stdin); "
                                                             "every DSM administrator can read it, so no secrets")
            sp.add_argument("--daily", metavar="HH:MM", help="create-root: run every day at this time (NAS clock)")
            sp.add_argument("--every-min", type=int, choices=list(tasks.EVERY_MIN), metavar="N",
                            help="create-root: run every N minutes (" + ", ".join(map(str, tasks.EVERY_MIN)) + ")")
            sp.add_argument("--disabled", action="store_true", help="create-root: create it disabled")
            sp.add_argument("--show-script", action="store_true",
                            help="list: print every script in full, lines that look like secrets included "
                                 "(redacted by default)")
        if name == "time":
            sp.add_argument("action", nargs="?", choices=["show", "set"], default="show")
            sp.add_argument("--timezone", metavar="ZONE", help="set: Control Panel time zone name, e.g. Taipei")
            sp.add_argument("--ntp", metavar="SERVER", help="set: NTP server (NTP is turned on), e.g. time.google.com")
        if name == "fs":
            sp.add_argument("action", choices=["ls", "mkdir", "get", "put", "verify", "rm"])
            sp.add_argument("paths", nargs="*", metavar="PATH",
                            help="File Station paths (/SHARE/dir/file); get: PATH [LOCAL]; put: LOCAL_FILE DEST_DIR; "
                                 "put -r: LOCAL_DIR DEST_DIR")
            sp.add_argument("--secret", action="store_true",
                            help="get: write LOCAL with mode 600 (other downloads: 0666 minus the umask); not to stdout")
            sp.add_argument("--no-follow", action="store_true",
                            help="get: LOCAL is the file itself; an existing folder or link there is refused, never "
                                 "written through (what nas mcp uses)")
            sp.add_argument("-o", "--output", metavar="FILE",
                            help="get: write the file here (a folder keeps the NAS file name; --force overwrites); "
                                 "default: stdout")
            sp.add_argument("--timeout", type=int, default=600, help="rm: seconds to wait for File Station")
            sp.add_argument("-r", "--recursive", action="store_true",
                            help="put, get, verify: a folder and everything in it (see below)")
            sp.add_argument("--jobs", type=int, metavar="N",
                            help=f"put -r, get -r, verify -r: files at a time (default 2, at most {fs.MAX_JOBS})")
            sp.add_argument("--verify", choices=["md5", "size"],
                            help="put, get -r: compare the NAS's MD5 with the one computed while the bytes stream "
                                 "(default with -r), or the size only (default for one file)")
            sp.add_argument("--follow-symlinks", action="store_true",
                            help="put -r, verify -r: the content symbolic links point at instead of the links")
            sp.add_argument("--check-skipped", action="store_true",
                            help="put -r: MD5-check same-size files before uploading; stop on a conflict")
            sp.add_argument("--manifest", metavar="FILE",
                            help="verify -r: also write the manifest (path, size, MD5, links) to this local file")
            sp.add_argument("--dry-run", action="store_true",
                            help="put, get -r: list what would be sent or fetched; change nothing")
        if name == "download":
            sp.add_argument("action", nargs="?", choices=["list", "add", "wait", "fetch"], default="list")
            sp.add_argument("url", nargs="?", help="add/fetch: public HTTP(S) URL; wait: Download Station task ID")
            sp.add_argument("--dest", metavar="/SHARE/folder", help="add/fetch: NAS shared folder to save the file")
            sp.add_argument("--dry-run", action="store_true", help="add/fetch: show the plan without creating a task")
            sp.add_argument("--timeout", type=int, metavar="SEC", help="wait/fetch: stop after 0..86400 seconds (default 600)")
            sp.add_argument("--file", metavar="/SHARE/folder/file", help="fetch --sha256: exact NAS file to verify")
            sp.add_argument("--sha256", metavar="HEX", help="fetch: stream --file back to check its SHA-256 without a local copy")
        if name == "share":
            sp.add_argument("action", nargs="?", choices=["list", "create"], default="list")
            sp.add_argument("name", nargs="?", metavar="NAME",
                            help="create: the new shared folder (letters, digits, . _ -; at most 32)")
            sp.add_argument("--desc", metavar="TEXT", help="create: description")
            sp.add_argument("--vol", metavar="/volumeN", help="create: the volume (default: the only writable one)")
            sp.add_argument("--recycle-bin", action="store_true",
                            help="create: turn the recycle bin on (administrators only); default off")
            sp.add_argument("--checksum", dest="checksum", action="store_true", default=None,
                            help="create: data checksum for advanced data integrity (Btrfs; the default there). It "
                                 "cannot be changed after the shared folder is created")
            sp.add_argument("--no-checksum", dest="checksum", action="store_false",
                            help="create: no data checksum (e.g. for databases and virtual machines)")
            sp.add_argument("--dry-run", action="store_true", help="create: print the plan; send nothing")
        if name == "cert":
            sp.add_argument("action", nargs="?", choices=list(cert.ACTIONS), default="list")
            sp.add_argument("id", nargs="?", metavar="ID", help="assign, delete: the certificate (nas cert list)")
            sp.add_argument("--key", metavar="FILE", help="import: PEM private key without a passphrase (its content "
                                                          "goes to DSM only, never to the output)")
            sp.add_argument("--cert", metavar="FILE", help="import: PEM certificate")
            sp.add_argument("--chain", metavar="FILE", help="import: PEM intermediate certificate(s)")
            sp.add_argument("--desc", metavar="TEXT", help="import: description (default: the replaced "
                                                           "certificate's, else empty)")
            sp.add_argument("--replace", metavar="ID", help="import: replace this certificate in place; its services "
                                                            "stay on it")
            sp.add_argument("--assign", action="append", metavar="SUBSCRIBER",
                            help="import: move every service of this subscriber (e.g. a package name) to the imported "
                                 "certificate (repeatable)")
            sp.add_argument("--subscriber", action="append", metavar="NAME",
                            help="assign: every service of this subscriber (repeatable)")
            sp.add_argument("--service", action="append", metavar="SUBSCRIBER:SERVICE",
                            help="assign: one service as nas cert list shows it (repeatable)")
            sp.add_argument("--include-dsm", action="store_true",
                            help="import, assign: also move the DSM web pages (system:default) or replace the "
                                 "certificate that holds them; see below for what that does to nas")
            sp.add_argument("--make-default", action="store_true",
                            help="import: keep the imported certificate as DSM's default (else the previous default "
                                 "is set back)")
            sp.add_argument("--dry-run", action="store_true", help="import, assign, delete: print the plan; send nothing")
        if name == "firewall":
            sp.add_argument("action", nargs="?", choices=list(security.FW_ACTIONS), default="list")
            sp.add_argument("target", nargs="?", metavar="PORTS|NAME",
                            help="allow: ports, e.g. 8080,8443; remove: the rule's name")
            sp.add_argument("--name", metavar="NAME", help="allow: the rule's name (remove takes it)")
            sp.add_argument("--proto", choices=["tcp", "udp"], help="allow: protocol (default tcp)")
            sp.add_argument("--from", dest="source", metavar="all|CIDR",
                            help="allow: source addresses (default all), e.g. 192.168.1.0/24")
            sp.add_argument("--force-firewall", action="store_true",
                            help="apply even when the lockout check does not pass")
            sp.add_argument("--dry-run", action="store_true", help="allow, remove: print the plan; send nothing")
        if name == "security":
            sp.add_argument("action", nargs="?", choices=list(security.SEC_ACTIONS), default="show")
            sp.add_argument("rest", nargs="*", metavar="ARG", help="autoblock: on|off; protection: on|off; "
                                                                   "trusted-proxy: add|remove ADDRESS|CIDR")
            sp.add_argument("--attempts", type=int, metavar="N", help="autoblock: failed sign-ins that block")
            sp.add_argument("--within", type=int, metavar="MIN", help="autoblock: within this many minutes")
            sp.add_argument("--expire-days", type=int, metavar="D", help="autoblock: blocks expire after D days "
                                                                         "(0: never)")
            sp.add_argument("--dry-run", action="store_true", help="changes: print the plan; send nothing")
        if name == "mail":
            sp.add_argument("action", nargs="?", choices=list(mail.ACTIONS), default="status")
            sp.add_argument("rest", nargs="*", metavar="ARG",
                            help="queue: flush|delete ID...; quarantine: KIND [release|delete UID...]; reported: spam|ham")
            sp.add_argument("--limit", type=int, help="list length (queue 100, log 50, quarantine/reported 50; at most "
                                                      f"{mail.MAX_ITEMS})")
            sp.add_argument("--offset", type=int, help="queue, quarantine, reported: skip N entries (default 0)")
            sp.add_argument("--since", help="log: 30m, 24h, 7d, YYYY-MM-DD or 'YYYY-MM-DD HH:MM' (this computer's time)")
            sp.add_argument("--domain", metavar="ID|NAME", help="users, aliases: one domain (default: every domain); setup: the primary mail domain")
            sp.add_argument("--all", action="store_true",
                            help="queue flush|delete: every queued message instead of IDs; applies only with --yes "
                                 "on the same command line (NAS_YES, assume_yes and the prompt do not count)")
            sp.add_argument("--dry-run", action="store_true", help="writes: print the plan; send nothing")
            sp.add_argument("--timeout", type=int,
                            help="antispam-update: seconds to wait for the status; send-test: for the mail log entry "
                                 "(default 60)")
            c = sp.add_argument_group("setup, domains, DKIM, DNS, test message")
            c.add_argument("--hostname", metavar="HOST", help="setup: SMTP host name (default mail.DOMAIN); dns: the "
                                                              "mail host to check (default: MailPlus Server's)")
            c.add_argument("--volume", metavar="/volumeN", help="setup: volume for the mail data (default: the "
                                                                "package's volume)")
            c.add_argument("--ip", metavar="IP", help="setup: the NAS address MailPlus Server uses (default: the only "
                                                      "one CreateWizard get_node_ip_list reports)")
            c.add_argument("--resume", action="store_true",
                           help="setup: send only the steps after Cluster setup (SMTP, IMAP/POP3, primary domain), "
                                "for a setup that stopped there")
            c.add_argument("--desc", metavar="TEXT", help="domain add: description")
            c.add_argument("--generate", action="store_true", help="dkim: generate a new key pair")
            c.add_argument("--bits", type=int, choices=[1024, 2048, 4096], help="dkim --generate: key length "
                                                                                 "(default 2048)")
            c.add_argument("--enable", action="store_true", help="dkim: sign outgoing mail")
            c.add_argument("--disable", action="store_true", help="dkim: stop signing")
            c.add_argument("--selector", metavar="S", help="dkim: selector (default: the current one, else mail)")
            c.add_argument("--public-ip", metavar="IP", help="dns: the public IPv4 address mail comes from")
            c.add_argument("--dns-server", metavar="IP", help="dns: resolver to ask (default 1.1.1.1)")
            c.add_argument("--from", dest="sender", metavar="ADDR", help="send-test: sender (default postmaster@ "
                                                                          "the primary domain)")
            c.add_argument("--stage-dir", metavar="PATH", help="send-test: File Station folder for the root task's "
                                                               "result (default: deploy.stage_dir)")
        if name == "tailscale":
            sp.add_argument("action", choices=["status", "login-url"])
            sp.add_argument("--timeout", type=int, default=60, help="seconds to wait for /api/up")
            sp.add_argument("--force", action="store_true", help="login-url: reauthenticate even if Running")
        if name == "alert":
            sp.add_argument("--state", default=alert.default_state(), help="baseline/state file")
            sp.add_argument("--window", type=int, default=60, help="minutes of connection log to look at")
            sp.add_argument("--since", help="log window start instead of --window: 'YYYY-MM-DD HH:MM'")
            sp.add_argument("--failed-threshold", type=int, default=20, help="failed sign-ins in the window")
            sp.add_argument("--log-limit", type=int, default=5000, help="max log entries to fetch")
            sp.add_argument("--no-update", action="store_true", help="don't write the state file")
            sp.add_argument("--key-days", type=int, default=14, help="warn when the Tailscale key expires within N days")
            sp.add_argument("--push", metavar="FILE",
                            help='JSON {"url", "header"} of a webhook: POST only what changed since the last push '
                                 "(push state: <state>-pushed.json)")
        if name == "root-exec":
            sp.add_argument("--script", required=True, metavar="FILE", help="shell script for /bin/sh; - reads it from stdin")
            sp.add_argument("--timeout", type=int, default=300,
                            help="seconds the script may run; then it is killed (exit 124)")
            sp.add_argument("--stage-dir", metavar="PATH",
                            help="File Station folder for the upload and the result (default: deploy.stage_dir), "
                                 "e.g. /docker/.nas-cli-deploy")
        if name == "alert-deploy":
            sp.add_argument("--interval", type=int, choices=[1, 5, 10, 15, 20, 30],
                            help="minutes between runs on the NAS (default: deploy.interval_min)")
            sp.add_argument("--webhook-item", metavar="op://VAULT/ITEM",
                            help="1Password item: website = webhook URL, field `header` (default: the webhook section "
                                 "of the config)")
            sp.add_argument("--no-dsm-webhook", action="store_true",
                            help="leave DSM's notification webhook alone")
            sp.add_argument("--test", action="store_true",
                            help="send DSM's test notification through the webhook")
        if name == "incident":
            sp.add_argument("action", nargs="?", choices=["fix", "contain", "rescue"],
                            help="fix: apply the hardening (see --dry-run); contain: freeze encryptor processes; "
                                 "rescue: capture their memory and recover the file key (c3rb3r-rescue)")
            sp.add_argument("--probe", action="store_true", help="TCP-probe the public address from this machine")
            sp.add_argument("--probe-timeout", type=float, default=1.5, help="seconds per TCP connect")
            sp.add_argument("--scan", action="store_true", help="search every share for ransom notes (minutes)")
            sp.add_argument("--deep", action="store_true",
                            help="indicators of compromise: one read-only root script (temporary Task Scheduler "
                                 "task, or directly with --backend local) checks logs, cron, files, users, SSH keys, "
                                 "processes and outbound connections")
            sp.add_argument("--scan-timeout", type=int, default=3600, help="give up the scan after N seconds")
            sp.add_argument("--log-limit", type=int, default=10000, help="connection-log entries to read")
            sp.add_argument("--hours", type=int, default=24, help="window for the failed sign-in count")
            sp.add_argument("--failed-threshold", type=int, default=20, help="failed sign-ins that make a WARN")
            c = sp.add_argument_group("incident contain")
            c.add_argument("--pid", type=int, action="append", help="freeze this PID too (repeatable)")
            c.add_argument("--release", action="store_true", help="SIGCONT the PIDs of the last freeze; restart "
                                                                   "packages paused with --stop-sync")
            c.add_argument("--stop-sync", action="store_true",
                           help="also stop the running Cloud Sync, Synology Drive, Hyper Backup and Container Manager "
                                "packages (every container stops with Container Manager); --release starts the "
                                "packages it stopped")
            c.add_argument("--save-exe", metavar="DIR", help="copy each candidate's executable into DIR on the NAS "
                                                             "(created root-only, mode 700)")
            c.add_argument("--cpu-threshold", type=float, default=50.0,
                           help="average CPU %% that makes a process outside Synology paths a candidate")
            r = sp.add_argument_group("incident rescue")
            r.add_argument("--workdir", metavar="DIR", help="local work folder (state.json; run again to continue); "
                                                            "default ~/.local/share/synology-nas-cli/rescue/<time>")
            r.add_argument("--no-contain", action="store_true", help="skip the freeze (processes already stopped)")
            r.add_argument("--rescue-dir", metavar="PATH", help="an existing c3rb3r-rescue checkout")
            r.add_argument("--capture-dir", metavar="NAS_FOLDER",
                           help="File Station folder for the memory capture, on a USB disk or another volume "
                                "(e.g. /usbshare1/rescue)")
            r.add_argument("--keep-on-nas", action="store_true", help="stop after the capture; leave it on the NAS")
            r.add_argument("--sample", metavar="NAS_FILE", help="encrypted file to test the candidates on (a copy)")
            r.add_argument("--expected-sha256", metavar="HEX", help="SHA-256 of the sample's original")
            r.add_argument("--expected-marker", metavar="8HEX", help="session marker for decrypt_copy.py")
            r.add_argument("--decrypt-from", metavar="NAS_FOLDER", help="decrypt copies of every *.L0CK3D below it")
            r.add_argument("--decrypt-to", metavar="DIR", help="local / external folder for decrypted copies")
            r.add_argument("--keep-copies", action="store_true", help="keep the downloaded ciphertext copies")
            r.add_argument("--python", metavar="PATH", help="Python >= incident.rescue_min_python for the toolkit")
            r.add_argument("--force-same-volume", action="store_true",
                           help="capture onto the volume that holds the encrypted data")
            r.add_argument("--force-unverified-key", action="store_true",
                           help="decrypt with the first key candidate when no --sample verified one")
            r.add_argument("--force-unpinned-toolkit", action="store_true",
                           help="--rescue-dir at another commit or with local changes; requirements without known "
                                "hashes installed without hash checks")
            g = sp.add_argument_group("incident fix")
            g.add_argument("--dry-run", action="store_true", help="print the plan and the API calls; send no write")
            g.add_argument("--yes", action="store_true", help="apply without asking")
            g.add_argument("--only", metavar="FIX,...", help="only these fixes (" + ", ".join(incident.FIX_ORDER) + ")")
            g.add_argument("--skip", metavar="FIX,...", help="leave these fixes out")
            g.add_argument("--share", action="append", help="limit snapshot fixes to this share (repeatable)")
            g.add_argument("--upgrade", action="store_true", help="also install the newest DSM build (reboots)")
            g.add_argument("--rotate-password", action="store_true",
                           help="also change this account's password to a random one and store it (1Password/keychain)")
            g.add_argument("--ransom-scan", action="store_true", help="also run the ransom-note scan (same as --scan)")
            g.add_argument("--force-firewall", action="store_true",
                           help="apply the firewall change even when the lockout check does not pass")
            g.add_argument("--force-admin", action="store_true",
                           help="disable admin even when it is the signed-in or only enabled administrator")
            g.add_argument("--i-know-snapshots-may-rotate", action="store_true",
                           help="allow the snapshot fixes without a clean --ransom-scan (starting snapshots applies "
                                "retention, which can delete older snapshots)")
        if name == "login":
            sp.add_argument("--save", action="store_true",
                            help="store the password in the macOS Keychain / Linux Secret Service for later runs")
            sp.add_argument("--trust-device", action="store_true",
                            help="on a 2FA login, ask DSM for a trusted-device token so later logins skip the code")
            sp.add_argument("--no-cache", action="store_true", help="just test the login; do not cache the session")
        if name == "logout":
            sp.add_argument("--forget", action="store_true",
                            help="also delete the keychain entry and the trusted-device token")
        if name == "setup":
            sp.add_argument("--origin", dest="setup_origin", action="append", metavar="URL",
                            help="DSM address, e.g. https://192.168.0.10:5001 (repeatable; LAN first, then VPN)")
            sp.add_argument("--user", help="DSM account (an administrator)")
            sp.add_argument("--password-source", metavar="SOURCE",
                            help="op:op://VAULT/ITEM/FIELD | command:CMD | keychain | env | prompt")
            sp.add_argument("--otp-source", metavar="SOURCE", help="op | command:CMD | prompt | none")
            sp.add_argument("--otp-code", metavar="CODE", help="current 2-step code for this one login")
            sp.add_argument("--trust-device", action="store_true",
                            help="ask DSM for a trusted-device token so later logins need no code")
            sp.add_argument("--save-to-keychain", action="store_true",
                            help="store the password in the OS keychain (from --password-stdin or a prompt)")
            sp.add_argument("--password-stdin", action="store_true", help="read the password from one stdin line")
            sp.add_argument("--tls", choices=["pin", "verify"], help="pin (default): trust on first use; verify: system CAs")
            sp.add_argument("--allowed-network", action="append", metavar="CIDR",
                            help="network allowed by incident fix's firewall/AutoBlock, e.g. 192.168.0.0/24 (repeatable)")
            sp.add_argument("--stage-dir", metavar="PATH",
                            help="folder in a writable shared folder for incident --deep and alert-deploy, "
                                 "e.g. /SHARE/.nas-cli-deploy")
            sp.add_argument("--webhook-file", metavar="PATH", help='JSON {"url", "header"} for alert --push / alert-deploy')
            sp.add_argument("--config", metavar="PATH", help="config file to write (default: NAS_CONFIG or "
                                                             "~/.config/synology-nas-cli/config.json)")
        if name == "mcp":
            sp.add_argument("--auto-confirm", action="store_true",
                            help="write tools (incident_fix, fs_put, share_create, cert_import, cert_assign, "
                                 "mail_queue_flush, mail_queue_delete, mail_quarantine_release, mail_quarantine_delete, "
                                 "mail_antispam_update) apply when "
                                 "a call has no confirm argument (confirm: false stays a dry run; mail_queue_flush / "
                                 "mail_queue_delete with all: true, mail_quarantine_release with kind virus, "
                                 "fs_put with force: true, cert_import with replace and cert_delete need confirm: true; "
                                 "NAS_YES and assume_yes do not apply to MCP)")
        if name == "trust":
            sp.add_argument("--reset", metavar="ORIGIN",
                            help="forget the certificate trusted for ORIGIN (e.g. https://192.0.2.10:5001); "
                                 "the next connection trusts whatever it presents")
        if name == "config":
            sp.add_argument("action", choices=["init", "show"])
            sp.add_argument("--force", action="store_true", help="init: overwrite an existing file")
        if name == "api":
            sp.add_argument("api_name", nargs="?", metavar="NAME", help="e.g. SYNO.Core.System")
            sp.add_argument("method", nargs="?", metavar="METHOD", help="e.g. info")
            sp.add_argument("--batch", metavar="FILE.json",
                            help="a JSON list of {api, method, version, params}: every call in one session, one JSON "
                                 "line per result; writes need --allow-write as single calls do")
            sp.add_argument("params", nargs="*", metavar="k=v")
            sp.add_argument("--version", type=int, dest="version", help="API version (default: highest that works)")
            sp.add_argument("--allow-write", action="store_true", help="permit non-read methods")
    return p


GLOBAL_FLAGS = ("--json", "--no-input", "--yes", "--force")


def assume_yes(flag: bool = False) -> bool:
    return bool(flag or os.environ.get("NAS_YES", "") not in ("", "0") or config.get().get("assume_yes"))


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    # global switches work before or after the command
    found = {a for a in argv if a in GLOBAL_FLAGS}
    rest = [a for a in argv if a not in GLOBAL_FLAGS]
    # parse_known_args: `nas api X m --version 2 k=v` leaves k=v after an
    # option unparsed; fold those back into params instead of erroring.
    args, extra = parser.parse_known_args(rest)
    if extra:
        if args.cmd == "api" and all("=" in x and not x.startswith("-") for x in extra):
            args.params += extra
        elif args.cmd == "fs" and not any(x.startswith("-") for x in extra):
            args.paths = list(args.paths or []) + extra  # `fs put -r SRC DEST`: paths after an option
        else:
            parser.error("unrecognized arguments: " + " ".join(extra))
    args.json = args.json or "--json" in found
    args.no_input = args.no_input or "--no-input" in found
    args.assume_yes = assume_yes(args.global_yes or "--yes" in found)
    args.yes_flag = bool(args.global_yes or "--yes" in found)  # typed on this command line (not NAS_YES / assume_yes)
    if args.assume_yes:
        args.yes = True
    elif not hasattr(args, "yes"):
        args.yes = False
    args.force = bool(getattr(args, "force", False) or args.global_force or "--force" in found)
    return args


def config_cmd(args):
    if args.action == "show":
        cfg = config.masked()
        src = Credentials(config.get()).describe()
        data = {"_file": config.loaded_from(), "_env": config.env_used(), "_credential_source": src, **cfg}
        return [json.dumps(data, ensure_ascii=False, indent=2)], data
    path, _ = config.config_path()
    if os.path.exists(path) and not args.force:
        raise NasError(f"{path} exists (use --force to overwrite)")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(config.EXAMPLE, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return [f"wrote {path}", "Edit origins and credentials; every key is described in README.md#configuration."], \
        {"path": path}


def trust_cmd(args):
    from .backends import load_pins, origin_key, save_pins
    tls = config.get()["tls"]
    path = config.path(tls["known_certs_file"])
    pins = load_pins(path)
    if args.reset:
        key = origin_key(args.reset)
        if key not in pins:
            raise NasError(f"{key} is not in {path}")
        del pins[key]
        save_pins(path, pins)
        return [f"forgot the certificate of {key}; the next connection trusts the one it presents"], {"removed": key}
    lines = [f"{k}  sha256 {v.get('sha256')}  (first seen {v.get('first_seen')})" for k, v in sorted(pins.items())]
    if tls["verify"]:
        lines.insert(0, "tls.verify is true: certificates are checked against the system CAs, not pinned")
    return lines or [f"no certificates trusted yet ({path})"], {"file": path, "pins": pins}


def login_cmd(args, lan):
    b = PasswordBackend(lan if lan is not None else config.get()["origins"], use_cache=False)
    if args.trust_device:
        b.trust_device = True
    b.login(save=not args.no_cache)
    lines = [f"Logged in as {b.account} via {b.origin} (credentials: {b.creds.describe().get('source')})"]
    data = {"account": b.account, "origin": b.origin, "session_file": None, "stored": None}
    if args.no_cache:
        b.logout()
    else:
        data["session_file"] = b._cache_path()
        lines.append(f"Session cached in {data['session_file']} (mode 600); `nas logout` ends it")
    if args.save:
        data["stored"] = b.creds.store_write(b.account, b.creds.password(b.account))
        lines.append(f"Password stored in {data['stored']} (service {b.creds.cfg.get('store_service')!r})")
    return lines, data


def logout_cmd(args, lan):
    b = PasswordBackend(lan if lan is not None else config.get()["origins"])
    lines, data = [], {"session": False, "keychain": False, "device_token": False}
    if b.session_kind == "cache":
        try:
            b.logout(force=True)
        except NasError as e:
            lines.append(f"DSM logout failed ({e}); removing the cache anyway")
        data["session"] = b.drop_session()
        lines.append("Cached session ended and removed")
    elif b.drop_session():
        data["session"] = True
        lines.append("Removed a cached session for an origin that is not reachable now")
    else:
        lines.append("No cached session")
    if args.forget:
        data["keychain"] = b.creds.store_delete(b.creds.cfg.get("username") or None)
        data["device_token"] = b.forget_device()
        lines.append(f"Keychain entry {'removed' if data['keychain'] else 'not found'}; "
                     f"trusted-device token {'removed' if data['device_token'] else 'not found'}")
    return lines, data


_COLORS = (("1;31", "FAIL|CRITICAL"), ("33", "WARN|WARNING|REFUSED"), ("32", "PASS|OK"), ("2", "SKIP"))
_STATUS = re.compile(r"\b(" + "|".join(p for _, p in _COLORS) + r")\b")


def _paint(text: str) -> str:
    """Status words in color, suggested commands in cyan, when stdout is a terminal
    (pipes, NO_COLOR and TERM=dumb stay plain)."""
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb" or not sys.stdout.isatty():
        return text

    def color(m):
        code = next(c for c, p in _COLORS if re.fullmatch(p, m.group(1)))
        return f"\033[{code}m{m.group(1)}\033[0m"

    out = []
    for line in text.split("\n"):
        if line.lstrip().startswith("-> "):
            out.append(f"\033[36m{line}\033[0m")
        else:
            out.append(_STATUS.sub(color, line).replace("(changed)", "\033[1m(changed)\033[0m"))
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    config_error = None
    try:
        config.load()
    except config.ConfigError as e:
        words = sys.argv[1:] if argv is None else argv
        if "doctor" not in words and "setup" not in words:
            print(f"nas: {e}", file=sys.stderr)
            return 2
        config_error = str(e)
        config.load_defaults()
    args = parse_args(argv)
    if args.no_input:
        set_no_input(True)
    lan = ([o.strip().rstrip("/") for x in args.lan_origin for o in x.split(",") if o.strip()]
           if args.lan_origin else None)
    origins = [o.rstrip("/") for o in args.origin] if args.origin else None
    if args.op_item:
        config.get()["credentials"]["op_username"] = args.op_item.rstrip("/") + "/username"
        config.get()["credentials"]["op_password"] = args.op_item.rstrip("/") + "/password"
    if args.cmd == "mcp":
        from .mcp import serve
        return serve(sys.stdin, sys.stdout, lambda: open_session(args.backend, origins, lan),
                     auto_confirm=args.auto_confirm, lan_origins=lan)
    if args.cmd in NO_SESSION:
        try:
            if args.cmd == "config":
                lines, data = config_cmd(args)
            elif args.cmd == "trust":
                lines, data = trust_cmd(args)
            elif args.cmd in ("setup", "doctor"):
                if args.cmd == "setup":
                    args.origin = args.setup_origin
                    lines, data, rc = onboard.setup(args)
                else:
                    lines, data, rc = onboard.doctor(args, config_error)
                print(json.dumps(data, ensure_ascii=False, indent=2, default=str) if args.json else _paint("\n".join(lines)))
                return rc
            elif args.cmd == "discover":
                lines, data = discover.discover(args)
            elif args.cmd == "login":
                lines, data = login_cmd(args, lan)
            else:
                lines, data = logout_cmd(args, lan)
        except config.ConfigError as e:
            print(f"nas: {e}", file=sys.stderr)
            return 2
        except NasError as e:
            print(f"nas: {e}", file=sys.stderr)
            return e.exit_code
        print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else _paint("\n".join(lines)))
        return 0
    fn = COMMANDS[args.cmd][0]
    pushing = args.cmd == "alert" and bool(args.push)
    if pushing:
        # one run at a time: the scheduler can start a run while a slow one is still going
        os.makedirs(os.path.dirname(os.path.abspath(args.state)), exist_ok=True)
        lock = open(os.path.join(os.path.dirname(os.path.abspath(args.state)), ".lock"), "w")
        try:
            import fcntl  # not on Windows; there runs are not serialised
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:
            pass
        except OSError:
            print("nas: another `alert --push` run is still going; skipped", file=sys.stderr)
            return 0
    session = None
    try:
        session = open_session(args.backend, origins, lan)
        result = fn(session, args)
        lines, data = result[0], result[1]
        rc = result[2] if len(result) > 2 else 0
    except Exception as e:
        if not (isinstance(e, NasError) or pushing):
            raise
        if isinstance(e, NasError):
            print(f"nas: {e}", file=sys.stderr)
        else:  # unexpected crash under the scheduler: still report it through the webhook
            traceback.print_exc()
        if pushing:
            try:
                print(alert.push_failure(args, str(e) if isinstance(e, NasError) else f"{type(e).__name__}: {e}"),
                      file=sys.stderr)
            except Exception as e2:
                print(f"nas: push_failure: {e2}", file=sys.stderr)
        return e.exit_code if isinstance(e, NasError) else 1
    except KeyboardInterrupt:
        return 130
    finally:
        if session is not None:
            try:
                session.close()
            except NasError:
                pass
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    elif lines is not None:  # None: the command wrote its own output (`fs get` to stdout)
        print(_paint("\n".join(lines)))
    return rc
