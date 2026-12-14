"""`mail`: MailPlus Server (the MailPlus-Server package): status, queue, mail log, quarantine, reported spam,
domains, users, aliases, licenses, diagnosis and anti-spam.

The calls are the ones MailPlus Server's admin UI makes (SYNO.MailPlusServer.*, versions and parameters in
docs/DSM-API-NOTES.md). `status` reads everything in one session; a read that fails becomes an entry in `errors`.
Mail fields (sender, recipients, subject, status_detail, virus names) are text chosen by whoever sends mail to the
NAS: lines print them through clean().

Writes (queue flush/delete, quarantine release/delete, antispam-update) list what they change first: IDs are looked
up in a fresh list (an unknown ID stops the command before anything is sent) and sent back as DSM listed them.
--dry-run prints the plan and sends nothing; otherwise --yes (or NAS_YES=1, or y at the prompt) applies it, and the
result is read back.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import sys
import time

from .backends import NasError, describe_error
from .commands import _t, part, scrub
from .errors import InputRequired, can_prompt
from .ioc import clean

MP = "SYNO.MailPlusServer."
QUEUE = MP + "Queue"
TLOG = MP + "Audit.TransactionLog"
SECURITY = MP + "Security"
DASHBOARD = MP + "SecurityDashboard"
PAGE = 500  # items per list call
MAX_ITEMS = 10000  # most items read to resolve IDs or list every domain's users
# kind -> (API, version)
QUARANTINE = {"virus": (MP + "Security.VirusQuarantine", 2), "content": (MP + "Security.MCPQuarantine", 1),
              "moderation": (MP + "Security.ModerationQuarantine", 1)}
REPORTED = {"spam": (MP + "Spam.ReportedSpam", 1), "ham": (MP + "Spam.ReportedHam", 1)}
ACTIONS = ("status", "queue", "log", "quarantine", "reported", "domains", "users", "aliases", "license", "diagnose",
           "security", "antispam-update", "setup", "domain", "hostname", "dkim", "dns", "antispam", "antivirus",
           "postscreen", "blacklist-check", "send-test", "verify")
LIMITS = {"queue": 100, "log": 50, "quarantine": 50, "reported": 50}
# update states taken as "still running" (the real ones were not observed; idle is "none"); any other is final
_BUSY = re.compile(r"(updating|downloading|running|in_progress|processing|pending|queued|checking|busy)", re.I)
STATUS_BUDGET = 120  # seconds `status` spends on its reads before it skips the rest (MCP clients stop at 180)


def _c(api: str, method: str, version: int, params: dict | None = None) -> dict:
    c = {"api": api, "method": method, "version": version}
    if params is not None:
        c["params"] = params
    return c


def _need(api: str, r: dict):
    if r.get("noapi"):
        raise NasError(f"{api} is not registered on this NAS: MailPlus Server is not installed or not running "
                       "(nas pkg list; nas pkg install MailPlus-Server)")
    if not r.get("ok"):
        raise NasError(f"{api}: {describe_error(api, r)}")
    return r.get("data") or {}


def _fetch(s, api: str, version: int, key: str, params: dict | None = None, offset: int = 0,
           limit: int | None = None, method: str = "list") -> tuple:
    """(items, total) of a paged list; limit None reads every item (pages of PAGE, at most MAX_ITEMS)."""
    items, total, off = [], None, max(0, offset)
    want = MAX_ITEMS if limit is None else min(max(0, limit), MAX_ITEMS)
    while len(items) < want:
        n = min(PAGE, want - len(items))
        d = _need(api, s.call(api, method, version=version, params=dict(params or {}, offset=off, limit=n)))
        got = d.get(key) or []
        total = d.get("total", total)
        items += got
        off += len(got)
        if not got or (isinstance(total, int) and off >= total) or (not isinstance(total, int) and len(got) < n):
            break
    return items, total


def _pick(d, keys) -> dict | None:
    return None if d is None else {k: d.get(k) for k in keys}


def _when(ts) -> str:
    """A unix time as this computer's local time; other values as given."""
    if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts > 0:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
    return clean(_t(ts), 40)


def _as_list(v) -> list:
    return [] if v is None or v == "" else v if isinstance(v, list) else [v]


def _onoff(v) -> str:
    return "?" if v is None else ("on" if v else "off")


def _since(text: str) -> int:
    """--since: 30m, 24h, 7d, YYYY-MM-DD, 'YYYY-MM-DD HH:MM' (this computer's time zone) or unix seconds."""
    t = text.strip()
    m = re.fullmatch(r"(\d+)\s*([mhd])", t)
    if m:
        return int(time.time()) - int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if re.fullmatch(r"\d{9,11}", t):
        return int(t)
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return int(time.mktime(dt.datetime.strptime(t, fmt).timetuple()))
        except ValueError:
            pass
    raise NasError(f"--since {text!r}: use 30m, 24h, 7d, YYYY-MM-DD or 'YYYY-MM-DD HH:MM'")


def _confirm(what: str) -> bool:
    if not can_prompt():
        return False
    sys.stderr.write(f"{what}? [y/N] ")
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def _apply(args, question: str, lines: list, data: dict, send, verify, typed_yes: bool = False) -> tuple:
    """Plan -> (dry run | confirmation) -> send() -> verify() = (lines, ok). The dry run is decided before --yes
    (MCP passes --dry-run for confirm: false, whatever NAS_YES says). typed_yes: only --yes on this command line
    applies (NAS_YES, assume_yes and the prompt do not count)."""
    data.update(applied=False, dry_run=bool(args.dry_run))
    if args.dry_run:
        return lines + ["Dry run: nothing was sent."], data, 0
    if typed_yes:
        if not getattr(args, "yes_flag", False):
            return lines + ["Not applied: this changes every queued message; add --yes to this command line "
                            "(NAS_YES, assume_yes and the prompt do not count here)."], data, InputRequired.exit_code
    elif not args.yes and not _confirm(question):
        if not can_prompt():
            return lines + ["Not applied: add --yes (or NAS_YES=1)."], data, InputRequired.exit_code
        return lines + ["Not applied."], data, 1
    send()
    data["applied"] = True
    try:
        more, ok = verify()
    except NasError as e:  # sent, but the list could not be read again: say so, do not look unsent
        if type(e) is not NasError:
            raise
        data["verify_error"] = str(e)
        more, ok = [f"sent; reading the result back failed ({e}): list it again before repeating the change"], False
    return lines + more, data, (0 if ok else 1)


# --- status ---------------------------------------------------------------------------------------------------

def status(s, args):
    calls = {
        "package": _c("SYNO.Core.Package", "list", 2, {"additional": ["status"]}),
        "init": _c(MP + "Util", "initial_check", 2),
        "servers": _c(MP + "ServerList", "list", 1),
        "cluster": _c(MP + "Cluster", "check_health", 1),
        "version": _c(MP + "Version", "check", 1),
        "smtp": _c(MP + "Service.SMTP", "get", 1),
        "smtp_general": _c(MP + "SMTP.General", "get", 3),
        "imap_pop3": _c(MP + "IMAP_POP3", "get", 1),
        "domains": _c(MP + "Domain", "list", 1, {"offset": 0, "limit": PAGE}),
        "license_limit": _c(MP + "License", "get_user_limit", 1),
        "license_active": _c(MP + "License", "get_active_user_num", 1),
        "queue": _c(QUEUE, "list", 1, {"offset": 0, "limit": 1}),
        "threats": _c(DASHBOARD, "get_threat_info", 1),
        "diagnosis": _c(MP + "Diagnosis", "mailserver_check", 2),
    }
    names = list(calls)
    res, got, errors = {}, {}, {}
    deadline = time.time() + STATUS_BUDGET
    # one call at a time in this one session: a timeout or HTTP failure on one read becomes an entry in errors
    # (call_many raises it for the whole batch); sign-in failures still stop the command
    for n in names:
        c = calls[n]
        left = deadline - time.time()
        if left < 5:
            res[n] = {"ok": False}
            got[n], errors[n] = None, f"skipped: the reads before it took {STATUS_BUDGET} s"
            continue
        try:
            res[n] = s.call(c["api"], c["method"], params=c.get("params"), version=c["version"],
                            timeout=min(60 if n == "diagnosis" else 30, left))
        except NasError as e:
            if type(e) is not NasError:
                raise
            res[n] = {"ok": False}
            got[n], errors[n] = None, str(e)
            continue
        got[n], err = part(c["api"], res[n])
        if err:
            errors[n] = err
    pkg = None
    if got["package"] is not None:
        pkg = next(({"version": p.get("version"), "status": (p.get("additional") or {}).get("status")}
                    for p in got["package"].get("packages") or [] if p.get("id") == "MailPlus-Server"), None)
        installed = pkg is not None
    else:
        installed = not all(res[n].get("noapi") for n in names if n != "package")
    problems = []
    if not installed:
        problems.append("MailPlus Server is not installed (no MailPlus-Server package): nas pkg install MailPlus-Server"
                        if got["package"] is not None else
                        "MailPlus Server is not installed or not running (no SYNO.MailPlusServer API; the package "
                        "list could not be read): nas pkg list")
        data = {"installed": False, "package": None, "problems": problems,
                "errors": {k: v for k, v in errors.items() if k == "package"}}
        return ["MailPlus Server  not installed", "-> nas pkg install MailPlus-Server"], data, 1
    init = got["init"] or {}
    srv = got["servers"] or {}
    smtp = _pick(got["smtp"], ("enable_smtp", "smtp_port", "enable_smtp_ssl", "smtp_ssl_port", "enable_smtp_tls",
                               "smtp_tls_port", "account_type"))
    general = _pick(got["smtp_general"], ("hostname", "message_size_limit", "max_recipients", "enable_smtp_auth"))
    imap = _pick(got["imap_pop3"], ("enable_imap", "enable_imaps", "enable_pop3", "enable_pop3s"))
    domains = None if got["domains"] is None else [
        {"id": d.get("domain_id"), "name": d.get("name"), "is_primary": d.get("is_primary"),
         "user_num": d.get("user_num")} for d in got["domains"].get("domains") or []]
    threats = got["threats"]
    security = None if threats is None else {
        "anti_spam_status": threats.get("anti_spam_status"), "anti_virus_status": threats.get("anti_virus_status"),
        "threat_count": threats.get("threat_count") or {}, "last_updated_time": threats.get("last_updated_time")}
    diagnosis = None if got["diagnosis"] is None else [
        {"key": x.get("key"), "status": x.get("status")} for x in got["diagnosis"].get("settings") or []]
    data = {
        "installed": True, "package": pkg,
        "initialized": init.get("plusserver_initialized") if got["init"] is not None else None,
        "migrating": init.get("is_migrating") if got["init"] is not None else None,
        "servers": None if got["servers"] is None else [
            {"server_name": x.get("server_name"), "ip": x.get("ip")} for x in srv.get("server_list") or []],
        "balancer_enabled": srv.get("balancer_enabled"),
        "cluster_healthy": (got["cluster"] or {}).get("cluster_is_health"),
        "need_upgrade": (got["version"] or {}).get("need_upgrade"),
        "smtp": None if smtp is None and general is None else dict(smtp or {}, **(general or {})),
        "imap_pop3": imap, "domains": domains,
        "license": {"limit": (got["license_limit"] or {}).get("limit"),
                    "active": (got["license_active"] or {}).get("total")},
        "queue_total": (got["queue"] or {}).get("total"),
        "security": security, "diagnosis": diagnosis,
    }
    if pkg and pkg["status"] != "running":
        problems.append("the MailPlus-Server package is "
                        + (clean(pkg["status"], 40) if pkg["status"] else "not reported as running (no status)")
                        + ": nas pkg start MailPlus-Server")
    if data["initialized"] is False:
        problems.append("MailPlus Server is installed but not set up (Util initial_check: plusserver_initialized "
                        "false): finish the setup wizard in MailPlus Server")
    if data["cluster_healthy"] is False:
        problems.append("the MailPlus cluster reports unhealthy (Cluster check_health: cluster_is_health false)")
    if data["need_upgrade"]:
        problems.append("Version check reports need_upgrade: true (MailPlus Server > open it once to upgrade)")
    if smtp is not None and smtp.get("enable_smtp") is False:
        problems.append("SMTP is off: MailPlus Server receives no mail")
    bad = [x for x in diagnosis or [] if x["status"] not in ("good", "warning")]
    if bad:
        problems.append("diagnosis: " + ", ".join(f"{clean(x['key'], 60)} {clean(x['status'], 30)}" for x in bad))
    data["problems"], data["errors"] = problems, errors

    lines = []
    if pkg:
        lines.append(f"MailPlus Server  {clean(_t(pkg['version']), 40)}  {clean(_t(pkg['status']), 40)}"
                     + {True: "  (set up)", False: "  (NOT set up)", None: ""}[data["initialized"]])
    if data["servers"] is not None:
        lines.append(f"Servers          {len(data['servers'])}: " + ", ".join(
            clean(f"{x['server_name']} ({x['ip']})", 120) for x in data["servers"])
            + {True: "; cluster healthy", False: "; cluster UNHEALTHY", None: ""}[data["cluster_healthy"]])
    if data["smtp"]:
        m = data["smtp"]
        lines.append(clean(f"Host name        {_t(m.get('hostname'))}  message size limit "
                           f"{_t(m.get('message_size_limit'))} MB, at most {_t(m.get('max_recipients'))} recipients",
                           300))
        lines.append(clean(f"SMTP             {_onoff(m.get('enable_smtp'))} ({_t(m.get('smtp_port'))}), SMTPS "
                           f"{_onoff(m.get('enable_smtp_ssl'))} ({_t(m.get('smtp_ssl_port'))}), submission "
                           f"{_onoff(m.get('enable_smtp_tls'))} ({_t(m.get('smtp_tls_port'))}), SMTP auth "
                           f"{_onoff(m.get('enable_smtp_auth'))}, accounts {_t(m.get('account_type'))}", 300))
    if imap:
        lines.append(f"IMAP/POP3        IMAP {_onoff(imap['enable_imap'])}, IMAPS {_onoff(imap['enable_imaps'])}, "
                     f"POP3 {_onoff(imap['enable_pop3'])}, POP3S {_onoff(imap['enable_pop3s'])}")
    if domains is not None:
        lines.append("Domains          " + (", ".join(
            clean(f"{d['name']}{' (primary)' if d['is_primary'] else ''}: {_t(d['user_num'])} users", 120)
            for d in domains) or "none"))
    lic = data["license"]
    if lic["limit"] is not None or lic["active"] is not None:
        lines.append(f"Licenses         {_t(lic['active'])} of {_t(lic['limit'])} in use")
    if data["queue_total"] is not None:
        lines.append(f"Queue            {data['queue_total']} message(s)")
    if security:
        tc = security["threat_count"]
        lines.append(f"Anti-spam        {clean(_t(security['anti_spam_status']), 40)}, anti-virus "
                     f"{clean(_t(security['anti_virus_status']), 40)}")
        lines.append("Threats          " + (clean(", ".join(f"{k} {v}" for k, v in sorted(tc.items())), 300) or "-")
                     + f"  (updated {_when(security['last_updated_time'])})")
    if diagnosis is not None:
        good = [x for x in diagnosis if x["status"] == "good"]
        other = [x for x in diagnosis if x["status"] != "good"]
        lines.append(f"Diagnosis        {len(good)} good" + (", " + ", ".join(
            clean(f"{x['key']} {x['status']}", 80) for x in other) if other else ""))
    for p in problems:
        lines.append(f"PROBLEM: {p}")
    for k, v in errors.items():
        lines.append(f"could not read {k} ({calls[k]['api']} {calls[k]['method']}): {v}")
    return lines, data, (1 if problems or errors else 0)


# --- queue ----------------------------------------------------------------------------------------------------

def _row(it: dict, skip=("id",)) -> str:
    """The scalar fields of an item whose shape the notes do not pin down, as key=value."""
    return "  ".join(f"{k}={clean(v, 120)}" for k, v in it.items()
                     if k not in skip and isinstance(v, (str, int, float, bool)) and v != "")


def _queue_line(it: dict) -> str:
    return f"{clean(_t(it.get('id')), 64):<16} {_row(it)}"


def queue_list(s, args):
    items, total = _fetch(s, QUEUE, 1, "items", offset=args.offset, limit=args.limit)
    lines = [f"{_t(total)} message(s) in the queue" + (f"; showing {len(items)} from {args.offset}"
                                                     if isinstance(total, int) and len(items) < total else "")]
    lines += [_queue_line(it) for it in items]
    return lines, {"total": total, "offset": args.offset, "items": [scrub(it) for it in items]}


def _resolve(items: list, ids: list, key: str, where: str) -> list:
    """The listed items whose `key` is one of `ids` (compared as text), in the order given; unknown IDs stop."""
    by = {}
    for it in items:
        if it.get(key) is not None:
            by.setdefault(str(it.get(key)), it)
    missing = [i for i in ids if i not in by]
    if missing:
        raise NasError(f"not in {where}: {', '.join(clean(i, 64) for i in missing)} (handled already? list it again); "
                       "nothing was sent")
    out = []
    for i in ids:
        if by[i] not in out:
            out.append(by[i])
    return out


def queue_change(s, args, verb: str, ids: list):
    method = verb
    if args.all and ids:
        raise NasError(f"nas mail queue {verb}: IDs or --all, not both")
    if not args.all and not ids:
        raise NasError(f"usage: nas mail queue {verb} ID... | nas mail queue {verb} --all")
    items, total = _fetch(s, QUEUE, 1, "items")
    if args.all:
        targets, method, params = items, method + "_all", {}
        if not items and not total:
            return ["The queue is empty; nothing to " + verb + "."], {
                "action": f"queue_{method}", "targets": [], "applied": False, "dry_run": bool(args.dry_run)}, 0
    else:
        targets = _resolve(items, ids, "id", "the mail queue")
        params = {"queue_list": [it.get("id") for it in targets]}
    count = total if args.all and isinstance(total, int) else len(targets)
    what = {"flush": "retry delivery of", "delete": "delete"}[verb]
    lines = [f"Plan: {what} {'all ' if args.all else ''}{count} queued message(s) "
             f"({QUEUE} {method} v1{'' if args.all else ', queue_list=' + json.dumps(params['queue_list'])})"]
    lines += ["  " + _queue_line(it) for it in targets[:50]]
    if len(targets) > 50:
        lines.append(f"  ... and {len(targets) - 50} more")
    if verb == "delete":
        lines.append("Deleted messages are removed from the queue and not delivered.")
    data = {"action": f"queue_{method}", "api": QUEUE, "method": method, "version": 1, "params": params,
            "count": count, "targets": [scrub(it) for it in targets]}

    def send():
        _need(QUEUE, s.call(QUEUE, method, version=1, params=params))

    def verify():
        now, now_total = _fetch(s, QUEUE, 1, "items")
        left_ids = {str(it.get("id")) for it in now}
        left = [it.get("id") for it in targets if str(it.get("id")) in left_ids]
        data["still_queued"] = left
        data["queue_total"] = now_total
        if verb == "delete":
            return ([f"deleted {len(targets) - len(left)} of {len(targets)} message(s)" + (
                "; still queued: " + ", ".join(clean(x, 64) for x in left) if left else "")
                + f"; the queue now holds {_t(now_total)}"], not left)
        return ([f"asked MailPlus Server to retry {len(targets)} message(s); {len(left)} still queued right after "
                 f"(the queue now holds {_t(now_total)}; nas mail log shows each delivery)"], True)

    return _apply(args, f"{what.capitalize()} {count} queued message(s)", lines, data, send, verify,
                  typed_yes=bool(args.all))


def queue(s, args):
    rest = list(args.rest)
    if not rest:
        if args.all:
            raise NasError("usage: nas mail queue flush --all | nas mail queue delete --all")
        return queue_list(s, args)
    if rest[0] in ("flush", "delete"):
        return queue_change(s, args, rest[0], rest[1:])
    raise NasError("usage: nas mail queue [--limit N --offset N] | queue flush ID...|--all | queue delete ID...|--all")


# --- mail log ---------------------------------------------------------------------------------------------------

_LOG_KEYS = ("log_id", "timestamp", "sender", "rcpt", "ori_rcpt", "subject", "status", "status_detail", "src_ip",
             "msgid", "sec_type", "sec_event", "attachment_count")


def log(s, args):
    since = _since(args.since) if args.since else None
    # time_from must be a JSON string ("\"1797000000\""): a bare number is ignored (DSM-API-NOTES)
    params = {"time_from": json.dumps(str(since))} if since is not None else {}
    # at least two entries, so that the order of the answer can be told
    items, total = _fetch(s, TLOG, 1, "items", params=params, limit=max(2, args.limit))
    ts = [i.get("timestamp") for i in items if isinstance(i.get("timestamp"), (int, float))]
    if isinstance(total, int) and total > len(items) and len(ts) >= 2 and ts[0] < ts[-1]:
        # oldest first and more than one page: the newest entries are the last page
        items, _ = _fetch(s, TLOG, 1, "items", params=params, offset=total - args.limit, limit=args.limit)
    elif len(ts) >= 2 and ts[0] < ts[-1]:
        items = items[-args.limit:]
    else:
        items = items[:args.limit]
    if since is not None:
        items = [i for i in items if not isinstance(i.get("timestamp"), (int, float)) or i["timestamp"] >= since]
    items.sort(key=lambda i: i.get("timestamp") if isinstance(i.get("timestamp"), (int, float)) else 0, reverse=True)
    rows = [dict({k: i.get(k) for k in _LOG_KEYS}, time=_when(i.get("timestamp"))) for i in items]
    lines = [f"{len(rows)} of {_t(total)} log entries" + (f" since {_when(since)}" if since is not None else "")
             + ", newest first"]
    for r in rows:
        rcpt = ", ".join(str(x) for x in _as_list(r["ori_rcpt"] or r["rcpt"]))
        sec = ", ".join(str(x) for x in _as_list(r["sec_event"]))
        lines.append(f"{r['time']}  {clean(_t(r['status']), 20):<10} {clean(_t(r['sender']), 80)} -> "
                     f"{clean(rcpt, 160)}  \"{clean(_t(r['subject']), 120)}\""
                     + (f"  [{clean(r['status_detail'], 200)}]" if r["status_detail"] else "")
                     + (f"  security: {clean(sec, 120)}" if sec else ""))
    return lines, {"total": total, "since": since, "entries": rows}


# --- quarantine and reported mail ---------------------------------------------------------------------------------

def _lists(s, args, table: dict, kinds: list, title: str) -> tuple:
    """One list call per kind in one call_many; a kind that fails gets `error`."""
    res = s.call_many([_c(table[k][0], "list", table[k][1], {"offset": args.offset, "limit": args.limit})
                       for k in kinds])
    if all(r.get("noapi") for r in res):
        _need(table[kinds[0]][0], res[0])
    out, lines, rc = [], [], 0
    for k, r in zip(kinds, res):
        api = table[k][0]
        d, err = part(api, r)
        items = (d or {}).get("mail_list") or []
        out.append({"kind": k, "api": api, "total": (d or {}).get("total"), "items": [scrub(i) for i in items],
                    "error": err})
        if err:
            rc = 1
            lines.append(f"{title} {k}: could not read ({err})")
            continue
        lines.append(f"{title} {k}: {_t((d or {}).get('total'))} message(s)")
        for i in items:
            extra = i.get("virus") or i.get("mcp_report") or ""
            lines.append(f"  {clean(_t(i.get('mail_uid')), 64):<12} {_when(i.get('time'))}  "
                         f"{clean(_t(i.get('sender')), 80)} -> {clean(_t(i.get('recipient')), 120)}  "
                         f"\"{clean(_t(i.get('subject')), 120)}\"" + (f"  {clean(extra, 120)}" if extra else ""))
    return lines, {"lists": out}, rc


def quarantine_change(s, args, kind: str, verb: str, uids: list):
    if not uids:
        raise NasError(f"usage: nas mail quarantine {kind} {verb} UID...")
    api, ver = QUARANTINE[kind]
    items, _ = _fetch(s, api, ver, "mail_list")
    targets = _resolve(items, uids, "mail_uid", f"the {kind} quarantine")
    params = {"mail_uid_list": [it.get("mail_uid") for it in targets]}
    what = {"release": "release (deliver to the recipients)", "delete": "delete"}[verb]
    lines = [f"Plan: {what} {len(targets)} message(s) from the {kind} quarantine ({api} {verb} v{ver}, "
             f"mail_uid_list={json.dumps(params['mail_uid_list'])})"]
    lines += [f"  {clean(_t(i.get('mail_uid')), 64):<12} {_when(i.get('time'))}  {clean(_t(i.get('sender')), 80)} -> "
              f"{clean(_t(i.get('recipient')), 120)}  \"{clean(_t(i.get('subject')), 120)}\"" for i in targets]
    data = {"action": f"quarantine_{verb}", "kind": kind, "api": api, "method": verb, "version": ver,
            "params": params, "count": len(targets), "targets": [scrub(i) for i in targets]}

    def send():
        _need(api, s.call(api, verb, version=ver, params=params))

    def verify():
        now, _ = _fetch(s, api, ver, "mail_list")
        left_ids = {str(i.get("mail_uid")) for i in now}
        left = [i.get("mail_uid") for i in targets if str(i.get("mail_uid")) in left_ids]
        data["still_quarantined"] = left
        done = {"release": "released", "delete": "deleted"}[verb]
        return ([f"{done} {len(targets) - len(left)} of {len(targets)} message(s)"
                 + ("; still in the quarantine: " + ", ".join(clean(x, 64) for x in left) if left else "")], not left)

    return _apply(args, f"{verb.capitalize()} {len(targets)} quarantined message(s)", lines, data, send, verify)


def quarantine(s, args):
    rest = list(args.rest)
    if not rest:
        return _lists(s, args, QUARANTINE, list(QUARANTINE), "quarantine")
    kind = rest[0]
    if kind not in QUARANTINE:
        raise NasError(f"unknown quarantine {kind!r}: {', '.join(QUARANTINE)}")
    if len(rest) == 1:
        return _lists(s, args, QUARANTINE, [kind], "quarantine")
    if rest[1] in ("release", "delete"):
        return quarantine_change(s, args, kind, rest[1], rest[2:])
    raise NasError("usage: nas mail quarantine [virus|content|moderation] | quarantine KIND release|delete UID...")


def reported(s, args):
    rest = list(args.rest)
    if len(rest) > 1 or (rest and rest[0] not in REPORTED):
        raise NasError("usage: nas mail reported [spam|ham]")
    return _lists(s, args, REPORTED, rest or list(REPORTED), "reported")


# --- domains, users, aliases, licenses ----------------------------------------------------------------------------

def _domains(s) -> list:
    items, _ = _fetch(s, MP + "Domain", 1, "domains")
    return [{"id": d.get("domain_id"), "name": d.get("name"), "is_primary": d.get("is_primary"),
             "user_num": d.get("user_num"), "desc": d.get("desc")} for d in items]


def _pick_domains(s, ref: str | None) -> list:
    doms = _domains(s)
    if not ref:
        return doms
    hit = [d for d in doms if str(d["id"]) == ref or d["name"] == ref]
    if not hit:
        raise NasError(f"no mail domain {clean(ref, 64)!r} (have: "
                       + (", ".join(clean(f"{d['name']} ({d['id']})", 80) for d in doms) or "none") + ")")
    return hit


def domains(s, args):
    doms = _domains(s)
    lines = [f"{'ID':>4}  {'DOMAIN':<32} {'USERS':>5}  PRIMARY"]
    lines += [f"{clean(_t(d['id']), 20):>4}  {clean(_t(d['name']), 64):<32} {clean(_t(d['user_num']), 20):>5}  "
              f"{'yes' if d['is_primary'] else 'no'}" for d in doms]
    return lines or ["(no mail domains)"], {"domains": doms}


def users(s, args):
    rows = []
    for d in _pick_domains(s, args.domain):
        items, _ = _fetch(s, MP + "Domain.User", 1, "users", params={"domain_id": d["id"]})
        for u in items:
            aliases = [a.get("alias") if isinstance(a, dict) else a for a in u.get("aliases") or []]
            rows.append({"domain_id": d["id"], "domain": d["name"], "id": u.get("id"), "name": u.get("name"),
                         "is_activated": u.get("is_activated"), "role": u.get("role"), "aliases": aliases})
    lines = [f"{'DOMAIN':<24} {'USER':<24} {'ACTIVATED':<9}  ALIASES"]
    lines += [f"{clean(_t(r['domain']), 64):<24} {clean(_t(r['name']), 64):<24} "
              f"{'yes' if r['is_activated'] else 'NO':<9}  {clean(', '.join(map(str, r['aliases'])), 200) or '-'}"
              for r in rows]
    if not rows:
        lines.append("(no mail users)")
    return lines, {"users": rows}


def aliases(s, args):
    rows = []
    for d in _pick_domains(s, args.domain):
        items, _ = _fetch(s, MP + "Alias", 2, "alias_list", params={"alias": "", "query": "", "domain_id": d["id"]})
        rows += [dict(scrub(a), domain_id=d["id"], domain=d["name"]) for a in items]
    lines = [f"{clean(_t(r['domain']), 64)}  " + _row(r, skip=("domain", "domain_id")) for r in rows]
    return lines or ["(no aliases)"], {"aliases": rows}


def _member(m: dict) -> str:
    """list_active_member answers {name: <uid>, type: <account name>}; show the account name."""
    n, t = str(m.get("name") or ""), str(m.get("type") or "")
    return t if n.isdigit() and t and t not in ("user", "group") else n or t


def license_cmd(s, args):
    lim = _need(MP + "License", s.call(MP + "License", "get_user_limit", version=1))
    act = _need(MP + "License", s.call(MP + "License", "get_active_user_num", version=1))
    members, _ = _fetch(s, MP + "License", 1, "member_list", params={"type": "user"}, method="list_active_member")
    data = {"limit": lim.get("limit"), "active": act.get("total"), "members": [scrub(m) for m in members]}
    lines = [f"Licenses     {_t(data['active'])} of {_t(data['limit'])} in use",
             "Activated    " + (", ".join(clean(_member(m), 64) for m in members) or "none")]
    return lines, data


# --- diagnosis and security -----------------------------------------------------------------------------------------

def diagnose(s, args):
    d = _need(MP + "Diagnosis", s.call(MP + "Diagnosis", "mailserver_check", version=2))
    rows = [{"key": x.get("key"), "status": x.get("status")} for x in d.get("settings") or []]
    lines = [f"{clean(_t(r['status']), 20):<8} {clean(_t(r['key']), 80)}" for r in rows]
    other = [r["key"] for r in rows if r["status"] != "good"]
    lines.append(f"{len(rows) - len(other)} of {len(rows)} good")
    return lines, {"settings": rows, "not_good": other}, (1 if other else 0)


_SPAM_KEYS = ("enable", "enable_auto_update", "enable_auto_learn", "enable_auto_whitelist", "enable_greylist",
              "enable_postscreen", "enable_report", "move_spam_into_junk")


def security(s, args):
    calls = [_c(SECURITY, "get_spam", 4), _c(DASHBOARD, "get_threat_info", 1),
             _c(SECURITY, "get_anti_spam_update_status", 1)]
    res = s.call_many(calls)
    if all(r.get("noapi") for r in res):
        _need(SECURITY, res[0])
    (spam, e1), (thr, e2), (upd, e3) = [part(c["api"], r) for c, r in zip(calls, res)]
    errors = {k: e for k, e in (("anti_spam", e1), ("threats", e2), ("anti_spam_update", e3)) if e}
    data = {"anti_spam": _pick(spam, _SPAM_KEYS),
            "threats": None if thr is None else {
                "anti_spam_status": thr.get("anti_spam_status"), "anti_virus_status": thr.get("anti_virus_status"),
                "threat_count": thr.get("threat_count") or {}, "last_updated_time": thr.get("last_updated_time")},
            "anti_spam_update_status": (upd or {}).get("status"), "errors": errors}
    lines = []
    if spam is not None:
        a = data["anti_spam"]
        lines.append(f"Anti-spam    {_onoff(a['enable'])}; rule auto-update {_onoff(a['enable_auto_update'])}, "
                     f"auto-learn {_onoff(a['enable_auto_learn'])}, greylisting {_onoff(a['enable_greylist'])}, "
                     f"postscreen {_onoff(a['enable_postscreen'])}, spam into Junk {_onoff(a['move_spam_into_junk'])}")
    if thr is not None:
        t = data["threats"]
        lines.append(f"Status       anti-spam {clean(_t(t['anti_spam_status']), 40)}, anti-virus "
                     f"{clean(_t(t['anti_virus_status']), 40)}")
        lines.append("Threats      " + (clean(", ".join(f"{k} {v}" for k, v in sorted(t["threat_count"].items())), 300)
                                  or "-")
                     + f"  (updated {_when(t['last_updated_time'])})")
    if upd is not None:
        lines.append(f"Rule update  {clean(_t(data['anti_spam_update_status']), 40)}")
    for k, v in errors.items():
        lines.append(f"could not read {k}: {v}")
    return lines, data, (1 if errors else 0)


def antispam_update(s, args):
    if args.rest:
        raise NasError("usage: nas mail antispam-update [--timeout S]")
    before = _need(SECURITY, s.call(SECURITY, "get_anti_spam_update_status", version=1)).get("status")
    lines = [f"Plan: update the anti-spam rules now ({SECURITY} update_anti_spam v1, then poll "
             f"get_anti_spam_update_status for up to {args.timeout} s); update status now: {clean(_t(before), 40)}"]
    data = {"action": "antispam_update", "api": SECURITY, "method": "update_anti_spam", "version": 1,
            "params": {}, "status_before": before}

    def send():
        _need(SECURITY, s.call(SECURITY, "update_anti_spam", version=1))

    def verify():
        seen, start = [], time.time()
        while True:
            time.sleep(3)
            st = _need(SECURITY, s.call(SECURITY, "get_anti_spam_update_status", version=1)).get("status")
            if not seen or seen[-1] != st:
                seen.append(st)
            busy = bool(_BUSY.search(str(st)))
            waited = time.time() - start
            # right after the call the status can still be the old one: wait 10 s unless it changed
            if not busy and (len(seen) > 1 or st != before or waited >= 10):
                break
            if waited >= args.timeout:
                break
        data.update(statuses=seen, status=st, finished=not busy)
        failed = bool(re.search(r"fail|error", str(st), re.I))
        text = (f"anti-spam rule update: status {' -> '.join(clean(_t(x), 40) for x in seen)}"
                + ("" if not busy else f" (still running after {args.timeout} s: nas mail security shows it later)"))
        return [text], not failed

    return _apply(args, "Update the anti-spam rules now", lines, data, send, verify)


def _options(act: str, rest: list) -> tuple:
    """(what the action is called, the options it takes)."""
    if act == "queue" and rest[:1] in (["flush"], ["delete"]):
        return f"queue {rest[0]}", {"--all", "--dry-run"}
    if act == "quarantine" and len(rest) >= 2:
        return f"quarantine {rest[0]} {rest[1]}", {"--dry-run"}
    if act == "license" and rest[:1] in (["activate"], ["deactivate"]):
        return f"license {rest[0]}", {"--dry-run"}
    if act == "domain" and rest[:1] == ["add"]:
        return "domain add", {"--desc", "--dry-run"}
    if act == "verify" and len(rest) == 2:
        return f"verify {rest[0]} {rest[1]}", {"--dry-run"}
    return act, {"queue": {"--limit", "--offset"}, "quarantine": {"--limit", "--offset"},
                 "reported": {"--limit", "--offset"}, "log": {"--limit", "--since"}, "users": {"--domain"},
                 "aliases": {"--domain"}, "antispam-update": {"--timeout", "--dry-run"},
                 "setup": {"--domain", "--hostname", "--volume", "--ip", "--resume", "--dry-run"}, "domain": {"--dry-run"},
                 "hostname": {"--dry-run"}, "antispam": {"--dry-run"}, "antivirus": {"--dry-run"},
                 "postscreen": {"--dry-run"},
                 "dkim": {"--generate", "--enable", "--disable", "--selector", "--bits", "--dry-run"},
                 "dns": {"--public-ip", "--hostname", "--dns-server"},
                 "send-test": {"--from", "--timeout", "--stage-dir", "--dry-run"}}.get(act, set())


def mail(s, args):
    act = args.action
    if args.rest and act not in ("queue", "quarantine", "reported", "antispam-update", "license", "domain", "hostname",
                                 "dkim", "dns", "antispam", "antivirus", "postscreen", "send-test", "blacklist-check",
                                 "verify"):
        raise NasError(f"nas mail {act} takes no further arguments (got {clean(' '.join(args.rest), 80)})")
    given = {o for o, v in (("--limit", args.limit), ("--offset", args.offset), ("--since", args.since),
                            ("--domain", args.domain), ("--timeout", args.timeout), ("--hostname", args.hostname),
                            ("--volume", args.volume), ("--ip", args.ip), ("--desc", args.desc),
                            ("--selector", args.selector), ("--bits", args.bits), ("--public-ip", args.public_ip),
                            ("--dns-server", args.dns_server), ("--from", args.sender),
                            ("--stage-dir", args.stage_dir)) if v is not None}
    given |= {o for o, v in (("--all", args.all), ("--dry-run", args.dry_run), ("--generate", args.generate),
                             ("--enable", args.enable), ("--disable", args.disable),
                             ("--resume", getattr(args, "resume", False))) if v}
    what, takes = _options(act, list(args.rest))
    if given - takes:  # e.g. queue delete --all --since 1h: refused, not "every message"
        raise NasError(f"nas mail {what} does not take {', '.join(sorted(given - takes))}"
                       + (f" (it takes {', '.join(sorted(takes))})" if takes else "") + "; nothing was sent")
    args.limit = LIMITS.get(act, 50) if args.limit is None else args.limit
    args.offset = 0 if args.offset is None else args.offset
    args.timeout = 60 if args.timeout is None else args.timeout
    if args.limit < 1 or args.offset < 0:
        raise NasError("--limit must be at least 1 and --offset at least 0")
    args.limit = min(args.limit, MAX_ITEMS)
    from . import mailcfg
    if act == "license" and args.rest:
        if args.rest[0] not in ("activate", "deactivate"):
            raise NasError("usage: nas mail license | license activate USER... | license deactivate USER...")
        return mailcfg.license_change(s, args, args.rest[0], list(args.rest[1:]))
    if act in ("antispam", "antivirus", "postscreen"):
        return mailcfg.toggle(s, args, act)
    return {"status": status, "queue": queue, "log": log, "quarantine": quarantine, "reported": reported,
            "domains": domains, "users": users, "aliases": aliases, "license": license_cmd,
            "diagnose": diagnose, "security": security, "antispam-update": antispam_update,
            "setup": mailcfg.setup, "domain": mailcfg.domain_cmd, "hostname": mailcfg.hostname_cmd,
            "dkim": mailcfg.dkim, "dns": mailcfg.dns, "blacklist-check": mailcfg.blacklist_check,
            "send-test": mailcfg.send_test, "verify": mailcfg.verify}[act](s, args)
