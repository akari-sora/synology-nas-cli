"""`mail` configuration: first setup, domains, host name, DKIM, the DNS records a domain needs, anti-spam /
anti-virus / postscreen on or off, licenses, the blacklist check and a test message.

Calls and parameters are the ones MailPlus Server's UI sends (mailserver.js; docs/DSM-API-NOTES.md says which were
also seen live). Every write lists its calls first, goes through mail._apply (--dry-run, --yes or the prompt) and is
read back afterwards. `dns`, `dkim` without options and `blacklist-check` only read.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
import time

from . import dnsq, ioc
from .backends import NasError
from .commands import _t, scrub
from .ioc import clean
from .mail import MP, SECURITY, TLOG, _apply, _domains, _fetch, _need, _when

DOMAIN = MP + "Domain"
GENERAL = MP + "SMTP.General"
LICENSE = MP + "License"
WIZARD = MP + "CreateWizard"
SENDMAIL = "/var/packages/MailPlus-Server/target/sbin/sendmail"
_FQDN = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
_ADDR = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
# PTR names that look like an ISP's generic ones (the address in the name, dynamic/pool/dsl, ...)
_GENERIC = re.compile(r"(dynamic|dyn|dsl|pool|dhcp|cable|ppp|broadband|customer|cust\b|client|residential|"
                      r"static|unassigned|\bip-?\d)", re.I)


def _fqdn(value, what: str) -> str:
    v = (value or "").strip().rstrip(".").lower()
    if not _FQDN.fullmatch(v):
        raise NasError(f"{what} {clean(value, 80)!r} is not a host or domain name such as example.com")
    return v


def _addr(value, what: str) -> str:
    if not value or not _ADDR.fullmatch(value):
        raise NasError(f"{what} {clean(value, 80)!r} is not a mail address such as alice@example.com")
    return value


def _ip(value, what: str) -> str:
    try:
        return str(ipaddress.IPv4Address((value or "").strip()))
    except ValueError:
        raise NasError(f"{what} {clean(value, 60)!r} is not an IPv4 address")


def _call(api: str, method: str, version: int, params: dict | None = None, note: str = "") -> dict:
    c = {"api": api, "method": method, "version": version, "params": params if params is not None else {}}
    if note:
        c["note"] = note
    return c


def _call_line(c: dict) -> str:
    return (f"  {c['api']} {c['method']} v{c['version']} {json.dumps(c['params'], ensure_ascii=False)}"
            + (f"  ({c['note']})" if c.get("note") else ""))


def _step(c: dict) -> str:
    return (c["api"][len(MP):] if c["api"].startswith(MP) else c["api"]) + " " + c["method"]


def _send(s, calls: list, timeouts: dict | None = None, before: list = (), hint: str = "", after: list = (),
          unsure_hint: str | None = None) -> list:
    """Send the calls in order. A failure names the step, every call that went through before it (`before`: calls
    an earlier _send of the same change sent), the ones not sent (with `after`: the later stages), and `hint` (how
    to finish or undo). When the request itself failed (timeout, dropped connection) the step may have been applied
    on the NAS: the message says so and gives `unsure_hint` (default `hint`); the error keeps its class (exit code)."""
    done = []
    for n, c in enumerate(calls):
        sent = list(before) + done
        context = ((f" (sent before it: {', '.join(_step(x) for x in sent)}" if sent else " (nothing else was sent")
                   + (f"; not sent: {', '.join(_step(x) for x in list(calls[n + 1:]) + list(after))})"
                      if list(calls[n + 1:]) + list(after) else ")"))
        try:
            r = s.call(c["api"], c["method"], params=c["params"], version=c["version"],
                       timeout=(timeouts or {}).get(c["method"]))
        except NasError as e:
            more = unsure_hint if unsure_hint is not None else hint
            raise type(e)(f"{_step(c)}: no answer ({e}); it may have been applied on the NAS{context}. "
                          "Check with nas mail status before repeating anything" + (f"; {more}" if more else "."))
        try:
            d = _need(c["api"], r)
        except NasError as e:
            raise NasError(f"{_step(c)} failed: {e}{context}" + (f". {hint}" if hint else ""))
        done.append(dict(c, answer=d))
    return done


def _plan(title: str, calls: list) -> list:
    return [f"Plan: {title}"] + [_call_line(c) for c in calls]


def _write(s, args, question: str, title: str, calls: list, data: dict, verify, timeouts: dict | None = None,
           lines_extra: list | None = None, refresh=None) -> tuple:
    """refresh(): the calls built again from a fresh read, right before sending (read-modify-write: the settings
    may have changed while the plan waited for a yes)."""
    data.update(calls=calls)
    lines = _plan(title, calls) + list(lines_extra or [])

    def send():
        now = refresh() if refresh else calls
        data["calls"] = now
        data["answers"] = [scrub(x.get("answer")) for x in _send(s, now, timeouts)]

    return _apply(args, question, lines, data, send, verify)


def _domain(s, ref: str) -> dict:
    doms = _domains(s)
    hit = [d for d in doms if str(d["id"]) == str(ref) or (d["name"] or "").lower() == str(ref).lower()]
    if not hit:
        raise NasError(f"no mail domain {clean(ref, 80)!r} (have: "
                       + (", ".join(clean(f"{d['name']} ({d['id']})", 80) for d in doms) or "none") + ")")
    return hit[0]


# --- first setup ----------------------------------------------------------------------------------------------

def setup_values(domain: str, hostname: str) -> dict:
    """The one object the setup wizard sends to Service.SMTP set, SMTP.General set, IMAP_POP3 set and
    Domain create_primary (docs/DSM-API-NOTES.md#mailplus-server)."""
    return {"enable_smtp": True, "account_type": "local", "smtp_port": 25, "enable_smtp_ssl": True,
            "smtp_ssl_port": 465, "enable_smtp_tls": True, "smtp_tls_port": 587, "account_domain_name": "",
            "hostname": hostname, "message_size_limit": 10, "enable_smtp_auth": True, "ignore_lan_auth": False,
            "security_auth": True, "reject_login_name_mismatch": True, "skip_login_mismatch_check": False,
            "reject_header_from_mismatch": True, "max_recipients": 1000, "max_hops": 50, "enable_imap": True,
            "enable_imaps": True, "enable_pop3": True, "enable_pop3s": True, "security_imappop3_auth": True,
            "name": domain, "desc": "", "default_alias_pattern": "<a>", "is_automatically_adding_users": True}


def _env_problem(answer) -> str | None:
    """CreateWizard env_check: the UI only looks at success / the error code; an answer that names a failure
    anyway (has_fail, success false, a non-empty fail/error list) stops the setup here too."""
    if not isinstance(answer, dict):
        return None
    bad = [k for k in ("has_fail", "fail", "failed", "fail_list", "error", "errors") if answer.get(k)]
    if answer.get("success") is False:
        bad.append("success: false")
    return ", ".join(bad) or None


def setup(s, args):
    from .manage import _packages
    if args.rest:
        raise NasError("usage: nas mail setup --domain example.com [--hostname mail.example.com] [--volume /volume1] "
                       "[--ip IP] [--resume]")
    if not args.domain:
        raise NasError("nas mail setup needs --domain (the primary mail domain, e.g. example.com); nothing was sent")
    domain = _fqdn(args.domain, "--domain")
    hostname = _fqdn(args.hostname or "mail." + domain, "--hostname")
    if args.resume:
        return _setup_resume(s, args, domain, hostname)
    init = _need(MP + "Util", s.call(MP + "Util", "initial_check", version=2))
    if init.get("plusserver_initialized"):
        raise NasError("MailPlus Server is set up already (Util initial_check: plusserver_initialized true); "
                       "nothing was sent (nas mail status; nas mail domain add NAME for another domain; after a "
                       "setup that stopped past Cluster setup: nas mail setup --domain D --resume)")
    if args.ip:
        ip = _ip(args.ip, "--ip")
    else:
        ips = (_need(WIZARD, s.call(WIZARD, "get_node_ip_list", version=1)).get("host_ip_list") or [])
        if len(ips) != 1:
            raise NasError("pass --ip with the NAS address MailPlus Server should use (CreateWizard get_node_ip_list: "
                           + (", ".join(clean(x, 40) for x in ips) or "none") + "); nothing was sent")
        ip = _ip(ips[0], "the NAS address")
    if args.volume:
        vol = args.volume.strip("/")
    else:
        pkg = _packages(s).get("MailPlus-Server") or {}
        vol = (pkg.get("volume") or "").strip("/")
        if not vol.startswith("volume"):
            raise NasError("pass --volume /volumeN for the mail data (MailPlus-Server's volume is unknown); "
                           "nothing was sent")
    if not re.fullmatch(r"volume\d+", vol):
        raise NasError(f"--volume {clean(args.volume, 40)!r}: use /volumeN; nothing was sent")
    peer = [{"server": ip, "account": "", "password": ""}]
    values = setup_values(domain, hostname)
    first = [_call(WIZARD, "env_check", 7, {"peer_info": peer}),
             _call(WIZARD, "get_node_weight", 1, {"server": ip, "account": "", "password": ""},
                   "gives the weight W for Cluster setup")]
    cluster = _call(MP + "Cluster", "setup", 3, {
        "peer_info": peer, "role": {"mailer": [ip], "storager": [ip], "balancer": [ip]},
        "mapping_info": [{"client": ip, "server": ip}], "mailer_info": [{"ip": ip, "weight": "W"}],
        "storage_info": [{"server": ip, "volume": vol}]}, "synchronous, about 25 s")
    rest = [_call(MP + "Service.SMTP", "set", 1, values), _call(GENERAL, "set", 3, values),
            _call(MP + "IMAP_POP3", "set", 1, values), _call(DOMAIN, "create_primary", 1, values)]
    calls = first + [cluster] + rest
    data = {"action": "setup", "domain": domain, "hostname": hostname, "ip": ip, "volume": "/" + vol}

    resume = f"nas mail setup --domain {domain} --hostname {hostname} --resume --yes"

    def send():
        done = _send(s, first, hint="Only checks were sent: fix the cause, then run nas mail setup again.",
                     after=[cluster] + rest)
        bad = _env_problem(done[0].get("answer"))
        if bad:
            raise NasError(f"CreateWizard env_check answered {bad}; only checks were sent (nas mail status)")
        weight = (done[1].get("answer") or {}).get("weight")
        if weight is None or isinstance(weight, (bool, dict, list)):
            raise NasError("CreateWizard get_node_weight gave no weight; only the checks were sent")
        cluster["params"]["mailer_info"][0]["weight"] = weight
        data["weight"] = weight
        cleanup = ("MailPlus Server's wizard undoes a failed setup with Cluster cleanup before the next try: "
                   "nas api SYNO.MailPlusServer.Cluster cleanup --version 1 --allow-write, then nas mail setup again.")
        _send(s, [cluster], {"setup": 300}, before=first, after=rest, hint=cleanup,
              unsure_hint=f"if Cluster setup went through, {resume} sends the rest (it checks first); if not: "
                          + cleanup)
        _send(s, rest, before=first + [cluster],
              hint=f"The cluster is set up; send the remaining steps with: {resume}")

    data["calls"] = calls
    lines = _plan(f"set up MailPlus Server on {ip} (single server, mail data on /{vol}) with primary domain {domain}, "
                  f"host name {hostname}", calls) + [
        f"If a step after Cluster setup fails, the error names the rest; {resume} sends it."]
    return _apply(args, "Set up MailPlus Server", lines, data, send, _setup_verify(s, data, domain, hostname))


def _setup_verify(s, data: dict, domain: str, hostname: str):
    def verify():
        ok = bool(_need(MP + "Util", s.call(MP + "Util", "initial_check", version=2)).get("plusserver_initialized"))
        prim = [d for d in _domains(s) if d["is_primary"]]
        data.update(initialized=ok, primary_domain=prim[0]["name"] if prim else None)
        return ([f"MailPlus Server set up: {'yes' if ok else 'NO'}; primary domain "
                 f"{clean(_t(data['primary_domain']), 80)}; host name {hostname}",
                 f"Next: nas mail dkim {domain} --generate --enable --yes; nas mail dns {domain} --public-ip IP; "
                 "nas mail license activate USER --yes"], ok and data["primary_domain"] == domain)
    return verify


def _resume_check(s, domain: str) -> None:
    """--resume only where Cluster setup went through: a server listed, the cluster healthy, MailPlus Server
    initialized, and no primary domain yet."""
    servers = (_need(MP + "ServerList", s.call(MP + "ServerList", "list", version=1)) or {}).get("server_list") or []
    if not servers:
        raise NasError("--resume: no MailPlus server is listed (ServerList), so Cluster setup has not run: "
                       "nas mail setup without --resume; nothing was sent")
    health = _need(MP + "Cluster", s.call(MP + "Cluster", "check_health", version=1)) or {}
    if health.get("cluster_is_health") is not True:
        raise NasError("--resume: Cluster check_health does not answer cluster_is_health true; the cluster is not "
                       "ready for the remaining steps (nas mail status); nothing was sent")
    init = _need(MP + "Util", s.call(MP + "Util", "initial_check", version=2)) or {}
    if init.get("plusserver_initialized") is not True:
        raise NasError("--resume: Util initial_check does not answer plusserver_initialized true, so Cluster setup "
                       "did not finish (nas mail status; the wizard's way back is Cluster cleanup); nothing was sent")
    doms = _domains(s)
    prim = [d for d in doms if d["is_primary"]]
    if prim:
        raise NasError(f"--resume: {clean(prim[0]['name'], 80)} is the primary domain already, so the setup is "
                       "complete; nothing was sent (nas mail status)")
    if any((d["name"] or "").lower() == domain for d in doms):
        raise NasError(f"--resume: {domain} exists but is not primary: nas mail domain primary {domain}; "
                       "nothing was sent")


def _setup_resume(s, args, domain: str, hostname: str):
    """The steps after Cluster setup (SMTP, SMTP.General, IMAP/POP3, primary domain), for a setup that stopped
    there; checked before the plan and again right before sending (_resume_check)."""
    for opt in ("volume", "ip"):
        if getattr(args, opt, None):
            raise NasError(f"--resume does not take --{opt} (Cluster setup is done already)")
    _resume_check(s, domain)
    values = setup_values(domain, hostname)
    calls = [_call(MP + "Service.SMTP", "set", 1, values), _call(GENERAL, "set", 3, values),
             _call(MP + "IMAP_POP3", "set", 1, values), _call(DOMAIN, "create_primary", 1, values)]
    data = {"action": "setup", "resume": True, "domain": domain, "hostname": hostname, "calls": calls}
    lines = _plan(f"finish the MailPlus Server setup: SMTP, IMAP/POP3 and primary domain {domain}, host name "
                  f"{hostname} (Cluster setup went through before)", calls) + [
        "NOTE: this sends the setup wizard's default SMTP and IMAP/POP3 settings again (SMTP on 25/465/587 with "
        "authentication, 10 MB messages, IMAP/POP3 with SSL): any of them changed since are set back."]

    def send():
        _resume_check(s, domain)  # again: the state may have changed while the plan waited for a yes
        _send(s, calls, hint=f"Run {' '.join(['nas mail setup --domain', domain, '--hostname', hostname])} "
                             "--resume --yes again once the cause is fixed.")

    return _apply(args, "Finish the MailPlus Server setup", lines, data, send, _setup_verify(s, data, domain, hostname))


# --- domains and host name --------------------------------------------------------------------------------------

def domain_cmd(s, args):
    rest = list(args.rest)
    if len(rest) != 2 or rest[0] not in ("add", "primary", "delete"):
        raise NasError("usage: nas mail domain add NAME [--desc TEXT] | domain primary NAME|ID | domain delete NAME|ID")
    verb, ref = rest
    if verb == "add":
        name = _fqdn(ref, "domain")
        if any((d["name"] or "").lower() == name for d in _domains(s)):
            raise NasError(f"mail domain {name} exists already (nas mail domains); nothing was sent")
        calls = [_call(DOMAIN, "create", 1, {"name": name, "desc": args.desc or "", "default_alias_pattern": "<a>",
                                             "is_automatically_adding_users": True})]
        data = {"action": "domain_add", "domain": name}

        def verify():
            hit = [d for d in _domains(s) if (d["name"] or "").lower() == name]
            data["domain_id"] = hit[0]["id"] if hit else None
            return [f"mail domain {name} " + (f"added (id {hit[0]['id']})" if hit else "NOT listed after create")], bool(hit)

        return _write(s, args, f"Add mail domain {name}", f"add the mail domain {name}", calls, data, verify)
    d = _domain(s, ref)
    data = {"action": f"domain_{verb}", "domain": d["name"], "domain_id": d["id"]}
    if verb == "primary":
        if d["is_primary"]:
            return [f"{clean(d['name'], 80)} is the primary domain already; nothing to do"], dict(
                data, calls=[], applied=False, dry_run=bool(args.dry_run)), 0
        calls = [_call(DOMAIN, "set_primary", 1, {"domain_id": d["id"]})]

        def verify():
            now = [x for x in _domains(s) if x["id"] == d["id"]]
            ok = bool(now and now[0]["is_primary"])
            return [f"primary domain: {clean(d['name'], 80) if ok else 'NOT changed'}"], ok

        return _write(s, args, f"Make {d['name']} the primary domain", f"make {clean(d['name'], 80)} the primary domain",
                      calls, data, verify)
    if d["is_primary"]:
        raise NasError(f"{clean(d['name'], 80)} is the primary domain: make another one primary first "
                       "(nas mail domain primary NAME); nothing was sent")
    calls = [_call(DOMAIN, "delete", 1, {"domain_ids": [d["id"]]})]

    def verify():
        gone = all(x["id"] != d["id"] for x in _domains(s))
        return [f"mail domain {clean(d['name'], 80)} " + ("deleted" if gone else "is STILL listed")], gone

    return _write(s, args, f"Delete mail domain {d['name']}", f"delete the mail domain {clean(d['name'], 80)} "
                  f"({_t(d['user_num'])} users; their mailboxes stay, their addresses in this domain stop working)",
                  calls, data, verify)


def hostname_cmd(s, args):
    if len(args.rest) != 1:
        raise NasError("usage: nas mail hostname mail.example.com")
    new = _fqdn(args.rest[0], "host name")
    cur = _read_settings(s, GENERAL, "get", 3, GENERAL_KEYS)
    data = {"action": "hostname", "before": cur.get("hostname"), "hostname": new}
    if (cur.get("hostname") or "").lower() == new:
        return [f"host name is {new} already; nothing to do"], dict(data, calls=[], applied=False,
                                                                     dry_run=bool(args.dry_run)), 0
    calls = [_call(GENERAL, "set", 3, dict(cur, hostname=new), "every field as read, host name changed")]

    def verify():
        now = _need(GENERAL, s.call(GENERAL, "get", version=3)).get("hostname")
        data["after"] = now
        return [f"host name {clean(_t(cur.get('hostname')), 120)} -> {clean(_t(now), 120)}"], now == new

    def refresh():
        return [_call(GENERAL, "set", 3, dict(_read_settings(s, GENERAL, "get", 3, GENERAL_KEYS), hostname=new),
                      "every field as read, host name changed")]

    return _write(s, args, f"Change the host name to {new}", f"change the SMTP host name "
                  f"{clean(_t(cur.get('hostname')), 120)} -> {new}", calls, data, verify,
                  lines_extra=["The A record of the host name, the MX records and the PTR of the public address "
                               "should name it too (nas mail dns DOMAIN --public-ip IP)."], refresh=refresh)


# --- DKIM ---------------------------------------------------------------------------------------------------------

def dkim_record(domain: str, selector: str, key: str) -> dict | None:
    """The TXT record to publish for a DKIM public key (base64, PEM or already 'v=DKIM1; ...')."""
    k = (key or "").strip()
    if not k or not selector:
        return None
    if "v=DKIM1" in k:
        value = " ".join(k.replace('"', "").split())
    else:
        body = "".join(line for line in k.splitlines() if not line.startswith("-----"))
        value = "v=DKIM1; k=rsa; p=" + "".join(body.split())
    name = f"{selector}._domainkey.{domain}"
    chunks = [value[i:i + 255] for i in range(0, len(value), 255)]
    return {"name": name, "type": "TXT", "value": value,
            "zone": f"{name}. IN TXT " + " ".join(f'"{c}"' for c in chunks)}


def _dkim_state(s, d: dict) -> dict:
    g = _need(DOMAIN, s.call(DOMAIN, "get_security", version=2, params={"domain_id": d["id"]}))
    st = {"domain": d["name"], "domain_id": d["id"], "enabled": bool(g.get("enable_dkim_sign")),
          "selector": g.get("dkim_selector") or "", "key_length": g.get("dkim_sign_key_length"),
          "public_key": g.get("dkim_public_key") or ""}
    st["record"] = dkim_record(d["name"], st["selector"], st["public_key"])
    return st


def _dkim_lines(st: dict) -> list:
    lines = [f"DKIM         {'on' if st['enabled'] else 'off'} for {clean(st['domain'], 80)}; selector "
             f"{clean(st['selector'] or '-', 60)}; key "
             + (f"{st['key_length']} bits" if st["public_key"] and (st["key_length"] or 0) > 0 else
                "present" if st["public_key"] else "none (nas mail dkim DOMAIN --generate)")]
    if st["record"]:
        lines += ["Publish this TXT record:", "  " + clean(st["record"]["zone"], 4000)]
    elif st["public_key"]:
        lines.append("No selector set: nas mail dkim DOMAIN --selector NAME --yes")
    return lines


def dkim(s, args):
    if len(args.rest) != 1:
        raise NasError("usage: nas mail dkim DOMAIN [--generate [--bits 2048]] [--enable|--disable] [--selector S]")
    d = _domain(s, args.rest[0])
    st = _dkim_state(s, d)
    if not (args.generate or args.enable or args.disable or args.selector or args.bits):
        return _dkim_lines(st), st
    if args.enable and args.disable:
        raise NasError("--enable or --disable, not both")
    if args.bits and not args.generate:
        raise NasError("--bits goes with --generate")
    if args.selector and (len(args.selector) > 200 or not _SELECTOR.fullmatch(args.selector)):
        raise NasError(f"--selector {clean(args.selector, 60)!r}: DNS labels (letters, digits, '-') joined by '.'")
    selector = args.selector or st["selector"] or "mail"  # an existing selector is kept as MailPlus Server has it
    if args.enable and not st["public_key"] and not args.generate:
        raise NasError(f"{d['name']} has no DKIM key yet: add --generate; nothing was sent")
    calls = []
    if args.generate:
        calls.append(_call(DOMAIN, "generate_dkim_key", 2, {"domain_id": d["id"],
                                                             "dkim_sign_key_length": args.bits or 2048}))
    if args.enable or args.disable or args.selector or args.generate:
        calls.append(_call(DOMAIN, "set_security", 2, {
            "domain_id": d["id"], "enable_dkim_sign": bool(args.enable or (st["enabled"] and not args.disable)),
            "dkim_selector": selector}))
    extra = []
    if args.generate and st["enabled"] and st["public_key"]:
        extra.append("NOTE: a new key replaces the published one: mail signed after this fails DKIM until the new "
                     "TXT record is in DNS.")
    data = {"action": "dkim", "domain": d["name"], "domain_id": d["id"], "before": {k: st[k] for k in (
        "enabled", "selector", "key_length")}}

    def verify():
        now = _dkim_state(s, d)
        data["after"] = now
        want_on = bool(args.enable or (st["enabled"] and not args.disable))
        ok = now["enabled"] == want_on and now["selector"] == selector and (
            not args.generate or bool(now["public_key"]) and now["public_key"] != st["public_key"])
        return _dkim_lines(now), ok

    return _write(s, args, f"Change DKIM for {d['name']}", f"DKIM for {clean(d['name'], 80)}", calls, data, verify,
                  lines_extra=extra)


# --- DNS records -----------------------------------------------------------------------------------------------------

_SELECTOR = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")


def _ptr_generic(ptr: str, ip: str) -> bool:
    o = ip.split(".")
    return bool(_GENERIC.search(ptr) or "-".join(o) in ptr or "-".join(reversed(o)) in ptr
                or ".".join(reversed(o)) in ptr or "".join(x.zfill(3) for x in o) in ptr)


def dns(s, args):
    if len(args.rest) != 1 or not args.public_ip:
        raise NasError("usage: nas mail dns DOMAIN --public-ip IP [--hostname mail.example.com] [--dns-server IP]")
    domain = _fqdn(args.rest[0], "domain")
    ip = _ip(args.public_ip, "--public-ip")
    server = _ip(args.dns_server or "1.1.1.1", "--dns-server")
    hostname = _fqdn(args.hostname, "--hostname") if args.hostname else None
    if not hostname:
        hostname = _fqdn(_need(GENERAL, s.call(GENERAL, "get", version=3)).get("hostname"), "the SMTP host name")
    try:
        dk = _dkim_state(s, _domain(s, domain))
    except NasError as e:
        dk = {"record": None, "error": str(e)}
    want = [{"name": hostname, "type": "A", "value": ip},
            {"name": domain, "type": "MX", "value": f"10 {hostname}"},
            {"name": domain, "type": "TXT", "value": f"v=spf1 ip4:{ip} mx ~all", "kind": "SPF"},
            {"name": f"_dmarc.{domain}", "type": "TXT", "value": f"v=DMARC1; p=none; rua=mailto:postmaster@{domain}",
             "kind": "DMARC"}]
    if dk.get("record"):
        want.insert(3, dict(dk["record"], kind="DKIM"))
    rows = []
    for w in want:
        kind = w.get("kind") or w["type"]
        row = {"kind": kind, "name": w["name"], "type": w["type"], "expected": w["value"], "found": [],
               "status": "unchecked"}
        try:
            got = dnsq.query(w["name"], w["type"], server)
        except dnsq.DnsError as e:
            row["note"] = clean(str(e), 200)
            rows.append(row)
            continue
        if w["type"] == "MX":
            row["found"] = [f"{m['preference']} {m['exchange']}" for m in got]
            hit = any(m["exchange"].rstrip(".") == hostname for m in got)
        elif kind == "SPF":
            row["found"] = [t for t in got if t.lower().startswith("v=spf1")]
            hit = any(f"ip4:{ip}" in t.split() or f"ip4:{ip}/32" in t.split() for t in row["found"])
        elif kind == "DMARC":
            row["found"] = [t for t in got if t.lower().startswith("v=dmarc1")]
            hit = bool(row["found"])
        elif kind == "DKIM":
            row["found"] = got
            p = w["value"].split("p=", 1)[-1]
            hit = any(p and p in "".join(t.split()) for t in got)
        else:
            row["found"] = got
            hit = ip in got
        row["status"] = "present" if hit else ("different" if row["found"] else "missing")
        rows.append(row)
    if not dk.get("record"):
        rows.append({"kind": "DKIM", "name": f"SELECTOR._domainkey.{domain}", "type": "TXT", "expected": None,
                     "found": [], "status": "missing",
                     "note": clean(dk.get("error") or f"no DKIM key/selector in MailPlus Server: nas mail dkim {domain} "
                                   "--generate --enable --yes", 200)})
    ptr = {"kind": "PTR", "name": dnsq.reverse_name(ip), "type": "PTR", "expected": hostname, "found": [],
           "status": "unchecked"}
    try:
        ptr["found"] = [p.rstrip(".") for p in dnsq.query(ptr["name"], "PTR", server)]
        if hostname in ptr["found"]:
            ptr["status"] = "present"
        elif not ptr["found"]:
            ptr["status"] = "missing"
        else:
            ptr["status"] = "generic" if any(_ptr_generic(p, ip) for p in ptr["found"]) else "different"
        if ptr["status"] != "present":
            ptr["note"] = f"the PTR of {ip} is set by whoever owns the address (the ISP): ask for {hostname}"
    except dnsq.DnsError as e:
        ptr["note"] = clean(str(e), 200)
    rows.append(ptr)
    lines = [f"DNS for {domain} (mail host {hostname}, public address {ip}; asked {server})"]
    for r in rows:
        lines.append(f"{r['status'].upper():<10} {r['kind']:<6} {clean(r['name'], 120)}"
                     + (f"  expected: {clean(r['expected'], 300)}" if r["expected"] else ""))
        if r["found"] and r["status"] != "present":
            lines.append("           found: " + clean("; ".join(r["found"]), 400))
        if r.get("note"):
            lines.append("           " + r["note"])
    bad = [r for r in rows if r["status"] != "present"]
    lines.append(f"{len(rows) - len(bad)} of {len(rows)} present")
    return lines, {"domain": domain, "hostname": hostname, "public_ip": ip, "dns_server": server, "records": rows}, \
        (1 if bad else 0)


# --- anti-spam, anti-virus, postscreen ------------------------------------------------------------------------------

# Keys a settings answer must have before nas sends it back changed (an answer without them is not the object this
# tool knows: sending it back could reset what is missing).
GENERAL_KEYS = ("hostname", "message_size_limit", "max_recipients", "enable_smtp_auth")
SPAM_KEYS = ("enable", "enable_postscreen", "enable_greylist", "spam_engine", "required_score")
POSTSCREEN_KEYS = ("enable_postscreen", "enable_greylist")  # postscreen sends only these two back
AV_KEYS = ("enable", "anti_virus_engine", "virus_action")


def _read_settings(s, api: str, method: str, version: int, keys: tuple) -> dict:
    cur = _need(api, s.call(api, method, version=version))
    missing = [k for k in keys if not isinstance(cur, dict) or k not in cur]
    if missing:
        raise NasError(f"{_step({'api': api, 'method': method})} v{version} answered without "
                       f"{', '.join(missing)}: not sending those settings back; nothing was sent")
    return cur


def _toggle_call(what: str, cur: dict, want: bool) -> dict:
    """The call MailPlus Server's UI sends: its settings dialogs send the whole object they read (engine objects
    included) with their changes applied; the postscreen switch sends only its two flags."""
    if what == "antivirus":
        return _call(SECURITY, "set_antivirus", 3, {"anti_virus": dict(cur, enable=want)},
                     "the anti-virus settings as read, enable changed")
    if what == "antispam":
        return _call(SECURITY, "set_spam", 4, {"spamassassin": dict(cur, enable=want),
                                               "enable_postscreen": cur["enable_postscreen"],
                                               "enable_greylist": cur["enable_greylist"]},
                     "the anti-spam settings as read, enable changed")
    return _call(SECURITY, "set_spam", 4, {"enable_postscreen": want, "enable_greylist": cur["enable_greylist"]},
                 "without spamassassin, as the UI sends it while the engine status is checked")


def toggle(s, args, what: str):
    if len(args.rest) != 1 or args.rest[0] not in ("on", "off"):
        raise NasError(f"usage: nas mail {what} on|off")
    want = args.rest[0] == "on"
    read = (lambda: _read_settings(s, SECURITY, "get_antivirus", 3, AV_KEYS)) if what == "antivirus" else (
        lambda: _read_settings(s, SECURITY, "get_spam", 4, POSTSCREEN_KEYS if what == "postscreen" else SPAM_KEYS))
    field = "enable_postscreen" if what == "postscreen" else "enable"
    cur = read()
    calls = [_toggle_call(what, cur, want)]
    label = {"antispam": "anti-spam", "antivirus": "anti-virus", "postscreen": "postscreen"}[what]
    data = {"action": what, "before": cur.get(field), "want": want}
    if bool(cur.get(field)) == want:
        return [f"{label} is {'on' if want else 'off'} already; nothing to do"], dict(
            data, calls=[], applied=False, dry_run=bool(args.dry_run)), 0

    def verify():
        now = read()
        data.update(after=now.get(field), status=now.get("status"))
        return [f"{label}: {'on' if now.get(field) else 'off'}" + (f" (engine {clean(now['status'], 40)})"
                                                                  if now.get("status") else "")], bool(now.get(field)) == want

    return _write(s, args, f"Turn {label} {'on' if want else 'off'}", f"turn {label} {'on' if want else 'off'}",
                  calls, data, verify, refresh=lambda: [_toggle_call(what, read(), want)])


# --- inbound checks: SPF, DKIM, DMARC ------------------------------------------------------------------------------

# Security v3 get_authentication answers the whole form of Security > Authentication (enable_spf,
# reject_spf_soft_fail, enable_dkim, dkim_key_min_length, enable_dmarc, enable_dane, dane_level); the UI sends all of
# it back as set_authentication {authentication: {...}}. DMARC checks need SPF and DKIM checks on: the UI disables and
# clears DMARC when either goes off.
VERIFY = {"spf": "enable_spf", "dkim": "enable_dkim", "dmarc": "enable_dmarc"}
AUTH_KEYS = ("enable_spf", "enable_dkim", "enable_dmarc")


def _auth_state(cur: dict) -> dict:
    return {k: bool(cur.get(f)) for k, f in VERIFY.items()}


def _verify_change(cur: dict, check: str, want: bool) -> tuple:
    """(the whole authentication object with the change, checks turned off with it) as the UI does it."""
    new = dict(cur, **{VERIFY[check]: want})
    also = []
    if check == "dmarc" and want and not (cur.get("enable_spf") and cur.get("enable_dkim")):
        raise NasError("DMARC checks need SPF and DKIM checks on (MailPlus Server's settings enforce it): "
                       "nas mail verify spf on / nas mail verify dkim on first; nothing was sent")
    if check in ("spf", "dkim") and not want and cur.get("enable_dmarc"):
        new["enable_dmarc"] = False
        also.append("dmarc")
    return new, also


def verify(s, args):
    """`nas mail verify [spf|dkim|dmarc] [on|off]`: the checks MailPlus Server makes on incoming mail."""
    rest = list(args.rest)
    if len(rest) > 2 or (rest and rest[0] not in VERIFY) or (len(rest) == 2 and rest[1] not in ("on", "off")):
        raise NasError("usage: nas mail verify [spf|dkim|dmarc] [on|off]")
    read = lambda: _read_settings(s, SECURITY, "get_authentication", 3, AUTH_KEYS)  # noqa: E731
    cur = read()
    st = _auth_state(cur)
    if len(rest) < 2:
        shown = [rest[0]] if rest else list(VERIFY)
        lines = [f"{k.upper():<6} check on incoming mail: {'on' if st[k] else 'off'}" for k in shown]
        if not rest or rest[0] == "spf":
            lines.append(f"       SPF soft fail rejected: {'yes' if cur.get('reject_spf_soft_fail') else 'no'}")
        if not rest or rest[0] == "dkim":
            lines.append(f"       DKIM keys shorter than {_t(cur.get('dkim_key_min_length'))} bits fail")
        if not st["dmarc"] and not (st["spf"] and st["dkim"]) and (not rest or rest[0] == "dmarc"):
            lines.append("       DMARC checks need SPF and DKIM checks on first")
        return lines, dict(st, reject_spf_soft_fail=cur.get("reject_spf_soft_fail"),
                           dkim_key_min_length=cur.get("dkim_key_min_length"), dane=cur.get("enable_dane"),
                           dane_level=cur.get("dane_level"))
    check, want = rest[0], rest[1] == "on"
    data = {"action": "verify", "check": check, "want": want, "before": st}
    if st[check] == want:
        return [f"{check.upper()} check is {'on' if want else 'off'} already; nothing to do"], dict(
            data, calls=[], applied=False, dry_run=bool(args.dry_run)), 0
    new, also = _verify_change(cur, check, want)
    data["also_off"] = also

    def call(obj):
        return _call(SECURITY, "set_authentication", 3, {"authentication": obj},
                     "the authentication settings as read" + (", DMARC off with it" if also else "")
                     + f", {VERIFY[check]} changed")

    def refresh():
        fresh, more = _verify_change(read(), check, want)
        data["also_off"] = more
        return [call(fresh)]

    def verify_():
        now = _auth_state(read())
        data["after"] = now
        ok = now[check] == want and all(not now[k] for k in data["also_off"])
        return [", ".join(f"{k.upper()} {'on' if v else 'off'}" for k, v in now.items())], ok

    extra = ["NOTE: turning SPF or DKIM checks off turns DMARC checks off too (MailPlus Server needs both for "
             "DMARC)."] if also else []
    return _write(s, args, f"Turn {check.upper()} checks {'on' if want else 'off'}",
                  f"turn {check.upper()} checks on incoming mail {'on' if want else 'off'}", [call(new)], data, verify_,
                  lines_extra=extra, refresh=refresh)


# --- licenses ----------------------------------------------------------------------------------------------------------

def _accounts(s) -> dict:
    """account name -> activated, over every mail domain."""
    out = {}
    for d in _domains(s):
        items, _ = _fetch(s, MP + "Domain.User", 1, "users", params={"domain_id": d["id"]})
        for u in items:
            if u.get("name") is not None:
                out[u["name"]] = out.get(u["name"], False) or bool(u.get("is_activated"))
    return out


def license_change(s, args, verb: str, names: list):
    if not names:
        raise NasError(f"usage: nas mail license {verb} USER...")
    have = _accounts(s)
    unknown = [n for n in names if n not in have]
    if unknown:
        raise NasError("no mail user " + ", ".join(clean(n, 64) for n in unknown) + " (nas mail users); nothing was sent")
    names = list(dict.fromkeys(names))
    todo = [n for n in names if have[n] != (verb == "activate")]
    skip = [n for n in names if n not in todo]
    data = {"action": f"license_{verb}", "users": todo, "unchanged": skip}
    if not todo:
        return [f"{', '.join(clean(n, 64) for n in skip)}: {'activated' if verb == 'activate' else 'not activated'} "
                "already; nothing to do"], dict(data, calls=[], applied=False, dry_run=bool(args.dry_run)), 0
    if verb == "activate":
        limit = _need(LICENSE, s.call(LICENSE, "get_user_limit", version=1)).get("limit")
        active = _need(LICENSE, s.call(LICENSE, "get_active_user_num", version=1)).get("total")
        if isinstance(limit, int) and isinstance(active, int) and active + len(todo) > limit:
            raise NasError(f"{len(todo)} more would make {active + len(todo)} of {limit} licenses; deactivate someone "
                           "or add licenses first; nothing was sent")
    entries = [{"name": n, "type": "user"} for n in todo]
    params = {"activate_list": entries if verb == "activate" else [], "deactivate_list": [] if verb == "activate"
              else entries, "unselect_list": []}

    def verify():
        now = _accounts(s)
        wrong = [n for n in todo if now.get(n) != (verb == "activate")]
        data["not_changed"] = wrong
        return [f"{verb}d {len(todo) - len(wrong)} of {len(todo)}" + (": still " + ", ".join(clean(n, 64) for n in wrong)
                                                                    if wrong else "")], not wrong

    return _write(s, args, f"{verb.capitalize()} {len(todo)} user(s)", f"{verb} MailPlus licenses for "
                  + ", ".join(clean(n, 64) for n in todo), [_call(LICENSE, "edit_activate_member", 1, params)], data,
                  verify, lines_extra=[f"skipped (already {'activated' if verb == 'activate' else 'not activated'}): "
                                       + ", ".join(clean(n, 64) for n in skip)] if skip else None)


# --- blacklist check -----------------------------------------------------------------------------------------------------

def blacklist_check(s, args):
    if args.rest:
        raise NasError("usage: nas mail blacklist-check")
    api = MP + "Diagnosis"
    r = s.call(api, "blacklist_check_cache", version=1)
    if not r.get("ok") and (r.get("error") or {}).get("code") == 5587:
        return ["No cached blacklist check (DSM code 5587): MailPlus Server > Diagnosis runs one; it is read here "
                "afterwards."], {"cached": False, "results": [], "code": 5587}, 0
    d = _need(api, r)
    items = d.get("result") if isinstance(d, dict) else d
    items = [scrub(x) for x in (items or []) if isinstance(x, dict)]
    listed = [x for x in items if any(x.get(k) is True for k in ("listed", "is_listed", "blacklisted"))
              or str(x.get("status") or x.get("result") or "").lower() in ("listed", "blocked", "blacklisted")]
    lines = [f"{clean(_t(x.get('blacklist')), 80):<36} " + clean(" ".join(f"{k}={v}" for k, v in x.items()
                                                                          if k != "blacklist"), 200) for x in items]
    lines.append(f"{len(items)} blacklist(s) in the cached check" + (f"; LISTED on {len(listed)}" if listed else ""))
    return lines, {"cached": True, "results": items, "listed": [x.get("blacklist") for x in listed]}, (1 if listed else 0)


# --- test message -------------------------------------------------------------------------------------------------------

# Root side of `mail send-test` (ioc.run_root_python): hands one message to MailPlus Server's sendmail. CFG holds the
# addresses (checked by the CLI) and the subject; nothing goes through a shell.
SENDTEST = r'''
import json, os, subprocess, sys
OUT, TOKEN, CFG = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
res = {"marker": TOKEN, "rc": None, "error": ""}
msg = ("From: %s\nTo: %s\nSubject: %s\nMessage-ID: <%s>\nContent-Type: text/plain; charset=utf-8\n\n"
       "Test message from nas mail send-test.\n" % (CFG["from"], CFG["to"], CFG["subject"], CFG["msgid"]))
try:
    p = subprocess.run([CFG["sendmail"], "-i", "-f", CFG["from"], "--", CFG["to"]], input=msg.encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    res["rc"] = p.returncode
    res["error"] = (p.stdout + p.stderr).decode("utf-8", "replace")[-400:]
except Exception as e:
    res["error"] = "%s: %s" % (type(e).__name__, e)
data = json.dumps(res)
if OUT == "-":
    sys.stdout.write(data)
else:
    fd = os.open(OUT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    os.write(fd, data.encode())
    os.close(fd)
'''


def send_test(s, args):
    from . import config
    if len(args.rest) != 1:
        raise NasError("usage: nas mail send-test TO [--from ADDR] [--timeout 60] [--stage-dir PATH]")
    to = _addr(args.rest[0], "recipient")
    if args.sender:
        sender = _addr(args.sender, "--from")
    else:
        prim = [d for d in _domains(s) if d["is_primary"]]
        if not prim:
            raise NasError("no primary mail domain to send from: pass --from ADDR; nothing was sent")
        sender = _addr(f"postmaster@{prim[0]['name']}", "the default sender (postmaster@ the primary domain)")
    if getattr(args, "stage_dir", None):
        config.get()["deploy"]["stage_dir"] = args.stage_dir  # this run only
    if s.backend_name == "password" and not config.get()["deploy"]["stage_dir"]:
        raise NasError("mail send-test runs MailPlus Server's sendmail as root, which needs a staging folder: "
                       "--stage-dir /SHARE/.nas-cli-deploy or deploy.stage_dir; nothing was sent")
    token = secrets.token_hex(6)
    cfg = {"to": to, "from": sender, "subject": f"nas mail send-test {token}", "msgid": f"{token}@nas-cli.invalid",
           "sendmail": SENDMAIL}
    data = {"action": "send_test", "to": to, "from": sender, "subject": cfg["subject"], "calls": []}
    lines = [f"Plan: hand one test message from {clean(sender, 120)} to {clean(to, 120)} (subject {cfg['subject']}) to "
             f"MailPlus Server's sendmail ({SENDMAIL}) in a temporary root task, then wait up to {args.timeout} s for "
             "it in the mail log (Audit.TransactionLog)"]
    started = int(time.time())

    def send():
        res = ioc.run_root_python(s, SENDTEST, cfg, f"nas-mail-test-{secrets.token_hex(4)}", "the test message",
                                  timeout=120)
        data["sendmail_rc"] = res.get("rc")
        if res.get("rc") != 0:
            raise NasError(f"sendmail did not take the message (rc {res.get('rc')}): {clean(res.get('error'), 400)}")

    def verify():
        deadline = time.time() + args.timeout
        while True:
            items, _ = _fetch(s, TLOG, 1, "items", params={"time_from": json.dumps(str(started - 60))}, limit=200)
            hit = [i for i in items if cfg["subject"] in str(i.get("subject") or "")]
            if hit and str(hit[0].get("status") or "") not in ("", "processing", "deferred_wait"):
                break
            if time.time() > deadline:
                break
            time.sleep(3)
        if not hit:
            data["status"] = None
            return [f"sent, but not in the mail log after {args.timeout} s (nas mail log --since 10m; nas mail queue)"], False
        e = hit[0]
        data.update(status=e.get("status"), status_detail=e.get("status_detail"), log_id=e.get("log_id"),
                    time=_when(e.get("timestamp")))
        ok = str(e.get("status")).lower() in ("complete", "delivered", "sent")
        return [f"mail log: {clean(_t(e.get('status')), 40)}"
                + (f" ({clean(e.get('status_detail'), 300)})" if e.get("status_detail") else "")], ok

    return _apply(args, f"Send a test message to {to}", lines, data, send, verify)
