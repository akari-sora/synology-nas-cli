"""`firewall` and `security`: Control Panel > Security. `firewall [list]` reads the active firewall profile;
`firewall allow PORTS ... --name NAME` adds one allow rule to the profile's `global` rules and `firewall remove NAME`
takes it out again, every other rule staying as read, then the profile is applied (incident.apply_firewall_profile:
Profile set, Profile.Apply start, status, stop; applying also turns the firewall on). A change that would drop the
address DSM sees for this session (incident.lockout_guard) waits for --force-firewall (or --force).
`security [show]` reads AutoBlock, its allow list, account protection (SYNO.Core.SmartBlock) and the trusted proxies
(SYNO.Core.Security.DSM.Proxy); `security autoblock|protection|trusted-proxy` change them. Every write prints its plan,
applies with --yes (NAS_YES=1, y; --dry-run sends nothing) through mail._apply and reads the result back."""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import urllib.parse

from . import incident
from .backends import NasError
from .commands import _t, fetch_connection_log, need, part
from .ioc import clean
from .mail import _apply

FW = "SYNO.Core.Security.Firewall"
PROFILE = "SYNO.Core.Security.Firewall.Profile"
APPLY = "SYNO.Core.Security.Firewall.Profile.Apply"
AB = "SYNO.Core.Security.AutoBlock"
AB_RULES = "SYNO.Core.Security.AutoBlock.Rules"
SMART = "SYNO.Core.SmartBlock"
PROXY = "SYNO.Core.Security.DSM.Proxy"
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}")  # names of the rules this command writes
FW_ACTIONS = ("list", "allow", "remove")
SEC_ACTIONS = ("show", "autoblock", "protection", "trusted-proxy")
SMART_KEYS = ("trust_try", "trust_minute", "trust_lock", "untrust_try", "untrust_minute", "untrust_lock")


# --- firewall ---------------------------------------------------------------------------------------------------

def _firewall(s) -> tuple:
    """(Firewall get, the active profile's name, the profile as read)."""
    fw = need(FW, s.call(FW, "get", version=1)) or {}
    name = fw.get("profile_name") or "default"
    prof = need(PROFILE, s.call(PROFILE, "get", {"name": name}, version=1)) or {}
    return fw, name, prof


def _ifaces(prof: dict) -> list:
    return [k for k, v in prof.items() if k != "name" and isinstance(v, dict)]


def _source(r: dict) -> str:
    return "any" if r.get("source_ip_group") == "all" or r.get("source_ip") == "all" else _t(r.get("source_ip"))


def _rule_text(r: dict) -> str:
    ports = "all ports" if r.get("port_group") == "all" or r.get("ports") == "all" else f"ports {_t(r.get('ports'))}"
    proto = "any protocol" if r.get("protocol") in (None, "all") else clean(r.get("protocol"), 8)
    return (f"{clean(_t(r.get('policy')), 10)} {clean(ports, 200)} ({proto}) from {clean(_source(r), 80)}" + ("" if r.get("enable", True) else " (disabled)")
            + (f"  [{clean(r['name'], 64)}]" if r.get("name") else ""))


def _port_hit(item: str, port: int) -> bool:
    lo, sep, hi = item.replace(":", "-").partition("-")
    return int(lo) <= port <= int(hi if sep else lo)


def _match(r: dict, ip, port: int, proto: str = "tcp"):
    """Whether rule `r` matches a connection from `ip` to `port`: True, False, or None when this tool cannot read
    the rule's ports or source."""
    if not r.get("enable", True):
        return False
    if r.get("protocol") not in (None, "all", proto):
        return False
    if r.get("port_direction") not in (None, "destination"):
        return None
    ports = str(r.get("ports") or "all")
    try:
        if r.get("port_group") != "all" and ports != "all" and not any(
                _port_hit(x.strip(), port) for x in ports.split(",") if x.strip()):
            return False
        group, src = r.get("source_ip_group"), str(r.get("source_ip") or "")
        if group == "all" or src == "all":
            return True
        if group == "ip":
            return ip == ipaddress.ip_address(src)
        if group == "iprange":
            lo, hi = src.split("-")
            return ipaddress.ip_address(lo.strip()) <= ip <= ipaddress.ip_address(hi.strip())
        if group == "netmask":
            return ip in ipaddress.ip_network(src, strict=False)
    except (ValueError, TypeError):
        return None
    return None


def _reaches(prof: dict, enabled: bool, ip, port: int) -> dict:
    """Interface -> (verdict, what decided it). Verdict: True (DSM's port reachable from `ip`), False (dropped) or
    None (a rule this tool cannot read decides). Rules in `global` come first, then the interface's own, then its
    policy."""
    out = {}
    glob = (prof.get("global") or {}).get("rules") or []
    for iface in _ifaces(prof):
        if iface == "global":
            continue
        if not enabled:
            out[iface] = (True, "firewall off")
            continue
        policy = prof[iface].get("policy")
        out[iface] = (policy != "drop", f"policy {policy}")
        for r in list(glob) + list(prof[iface].get("rules") or []):
            m = _match(r, ip, port)
            if m is None or m:
                out[iface] = (None if m is None else r.get("policy") == "allow", json.dumps(r, sort_keys=True))
                break
    return out


def _lockout(s, args, prof: dict, new: dict, enabled: bool) -> tuple:
    """(lines for the plan, client address or None). Raises when the change would drop the address DSM sees for
    this session, or when that address cannot be told and the change could drop it, without --force-firewall."""
    override = bool(args.force_firewall or args.force)
    if s.backend_name == "local":
        return ["lockout check: --backend local runs on the NAS (no network session to cut)"], None
    if enabled and args.action == "allow":
        return ["lockout check: an allow rule at the end of global only lets more traffic in"], None
    origin = getattr(s.backend, "origin", None) or ""
    u = urllib.parse.urlsplit(origin)
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        log = (fetch_connection_log(s, None, 1000)[0], None)
    except NasError as e:
        log = (None, str(e))
    seen, why = incident.lockout_guard(s, {"log": log})
    if why:
        if not override:
            raise NasError(f"lockout check: {why}; so nas cannot tell whether this change drops this session "
                           "(override: --force-firewall); nothing was sent")
        return [f"lockout check: {why}; applied anyway because of --force-firewall"], None
    ip = ipaddress.ip_address(seen)
    before, after = _reaches(prof, enabled, ip, port), _reaches(new, True, ip, port)
    # dropped (or undecided) afterwards where it was not dropped before; the same rule deciding both times changes
    # nothing, even one this tool cannot read
    cut = [i for i, (v, why) in after.items() if v is not True and (before.get(i) or (None, ""))[0] is not False
           and (before.get(i) or (None, ""))[1] != why]
    if cut and not override:
        raise NasError(f"lockout check: after this change the firewall would drop (or may drop) {seen}, the address "
                       f"DSM sees for this session, on {', '.join(cut)} (DSM port {port}): this session is cut if it "
                       "comes in there (override: --force-firewall); nothing was sent")
    return [f"lockout check: DSM sees this session as {seen}; DSM port {port} stays reachable from it"
            + (f" except on {', '.join(cut)} (--force-firewall)" if cut else "")], seen


def _ports(text: str) -> str:
    items = [x.strip() for x in str(text or "").split(",") if x.strip()]
    if not items or any(not x.isdigit() or not 1 <= int(x) <= 65535 for x in items):
        raise NasError(f"ports {clean(text, 80)!r}: port numbers 1-65535, separated by commas, e.g. 8080,8443")
    out = []
    for x in items:
        if str(int(x)) not in out:
            out.append(str(int(x)))
    return ",".join(out)


def _from(text) -> tuple:
    """(source_ip, source_ip_group) for --from: all, or an IPv4 address or network."""
    if text in (None, "", "all", "any"):
        return "all", "all"
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as e:
        raise NasError(f"--from {clean(text, 80)!r}: all, an IPv4 address or a network such as 192.168.1.0/24 ({e})")
    if net.version != 4:
        raise NasError(f"--from {clean(text, 80)!r}: IPv4 only")
    return f"{net.network_address}/{net.netmask}", "netmask"


def firewall_list(s, args) -> tuple:
    fw, name, prof = _firewall(s)
    ifaces = {i: {"policy": prof[i].get("policy"), "rules": list(prof[i].get("rules") or [])} for i in _ifaces(prof)}
    lines = [f"firewall {'on' if fw.get('enable_firewall') else 'off'}, profile {clean(name, 64)}"]
    for i, v in ifaces.items():
        lines.append(f"{clean(i, 32)} (unmatched traffic: {clean(_t(v['policy']), 10)})")
        lines += [f"  {n}. {_rule_text(r)}" for n, r in enumerate(v["rules"], 1)] or ["  no rules"]
    return lines, {"enabled": bool(fw.get("enable_firewall")), "profile": name, "interfaces": ifaces}


def firewall_change(s, args) -> tuple:
    act = args.action
    if not args.target:
        raise NasError("usage: nas firewall allow PORTS [--proto tcp|udp] [--from all|CIDR] --name NAME | "
                       "nas firewall remove NAME")
    if act == "allow":
        ports = _ports(args.target)
        if not args.name or not NAME_RE.fullmatch(args.name):
            raise NasError("--name NAME: the rule's name (letters, digits, space, . _ -; at most 64), which "
                           "nas firewall remove NAME takes")
        src, group = _from(args.source)
        rule = {"enable": True, "log": False, "name": args.name, "policy": "allow", "port_direction": "destination",
                "port_group": "custom", "ports": ports, "protocol": args.proto or "tcp", "source_ip": src,
                "source_ip_group": group}
    elif args.proto or args.source or args.name:
        raise NasError("--proto, --from and --name go with nas firewall allow")

    def build(name: str, prof: dict) -> tuple:
        """(the profile with this change, the rules added or taken out); every other rule as read."""
        new = copy.deepcopy(prof)
        new["name"] = name
        glob = new.setdefault("global", {"policy": "none", "rules": []})
        rules = list(glob.get("rules") or [])
        if act == "allow":
            taken = [i for i in _ifaces(prof) for r in prof[i].get("rules") or [] if r.get("name") == args.name]
            if taken:
                raise NasError(f"a rule named {clean(args.name, 64)!r} exists on {', '.join(taken)} (nas firewall "
                               "list); pick another name or remove it first; nothing was sent")
            glob["rules"] = rules + [rule]
            return new, [rule]
        changed = [r for r in rules if r.get("name") == args.target]
        if not changed:
            other = [i for i in _ifaces(prof) if i != "global" and any(
                r.get("name") == args.target for r in prof[i].get("rules") or [])]
            raise NasError(f"no rule named {clean(args.target, 64)!r} in global" + (
                f" (it is on {', '.join(other)}: Control Panel > Security > Firewall)" if other else
                " (nas firewall list)") + "; nothing was sent")
        glob["rules"] = [r for r in rules if r.get("name") != args.target]
        return new, changed

    def calls(name: str, new: dict) -> list:
        return [incident.call(PROFILE, "set", 1, {"profile": new, "profile_applying": False}),
                incident.call(APPLY, "start", 1, {"name": name, "profile_applying": False}),
                incident.call(APPLY, "status", 1, {"task_id": "<task_id from start>"}), incident.call(APPLY, "stop", 1)]

    fw, name, prof = _firewall(s)
    enabled = bool(fw.get("enable_firewall"))
    new, changed = build(name, prof)
    checks, client = _lockout(s, args, prof, new, enabled)
    what = ("add to global: " + _rule_text(rule) if act == "allow"
            else "remove from global: " + "; ".join(_rule_text(r) for r in changed))
    data = {"action": act, "profile": name, "rules": changed, "firewall_was": enabled, "client": client,
            "calls": calls(name, new), "problems": []}
    lines = [f"Plan: firewall profile {clean(name, 64)}: {what}", "  every other rule stays as read"]
    if not enabled:
        lines.append("  the firewall is off: applying the profile turns it on with every rule and policy as listed by "
                     "nas firewall list")
    lines += [f"  call: {c['api']} {c['method']} v{c['version']} "
              + (json.dumps(c["params"]) if c["method"] != "set" else
                 '{"profile": <the profile as read with this change: --json shows it>, "profile_applying": false}')
              for c in data["calls"]]
    lines += ["  " + x for x in checks] + ["  then: read the profile back and sign in again over the same origin"]

    def rescue(e: NasError, sent: str) -> NasError:
        return type(e)(f"{sent}; then {e}. The firewall may now be on with the new profile: check with nas firewall "
                       f"list from an address it allows.\n{incident.RESCUE}")

    def send():
        # built again from a fresh read: the profile may have changed while the plan waited for a yes
        fw2, name2, prof2 = _firewall(s)
        new2, changed2 = build(name2, prof2)
        _lockout(s, args, prof2, new2, bool(fw2.get("enable_firewall")))
        data.update(profile=name2, rules=changed2, calls=calls(name2, new2), firewall_was=bool(fw2.get("enable_firewall")))
        try:
            incident.apply_firewall_profile(s, name2, new2)
        except NasError as e:
            raise rescue(e, f"sent: {PROFILE} set and {APPLY} start (or part of it)")

    def verify():
        try:
            fw2, _, prof2 = _firewall(s)
        except NasError as e:
            raise rescue(e, "the profile was applied")
        now = [r for r in ((prof2.get("global") or {}).get("rules") or []) if r.get("name") == (
            args.name if act == "allow" else args.target)]
        problems = data["problems"]
        if not fw2.get("enable_firewall"):
            problems.append("the firewall is off after applying the profile")
        if act == "allow" and not any(r.get("policy") == "allow" and r.get("source_ip") == src and str(
                r.get("ports") or "").replace(" ", "") == ports for r in now):
            problems.append(f"the rule {clean(args.name, 64)!r} is not in global as planned (nas firewall list)")
        if act == "remove" and now:
            problems.append(f"a rule named {clean(args.target, 64)!r} is still in global")
        err = incident.fresh_login_error(s)
        if err:
            problems.append(f"a fresh sign-in over the same origin failed: {err}\n{incident.RESCUE}")
        return ([f"firewall {'on' if fw2.get('enable_firewall') else 'off'}, profile {clean(name, 64)}: "
                 + ("rule added" if act == "allow" else "rule removed")] + problems, not problems)

    return _apply(args, f"Apply firewall profile {name}", lines, data, send, verify)


def firewall(s, args):
    if args.action == "list":
        if args.target or args.proto or args.source or args.name or args.dry_run or args.force_firewall:
            raise NasError("usage: nas firewall [list]; the options go with allow / remove")
        return firewall_list(s, args)
    return firewall_change(s, args)


# --- security ---------------------------------------------------------------------------------------------------

def _proxies(s) -> list:
    return list((need(PROXY, s.call(PROXY, "get")) or {}).get("proxylist") or [])


def _ab_line(a: dict) -> str:
    exp = a.get("expire_day")
    return (f"{'on' if a.get('enable') else 'off'}, {_t(a.get('attempts'))} failed sign-ins within "
            f"{_t(a.get('within_mins'))} min block the address"
            + (", blocks never expire" if exp in (0, "0") else f", blocks expire after {_t(exp)} day(s)"))


def _smart_line(m: dict) -> str:
    return (f"{'on' if m.get('enabled') else 'off'} (trusted clients: {_t(m.get('trust_try'))} failures in "
            f"{_t(m.get('trust_minute'))} min lock {_t(m.get('trust_lock'))} min; untrusted clients: "
            f"{_t(m.get('untrust_try'))} in {_t(m.get('untrust_minute'))} min lock {_t(m.get('untrust_lock'))} min)")


def security_show(s, args) -> tuple:
    data, errors = {"autoblock": None, "allow_list": None, "protection": None, "trusted_proxies": None}, []
    reads = (("autoblock", AB, "get", None, 1), ("allow_list", AB_RULES, "list", {"type": "allow", "offset": 0,
                                                                                 "limit": 1000}, 1),
             ("protection", SMART, "get", None, None), ("trusted_proxies", PROXY, "get", None, None))
    for key, api, method, params, version in reads:
        d, e = part(api, s.call(api, method, params, version=version))
        if e:
            errors.append(f"{api} {method}: {e}")
        elif key == "allow_list":
            data[key] = [x.get("ip") for x in (d or {}).get("ip_info") or [] if isinstance(x, dict)]
        elif key == "trusted_proxies":
            data[key] = list((d or {}).get("proxylist") or [])
        else:
            data[key] = d or {}
    data["errors"] = errors
    lines = [f"AutoBlock: {_ab_line(data['autoblock'])}" if data["autoblock"] is not None else "AutoBlock: unreadable",
             "  allow list (never blocked): " + (clean(", ".join(map(str, data["allow_list"])) or "empty", 600)
                                                 if data["allow_list"] is not None else "unreadable"),
             "Account protection: " + (_smart_line(data["protection"]) if data["protection"] is not None
                                       else "unreadable"),
             "Trusted proxies (DSM takes the client address from X-Forwarded-For for these): "
             + (clean(", ".join(map(str, data["trusted_proxies"])) or "none", 600)
                if data["trusted_proxies"] is not None else "unreadable")]
    return lines + errors, data, (1 if errors else 0)


def _setting(s, args, title: str, api: str, read, change, line, version=None, notes=()) -> tuple:
    """Plan / apply / read back one settings object: read() it, change(it) -> what to send (the object as read with
    the change). Sent from a fresh read (it may have changed while the plan waited for a yes)."""
    cur = read()
    new = change(cur)
    data = {"setting": title, "before": cur, "after": new, "call": incident.call(api, "set", version, new),
            "problems": []}
    if new == cur:
        data.update(applied=False, dry_run=bool(args.dry_run))
        return [f"{title}: {line(cur)}; nothing to change"], data, 0
    lines = ([f"Plan: {title}: {line(cur)}", f"  -> {line(new)}",
              f"  call: {api} set {f'v{version} ' if version else ''}{json.dumps(new, ensure_ascii=False)}"]
             + [f"  note: {n}" for n in notes] + ["  then: read it back"])

    def send():
        fresh = read()
        sent = change(fresh)
        data.update(before=fresh, after=sent, call=incident.call(api, "set", version, sent))
        if sent != fresh:
            need(api, s.call(api, "set", sent, version=version))

    def verify():
        got = read()
        want = {k: v for k, v in data["after"].items() if data["before"].get(k) != v}
        bad = [f"{k}: {got.get(k)!r}, asked {v!r}" for k, v in want.items() if k in got and got[k] != v]
        unread = [k for k in want if k not in got]
        data["read_back"], data["problems"] = got, bad
        return ([f"{title}: {line(got)}"] + bad + ([f"not in the read-back: {', '.join(unread)}"] if unread else []),
                not bad)

    return _apply(args, f"Change {title}", lines, data, send, verify)


def _int(v, flag: str, low: int) -> int:
    if v is None or v < low:
        raise NasError(f"{flag}: a whole number, at least {low}")
    return v


# private, shared, loopback and link-local ranges a reverse proxy normally sits in; anything else needs --force
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                             "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128", "fe80::/10")]


def _net(text: str, force: bool):
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as e:
        raise NasError(f"{clean(text, 80)!r}: an address or a network such as 172.16.0.0/16 ({e})")
    if not force and not any(net.version == p.version and net.subnet_of(p) for p in PRIVATE):
        raise NasError(f"{net} is not inside a private range: DSM would take the client address of every connection "
                       "from it out of X-Forwarded-For, which those clients choose themselves (override: --force); "
                       "nothing was sent")
    return net


def security_change(s, args) -> tuple:
    act, rest = args.action, list(args.rest or [])
    if act != "autoblock" and (args.attempts is not None or args.within is not None or args.expire_days is not None):
        raise NasError("--attempts, --within and --expire-days go with nas security autoblock")
    if act == "autoblock":
        if len(rest) > 1 or (rest and rest[0] not in ("on", "off")):
            raise NasError("usage: nas security autoblock [on|off] [--attempts N] [--within MIN] [--expire-days D]")
        want = {}
        if rest:
            want["enable"] = rest[0] == "on"
        if args.attempts is not None:
            want["attempts"] = _int(args.attempts, "--attempts", 1)
        if args.within is not None:
            want["within_mins"] = _int(args.within, "--within", 1)
        if args.expire_days is not None:
            want["expire_day"] = _int(args.expire_days, "--expire-days", 0)
            want["enable_expire"] = want["expire_day"] > 0  # as incident fix sends it
        return _setting(s, args, "AutoBlock", AB, lambda: need(AB, s.call(AB, "get", version=1)) or {},
                        lambda cur: dict(cur, **want), _ab_line, version=1)
    if act == "protection":
        if rest not in (["on"], ["off"]):
            raise NasError("usage: nas security protection on|off")
        return _setting(s, args, "account protection", SMART, lambda: need(SMART, s.call(SMART, "get")) or {},
                        lambda cur: dict(cur, enabled=rest[0] == "on"), _smart_line)
    if len(rest) != 2 or rest[0] not in ("add", "remove"):
        raise NasError("usage: nas security trusted-proxy add|remove ADDRESS|CIDR")
    verb = rest[0]
    net = _net(rest[1], args.force or verb == "remove")
    text = str(net.network_address) if "/" not in rest[1] else str(net)

    def same(x) -> bool:
        try:
            return ipaddress.ip_network(str(x), strict=False) == net
        except ValueError:
            return False

    def change(cur: dict) -> dict:
        lst = list(cur.get("proxylist") or [])
        if verb == "add":
            return {"proxylist": lst if any(same(x) for x in lst) else lst + [text]}
        return {"proxylist": [x for x in lst if not same(x)]}

    def read() -> dict:
        return {"proxylist": _proxies(s)}

    if verb == "remove" and not any(same(x) for x in read()["proxylist"]):
        raise NasError(f"{clean(rest[1], 64)} is not a trusted proxy (nas security); nothing was sent")
    return _setting(s, args, "trusted proxies", PROXY, read, change,
                    lambda d: clean(", ".join(map(str, d.get("proxylist") or [])) or "none", 600),
                    notes=["DSM takes the client address from X-Forwarded-For for connections from this range: "
                           "whoever connects from it chooses the address AutoBlock and the logs see"]
                    if verb == "add" else ())


def security(s, args):
    if args.action == "show":
        if args.rest or args.dry_run or args.attempts is not None or args.within is not None or \
                args.expire_days is not None:
            raise NasError("usage: nas security [show]; the options go with autoblock / protection / trusted-proxy")
        return security_show(s, args)
    return security_change(s, args)
