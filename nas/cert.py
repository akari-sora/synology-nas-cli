"""`cert`: DSM certificates (Control Panel > Security > Certificate). `cert list` reads; `cert import`, `cert assign`
and `cert delete` print their plan, apply it after a confirmation (--yes, NAS_YES=1 or y; --dry-run sends nothing)
and read every certificate back. Returns (lines, data[, exit]) like the commands in commands.py.

DSM 7 quirks (docs/DSM-API-NOTES.md#certificates): `SYNO.Core.Certificate import` makes the imported certificate the
default whatever `as_default` says, so the previous default is set back right after (`SYNO.Core.Certificate.CRT set`)
and read back; `SYNO.Core.Certificate.CRT delete` answers success and keeps a certificate that is the default.
The service of DSM's own web pages (`system` / `default`, "DSM Desktop Service") is moved, a certificate holding it
replaced, and the imported certificate left as the default only with --include-dsm / --make-default: `nas` pins the
certificate DSM presents (backends.check_pin), so a change there stops the next request with exit 7 until
`nas trust --reset`. Key files are checked here and read into the request body by the backend: their content is never
printed, logged or put in argv."""

from __future__ import annotations

import json
import os
import stat

from . import config
from .backends import NasError, describe_error, origin_key
from .commands import _t, need
from .errors import CertificateChanged
from .ioc import clean
from .mail import _apply

CRT = "SYNO.Core.Certificate.CRT"
IMPORT = "SYNO.Core.Certificate"
SERVICE = "SYNO.Core.Certificate.Service"
DSM = ("system", "default")  # "DSM Desktop Service": the certificate DSM's own web pages present
MAX_PEM = 1 << 20
ACTIONS = ("list", "import", "assign", "delete")
# option -> the actions it goes with
OPTIONS = {"key": ("import",), "cert": ("import",), "chain": ("import",), "desc": ("import",),
           "replace": ("import",), "assign": ("import",), "make_default": ("import",),
           "subscriber": ("assign",), "service": ("assign",), "include_dsm": ("import", "assign"),
           "dry_run": ("import", "assign", "delete")}
UI = "Control Panel > Security > Certificate"


def _certs(s) -> list:
    d = need(CRT, s.call(CRT, "list", version=1)) or {}
    return [c for c in d.get("certificates") or [] if isinstance(c, dict)]


def _key(x: dict) -> str:
    return f"{x.get('subscriber')}:{x.get('service')}"


def _is_dsm(x: dict) -> bool:
    return (x.get("subscriber"), x.get("service")) == DSM


def _placed(certs: list) -> list:
    """(service as listed, id of the certificate it is on) for every service of every certificate."""
    return [(x, str(c.get("id"))) for c in certs for x in c.get("services") or [] if isinstance(x, dict)]


def _where(certs: list) -> dict:
    out = {}
    for x, cid in _placed(certs):
        out.setdefault(_key(x), set()).add(cid)
    return out


def _default(certs: list):
    return next((str(c.get("id")) for c in certs if c.get("is_default")), None)


def _text(v: str) -> str:
    """A string parameter that stays a string when DSM JSON-decodes it (a description "2027" would be a number)."""
    try:
        json.loads(v)
    except ValueError:
        return v
    return json.dumps(v)


def _row(c: dict) -> dict:
    subj, iss = c.get("subject") or {}, c.get("issuer") or {}
    sans = subj.get("sub_alt_name") or []
    return {"id": str(c.get("id")), "description": c.get("desc") or "", "default": bool(c.get("is_default")),
            "common_name": subj.get("common_name"), "sans": sans if isinstance(sans, list) else [sans],
            "issuer": iss.get("common_name"), "valid_from": c.get("valid_from"), "valid_until": c.get("valid_till"),
            "services": [{"display_name": x.get("display_name"), "subscriber": x.get("subscriber"),
                          "service": x.get("service"), "dsm": _is_dsm(x)} for x, _ in _placed([c])]}


def _name(c: dict) -> str:
    what = c.get("desc") or (c.get("subject") or {}).get("common_name")
    return (f"{clean(c.get('id'), 40)} ({clean(_t(what), 80)}, valid until {clean(_t(c.get('valid_till')), 40)}"
            + (", the default" if c.get("is_default") else "") + ")")


def _svc(x: dict) -> str:
    return f"{clean(_t(x.get('display_name')), 80)} ({clean(_key(x), 120)})"


def _unknown(cid: str, certs: list) -> str:
    return (f"no certificate {clean(cid, 40)!r} (have: " + (", ".join(_name(c) for c in certs) or "none")
            + "); nothing was sent")


def _move(x: dict, old: str, new) -> dict:
    return {"display_name": x.get("display_name"), "subscriber": x.get("subscriber"), "service": x.get("service"),
            "from": old, "to": new}


def _pick(certs: list, subscribers: list, services: list, include_dsm: bool, tail: str = "") -> list:
    """(service as listed, certificate it is on) for every service of each subscriber and each SUBSCRIBER:SERVICE.
    An unknown name, or the DSM web pages' service without include_dsm, stops it."""
    placed = _placed(certs)
    have = sorted({str(x.get("subscriber")) for x, _ in placed})
    picked = []
    for sub in subscribers:
        hit = [p for p in placed if p[0].get("subscriber") == sub]
        if not hit:
            raise NasError(f"no service of subscriber {clean(sub, 80)!r} (subscribers: "
                           f"{clean(', '.join(have) or 'none', 400)}){tail}")
        picked += hit
    for ref in services:
        sub, _, svc = ref.partition(":")
        hit = [p for p in placed if p[0].get("subscriber") == sub and p[0].get("service") == svc]
        if not hit:
            raise NasError(f"no service {clean(ref, 120)!r}: --service takes SUBSCRIBER:SERVICE as nas cert list "
                           f"shows them{tail}")
        picked += hit
    out = []
    for x, cid in picked:
        if not any(_key(x) == _key(y) and cid == c for y, c in out):
            out.append((x, cid))
    if any(_is_dsm(x) for x, _ in out) and not include_dsm:
        raise NasError("the DSM Desktop Service (system:default) is the certificate DSM's own web pages present, "
                       "which nas pins; add --include-dsm to move it too, or name the other services with --service "
                       f"SUBSCRIBER:SERVICE{tail}")
    return out


def _diff(before: list, now: list, moved: list, target: str, renamed: dict | None = None) -> list:
    """Services that are not where they should be: the moved ones on `target`, every other one where it was (on the
    certificate's new id when DSM `renamed` it)."""
    want = {k: {(renamed or {}).get(c, c) for c in v} for k, v in _where(before).items()}
    for x, old in moved:
        want.setdefault(_key(x), set()).discard(old)
        want[_key(x)].add(target)
    have = _where(now)
    names = {_key(x): x for x, _ in _placed(before) + _placed(now)}
    out = []
    for k in sorted(set(want) | set(have)):
        w, h = want.get(k, set()), have.get(k, set())
        if w != h:
            out.append(f"{_svc(names[k])} is on {clean(', '.join(sorted(h)) or 'no certificate', 200)}, expected "
                       f"{clean(', '.join(sorted(w)) or 'none', 200)}"
                       + (f" (the DSM web pages: nas cert assign {clean(', '.join(sorted(w)), 40)} --service "
                          "system:default --include-dsm moves it back)" if _is_dsm(names[k]) and len(w) == 1 else ""))
    return out


def _pin_note(s) -> str:
    """What a new certificate on DSM's web pages does to `nas` (backends.make_opener / check_pin, cli.trust_cmd)."""
    tls = config.get().get("tls") or {}
    if tls.get("verify"):
        return ("tls.verify is on: nas checks the certificate DSM presents against this computer's CAs and the host "
                "name in origins; one that fails the check stops every nas command until it is fixed")
    pins = config.path(tls.get("known_certs_file") or "")
    if not pins:
        return "tls.known_certs_file is empty: nas neither pins nor checks the certificate DSM presents"
    origin = getattr(getattr(s, "backend", None), "origin", None)
    key = origin_key(origin) if origin else "ORIGIN"
    return (f"nas pins the certificate DSM presents on first use (its SHA-256 per origin, in {pins}). Once DSM "
            f"presents another one, every nas request stops with exit 7 (\"the TLS certificate of {key} changed\"); "
            f"check that DSM presents the certificate you meant (its fingerprint, e.g. in a browser), then run "
            f"nas trust --reset {key}, and the same for each other origin in the config (nas trust lists them): the "
            "next connection trusts the certificate DSM presents and pins it")


def _pem(path: str, flag: str, private: bool) -> str:
    """The absolute path of a PEM file, checked here; the backend reads it into the request body. Its content is
    never printed: errors name the file and what is wrong only."""
    p = os.path.abspath(os.path.expanduser(path))
    try:
        st = os.stat(p)
        if not stat.S_ISREG(st.st_mode):
            raise NasError(f"{flag} {clean(p, 300)}: not a regular file")
        if st.st_size > MAX_PEM:
            raise NasError(f"{flag} {clean(p, 300)}: {st.st_size} bytes, more than a PEM file holds ({MAX_PEM})")
        with open(p, "rb") as f:
            text = f.read(MAX_PEM + 1)
    except OSError as e:
        raise NasError(f"{flag} {clean(p, 300)}: {e.strerror or type(e).__name__}")
    has_key = b"PRIVATE KEY-----" in text
    has_cert = b"-----BEGIN CERTIFICATE-----" in text
    encrypted = b"ENCRYPTED PRIVATE KEY-----" in text or b"Proc-Type: 4,ENCRYPTED" in text
    del text
    if private and not has_key:
        raise NasError(f"--key {clean(p, 300)}: no PEM private key (-----BEGIN ... PRIVATE KEY-----)")
    if private and encrypted:
        raise NasError(f"--key {clean(p, 300)}: the private key is encrypted; DSM imports a key without a passphrase")
    if not private and has_key:
        raise NasError(f"{flag} {clean(p, 300)}: holds a private key; the key goes with --key, {flag} takes "
                       "certificates only")
    if not private and not has_cert:
        raise NasError(f"{flag} {clean(p, 300)}: no PEM certificate (-----BEGIN CERTIFICATE-----)")
    return p


def _changed(done: list, e: CertificateChanged, read: str) -> CertificateChanged:
    return CertificateChanged(f"sent: {'; '.join(done)}. DSM now presents another certificate, so {read}: {e}")


# --- list -------------------------------------------------------------------------------------------------------

def cert_list(s, args) -> tuple:
    rows = [_row(c) for c in _certs(s)]
    lines = []
    for r in rows:
        lines.append(f"{clean(r['id'], 40)}{'  [default]' if r['default'] else ''}  {clean(r['description'] or '-', 120)}")
        lines.append(f"  {clean(_t(r['common_name']), 120)}; SANs: {clean(', '.join(map(str, r['sans'])) or '-', 400)}")
        lines.append(f"  issuer {clean(_t(r['issuer']), 120)}; valid {clean(_t(r['valid_from']), 40)} to "
                     f"{clean(_t(r['valid_until']), 40)}")
        svcs = [_svc(x) + (" [DSM web pages]" if x["dsm"] else "") for x in r["services"]]
        lines.append("  services: " + (", ".join(svcs) or "none"))
    return lines or ["no certificates"], {"certificates": rows}


# --- import -----------------------------------------------------------------------------------------------------

def cert_import(s, args) -> tuple:
    if not args.key or not args.cert:
        raise NasError("usage: nas cert import --key FILE --cert FILE [--chain FILE] [--desc TEXT] [--replace ID] "
                       "[--assign SUBSCRIBER]...")
    files = {"key": _pem(args.key, "--key", True), "cert": _pem(args.cert, "--cert", False),
             "chain": _pem(args.chain, "--chain", False) if args.chain else None}
    if args.desc is not None and (len(args.desc) > 255 or not all(ch.isprintable() for ch in args.desc)):
        raise NasError("--desc: printable text, at most 255 characters")
    if s.backend_name != "password":
        raise NasError(f"nas cert import uploads files: use --backend password (not {s.backend_name}); nothing was sent")
    before = _certs(s)
    by_id = {str(c.get("id")): c for c in before}
    old = next((c for c in before if c.get("is_default")), None)
    replace = by_id.get(args.replace) if args.replace else None
    if args.replace and replace is None:
        raise NasError(_unknown(args.replace, before))
    if replace is not None and any(_is_dsm(x) for x, _ in _placed([replace])) and not args.include_dsm:
        raise NasError(f"{clean(args.replace, 40)} holds the DSM Desktop Service (system:default): replacing it "
                       "changes the certificate DSM's own web pages present, which nas pins; add --include-dsm to "
                       "replace it anyway; nothing was sent")
    picks = _pick(before, args.assign or [], [], args.include_dsm, "; nothing was sent")
    moves = [(x, cid) for x, cid in picks if cid != args.replace]
    desc = args.desc if args.desc is not None else ((replace.get("desc") or "") if replace else "")
    fields = {"id": args.replace or "", "desc": desc, "as_default": "true" if args.make_default else "false"}
    parts = [("key", "key.pem", files["key"]), ("cert", "cert.pem", files["cert"])]
    if files["chain"]:
        parts.append(("inter_cert", "chain.pem", files["chain"]))
    warnings = [_pin_note(s)] if args.include_dsm or args.make_default else []
    data = {"action": "import", "id": args.replace or None, "replace": args.replace or None, "description": desc,
            "files": files, "make_default": bool(args.make_default), "include_dsm": bool(args.include_dsm),
            "call": {"api": IMPORT, "method": "import", "version": 1, "params": fields,
                     "files": [n for n, _, _ in parts]},
            "default_before": _default(before), "default_after": None,
            "moves": [_move(x, cid, args.replace or None) for x, cid in moves], "warnings": warnings,
            "problems": []}
    lines = ["Plan: " + (f"replace certificate {_name(replace)} in place (its services stay on it)" if replace
                         else "import a new certificate"),
             f"  private key: {clean(files['key'], 300)} (goes to DSM only, not printed)",
             f"  certificate: {clean(files['cert'], 300)}",
             f"  chain: {clean(files['chain'] or 'none', 300)}",
             f"  description: {clean(desc, 255) or '-'}",
             f"  call: {IMPORT} import v1 {json.dumps(fields, ensure_ascii=False)} + files "
             + ", ".join(n for n, _, _ in parts)]
    if args.make_default:
        lines.append("  then: the imported certificate stays the default (--make-default)")
    elif old is not None:
        lines.append(f"  then: DSM makes the imported certificate the default; nas sets the default back to "
                     f"{_name(old)} with {CRT} set v1")
    lines += [f"  then: move {_svc(x)} from {clean(cid, 40)} to the imported certificate" for x, cid in moves]
    lines += [f"  {_svc(x)} is on it already" for x, cid in picks if (x, cid) not in moves]
    lines.append("  then: read every certificate back; services not moved stay where they were")
    lines += [f"  note: {w}" for w in warnings]
    answer = {}

    def send():
        try:
            r = s.upload_files(IMPORT, "import", 1, fields, parts)
        except CertificateChanged:
            raise  # the pin is checked when the connection opens: nothing was sent
        except NasError as e:
            raise type(e)(f"{IMPORT} import: no answer ({e}); it may have been applied: check with nas cert list "
                          "before repeating it" + (f" (DSM may have made it the default; the default was "
                                                   f"{clean(old.get('id'), 40)})" if old else ""))
        if not r.get("ok"):
            raise NasError(f"{IMPORT} import failed: {describe_error(IMPORT, r)}; nothing else was sent")
        answer.update(r.get("data") or {})

    def verify():
        done = ["the import"]
        try:
            return _after_import(s, args, data, before, old, answer, done)
        except CertificateChanged as e:
            raise _changed(done, e, "nothing more was sent and the result was not read")
        except NasError as e:  # same class (exit code), with what DSM was left with
            back = any("default set back to" in x for x in done)
            state = ("" if old is None or args.make_default else
                     f"; DSM makes an imported certificate the default: the default was {clean(old.get('id'), 40)}"
                     + ("; setting it back was sent" if back else " and may still be the imported one"))
            raise type(e)(f"sent: {'; '.join(done)}; then {e}{state}. Check with nas cert list (or {UI}) before "
                          "repeating anything")

    return _apply(args, "Import the certificate", lines, data, send, verify)


def _after_import(s, args, data: dict, before: list, old, answer: dict, done: list) -> tuple:
    problems, out = data["problems"], []
    old_id = str(old.get("id")) if old else None
    now = _certs(s)

    def set_default(certs: list, want: str, what: str):
        """CRT set as_default for `want`, then the list read back; None (with a problem) when it is not the default."""
        c = next((x for x in certs if str(x.get("id")) == want), {})
        r = s.call(CRT, "set", {"id": _text(want), "desc": _text(c.get("desc") or ""), "as_default": True}, version=1)
        if r.get("ok"):
            done.append(f"{CRT} set (default {what} {want})")
        got = _certs(s)
        if _default(got) != want:
            problems.append(f"the default certificate is {clean(_t(_default(got)), 40)}, not {clean(want, 40)}: "
                            f"{CRT} set answered " + (describe_error(CRT, r) if not r.get("ok") else "success")
                            + f"; set it in {UI} (Edit > Set as default certificate); no service moved")
            data["default_after"] = _default(got)
            return None
        return got

    # the previous default first: it does not need the imported certificate's id
    if old_id and not args.make_default:
        if _default(now) != old_id:
            now = set_default(now, old_id, "set back to")
            if now is None:
                return problems[:], False
            out.append(f"default: {clean(old_id, 40)} (DSM had made the imported certificate the default; set back)")
        else:
            out.append(f"default: {clean(old_id, 40)} (unchanged)")
    ids = {str(c.get("id")) for c in now}
    fresh = sorted(ids - {str(c.get("id")) for c in before})
    new = args.replace if args.replace in ids else None
    if new is None and str(answer.get("id")) in ids:
        new = str(answer["id"])
    if new is None and len(fresh) == 1:
        new = fresh[0]
    if new is None:
        problems.append("DSM answered success, but the imported certificate is not in the list; no service moved "
                        f"(check with nas cert list and {UI})")
        data["default_after"] = _default(now)
        return out + problems, False
    data["id"] = new
    renamed = {args.replace: new} if args.replace and new != args.replace else {}
    if renamed:
        out.append(f"DSM gave the replaced certificate a new id: {clean(new, 40)} (was {clean(args.replace, 40)})")
    want = new if args.make_default else old_id
    if args.make_default:
        if _default(now) != new:
            now = set_default(now, new, "set to")
            if now is None:
                return out + problems, False
        out.append(f"default: {clean(new, 40)} (--make-default)")
    moved = []
    if args.assign:
        try:
            moved = [(x, cid) for x, cid in _pick(now, args.assign, [], args.include_dsm) if cid != new]
        except NasError as e:
            problems.append(f"services not moved: {e}")
        if moved:
            settings = [{"service": x, "old_id": cid, "id": new} for x, cid in moved]
            r = s.call(SERVICE, "set", {"settings": json.dumps(settings)}, version=1)
            if not r.get("ok"):
                problems.append(f"{SERVICE} set: {describe_error(SERVICE, r)}: services not moved")
                moved = []
            else:
                done.append(f"{len(moved)} service(s) moved to {new}")
                now = _certs(s)
        data["moves"] = [_move(x, cid, new) for x, cid in moved]
        out += [f"moved {_svc(x)} from {clean(cid, 40)} to {clean(new, 40)}" for x, cid in moved]
    problems += _diff(before, now, moved, new, renamed)
    data["default_after"] = _default(now)
    if data["default_after"] != want and want and not problems:
        problems.append(f"the default certificate is {clean(_t(data['default_after']), 40)}, not {clean(want, 40)}")
    got = next(c for c in now if str(c.get("id")) == new)
    data["read_back"] = _row(got)
    r = data["read_back"]
    out.insert(0, f"{'replaced' if args.replace else 'imported'} {_name(got)}: {clean(_t(r['common_name']), 120)}; "
                  f"SANs: {clean(', '.join(map(str, r['sans'])) or '-', 400)}; issuer {clean(_t(r['issuer']), 120)}")
    out.append("services: " + (", ".join(_svc(x) for x, _ in _placed([got])) or "none"))
    return out + problems, not problems


# --- assign -----------------------------------------------------------------------------------------------------

def cert_assign(s, args) -> tuple:
    if not args.id or not (args.subscriber or args.service):
        raise NasError("usage: nas cert assign ID --subscriber NAME... | --service SUBSCRIBER:SERVICE... "
                       "[--include-dsm]")
    before = _certs(s)
    by_id = {str(c.get("id")): c for c in before}
    if args.id not in by_id:
        raise NasError(_unknown(args.id, before))
    picks = _pick(before, args.subscriber or [], args.service or [], args.include_dsm, "; nothing was sent")
    moves = [(x, cid) for x, cid in picks if cid != args.id]
    warnings = [_pin_note(s)] if args.include_dsm else []

    def settings(mv):
        return [{"service": x, "old_id": cid, "id": args.id} for x, cid in mv]

    data = {"action": "assign", "id": args.id, "include_dsm": bool(args.include_dsm),
            "moves": [_move(x, cid, args.id) for x, cid in moves],
            "call": {"api": SERVICE, "method": "set", "version": 1, "params": {"settings": settings(moves)}},
            "warnings": warnings, "problems": []}
    if not moves:
        data.update(applied=False, dry_run=bool(args.dry_run))
        return [f"nothing to move: every service asked for is on {_name(by_id[args.id])} already"], data, 0
    lines = ([f"Plan: move {len(moves)} service(s) to {_name(by_id[args.id])}"]
             + [f"  {_svc(x)}: {clean(cid, 40)} -> {clean(args.id, 40)}" for x, cid in moves]
             + ["  call: " + json.dumps(data["call"], ensure_ascii=False) + " (settings sent JSON-encoded)",
                "  then: read every certificate back"] + [f"  note: {w}" for w in warnings])
    state = {"before": before, "moves": moves}

    def send():
        now = _certs(s)  # a fresh list: the services may have moved while the plan waited for a yes
        if args.id not in {str(c.get("id")) for c in now}:
            raise NasError(f"{clean(args.id, 40)} is no longer listed; nothing was sent")
        mv = [(x, cid) for x, cid in _pick(now, args.subscriber or [], args.service or [], args.include_dsm,
                                           "; nothing was sent") if cid != args.id]
        state.update(before=now, moves=mv)
        data["moves"], data["call"]["params"]["settings"] = [_move(x, cid, args.id) for x, cid in mv], settings(mv)
        if not mv:
            return
        try:
            r = s.call(SERVICE, "set", {"settings": json.dumps(settings(mv))}, version=1)
        except CertificateChanged:
            raise
        except NasError as e:
            raise type(e)(f"{SERVICE} set: no answer ({e}); it may have been applied: check with nas cert list "
                          "before repeating it")
        if not r.get("ok"):
            raise NasError(f"{SERVICE} set failed: {describe_error(SERVICE, r)}; nothing was moved")

    def verify():
        done = [f"{SERVICE} set ({len(state['moves'])} service(s) to {args.id})"]
        try:
            now = _certs(s)
        except CertificateChanged as e:
            raise _changed(done, e, "the result was not read")
        problems = _diff(state["before"], now, state["moves"], args.id)
        data["problems"] = problems
        return ([f"moved {_svc(x)} from {clean(cid, 40)} to {clean(args.id, 40)}" for x, cid in state["moves"]]
                or ["nothing to move any more: every service asked for was on it already"]) + problems, not problems

    return _apply(args, f"Move {len(moves)} service(s) to {args.id}", lines, data, send, verify)


# --- delete -----------------------------------------------------------------------------------------------------

def _deletable(c: dict, tail: str) -> None:
    if c.get("is_default"):
        raise NasError(f"{_name(c)} is the default certificate: DSM keeps a default certificate it is asked to "
                       f"delete; make another one the default first ({UI}){tail}")
    used = [x for x, _ in _placed([c])]
    if used:
        raise NasError(f"{_name(c)} is used by {', '.join(_svc(x) for x in used)}: move them first (nas cert assign "
                       f"OTHER_ID --service SUBSCRIBER:SERVICE){tail}")


def cert_delete(s, args) -> tuple:
    if not args.id:
        raise NasError("usage: nas cert delete ID")
    before = _certs(s)
    c = next((x for x in before if str(x.get("id")) == args.id), None)
    if c is None:
        raise NasError(_unknown(args.id, before))
    _deletable(c, "; nothing was sent")
    params = {"ids": json.dumps([args.id])}
    data = {"action": "delete", "id": args.id, "description": c.get("desc") or "",
            "call": {"api": CRT, "method": "delete", "version": 1, "params": params}, "still_listed": None,
            "warnings": [], "problems": []}
    lines = [f"Plan: delete certificate {_name(c)}", f"  call: {CRT} delete v1 {json.dumps(params)}",
             "  then: read the list back (DSM answers success for a default certificate and keeps it)"]

    def send():
        now = next((x for x in _certs(s) if str(x.get("id")) == args.id), None)
        if now is None:
            raise NasError(f"{clean(args.id, 40)} is no longer listed; nothing was sent")
        _deletable(now, " (changed since the plan); nothing was sent")
        need(CRT, s.call(CRT, "delete", params, version=1))

    def verify():
        left = next((x for x in _certs(s) if str(x.get("id")) == args.id), None)
        data["still_listed"] = left is not None
        if left is None:
            return [f"deleted {clean(args.id, 40)}"], True
        data["problems"].append(f"DSM answered success but still lists {_name(left)}"
                                + (": DSM keeps a default certificate it is asked to delete" if left.get("is_default")
                                   else ""))
        return data["problems"][:], False

    return _apply(args, f"Delete certificate {args.id}", lines, data, send, verify)


def cert(s, args):
    for opt, actions in OPTIONS.items():
        if getattr(args, opt, None) and args.action not in actions:
            raise NasError(f"--{opt.replace('_', '-')} goes with nas cert {' / '.join(actions)}")
    if args.id and args.action in ("list", "import"):
        raise NasError(f"nas cert {args.action} takes no ID" + (" (--replace ID replaces a certificate)"
                                                                 if args.action == "import" else ""))
    return {"list": cert_list, "import": cert_import, "assign": cert_assign, "delete": cert_delete}[args.action](s, args)
