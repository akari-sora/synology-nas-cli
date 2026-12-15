"""Offline checks of `nas cert` against fakenas.CertSession, which reproduces both DSM quirks (import makes the imported
certificate the default; CRT delete keeps a default certificate): list, import as new and in place, the previous
default set back and read back, --assign, assign, the DSM web pages held back without --include-dsm, delete refused
for the default or a used certificate, a default kept by DSM detected, dry runs that send nothing, the key file's
content in no output (lines, --json, errors, MCP), and PasswordBackend.upload_files on the wire against a local HTTP
server."""
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import _env

from nas import cert, cli, mcp
from nas.errors import CertificateChanged, NasError, set_no_input
from fakenas import CertSession, err

KNOWN = os.path.join(_env.TMP, "known_certs.json")
_env.use_config({"tls": {"verify": False, "known_certs_file": KNOWN}})
set_no_input(True)
D = tempfile.mkdtemp(dir=_env.TMP)
MARK = "NASCLITESTKEYMATERIAL0123456789"  # in the key file only: it must never show up in any output


def pem(name, kind, body):
    path = os.path.join(D, name)
    with open(path, "w") as f:
        f.write(f"-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n")
    return path


KEY = pem("key.pem", "PRIVATE KEY", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + MARK)
CRT = pem("cert.pem", "CERTIFICATE", "MIIFazCCA1OgAwIBAgIUcertbody")
CHAIN = pem("chain.pem", "CERTIFICATE", "MIIFazCCA1OgAwIBAgIUchainbody")
WRITES = {("SYNO.Core.Certificate.CRT", "set"), ("SYNO.Core.Certificate.CRT", "delete"),
          ("SYNO.Core.Certificate.Service", "set")}


def run(s, *argv):
    """(lines, data, rc, stderr) of nas cert ARGV."""
    err_out = io.StringIO()
    with contextlib.redirect_stderr(err_out):
        r = cert.cert(s, cli.parse_args(["cert", *argv]))
    return r[0], r[1], (r[2] if len(r) > 2 else 0), err_out.getvalue()


def raises(exc, fn, *a, want=""):
    try:
        fn(*a)
    except exc as e:
        assert want in str(e), (want, str(e))
        assert MARK not in str(e), "key content in an error"
        return e
    raise AssertionError(f"{fn.__name__}{a} did not raise {exc.__name__}")


def writes(s):
    return [x for x in s.sent if (x[0], x[1]) in WRITES] + s.uploads


def where(s):
    return {f"{x['subscriber']}:{x['service']}": c["id"] for c in s.certs for x in c["services"]}


def no_key(*outs):
    for o in outs:
        text = o if isinstance(o, str) else json.dumps(o, default=str)
        assert MARK not in text, "key content in the output"


# 1. list: every certificate, its default flag, SANs, issuer, validity, services with the DSM web pages marked
s = CertSession()
lines, data, rc, _ = run(s)
assert rc == 0 and [r["id"] for r in data["certificates"]] == ["Ab12Cd", "Ef34Gh", "Ij56Kl"], data
r0 = data["certificates"][0]
assert r0["default"] and r0["common_name"] == "nas.example.com" and r0["sans"] == ["nas.example.com",
                                                                                   "www.nas.example.com"], r0
assert r0["issuer"] == "Example CA R1" and r0["valid_until"] == "Mar 15 23:59:59 2027 GMT", r0
assert r0["services"][0] == {"display_name": "DSM Desktop Service", "subscriber": "system", "service": "default",
                             "dsm": True}, r0["services"]
text = "\n".join(lines)
assert "Ab12Cd  [default]  nas.example.com" in text and "DSM Desktop Service (system:default) [DSM web pages]" in text
assert "services: none" in text and not writes(s)
assert run(s, "list")[1] == data

# 2. import as a new certificate: dry run sends nothing; not confirmed exits 3; --yes imports, DSM makes it the
# default (quirk 1) and nas sets the previous default back, then reads every certificate back
s = CertSession()
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--chain", CHAIN, "--desc", "mail 2027",
                         "--dry-run")
assert rc == 0 and data["dry_run"] and not data["applied"] and not writes(s), (rc, data, writes(s))
assert data["call"]["params"] == {"id": "", "desc": "mail 2027", "as_default": "false"} and data["call"]["files"] == [
    "key", "cert", "inter_cert"], data["call"]
assert "nas sets the default back to Ab12Cd" in "\n".join(lines) and data["default_before"] == "Ab12Cd"
no_key(lines, data)
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--desc", "mail 2027")
assert rc == 3 and not data["applied"] and "Not applied: add --yes" in lines[-1] and not writes(s), (rc, lines)
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--chain", CHAIN, "--desc", "mail 2027", "--yes")
assert rc == 0 and data["applied"] and data["id"] == "New001", (rc, lines, data)
assert data["default_before"] == data["default_after"] == "Ab12Cd" and s.by_id("Ab12Cd")["is_default"], data
assert s.by_id("New001")["desc"] == "mail 2027" and not s.by_id("New001")["is_default"]
api, method, version, fields, parts = s.uploads[-1]
assert (api, method, version, fields) == ("SYNO.Core.Certificate", "import", 1,
                                          {"id": "", "desc": "mail 2027", "as_default": "false"}), s.uploads[-1]
import hashlib  # noqa: E402
assert parts == [("key", "key.pem", hashlib.sha256(open(KEY, "rb").read()).hexdigest()),
                 ("cert", "cert.pem", hashlib.sha256(open(CRT, "rb").read()).hexdigest()),
                 ("inter_cert", "chain.pem", hashlib.sha256(open(CHAIN, "rb").read()).hexdigest())], parts
restore = [x for x in s.sent if x[:2] == ("SYNO.Core.Certificate.CRT", "set")]
assert restore == [("SYNO.Core.Certificate.CRT", "set", 1, {"id": "Ab12Cd", "desc": "nas.example.com",
                                                             "as_default": True})], restore
assert "default: Ab12Cd (DSM had made the imported certificate the default; set back)" in lines, lines
assert any(x.startswith("imported New001 (mail 2027") for x in lines) and data["read_back"]["common_name"] == "mail.example.com"
assert data["problems"] == [] and where(s)["system:default"] == "Ab12Cd"
assert not [x for x in s.sent if x[0] == "SYNO.Core.Certificate"], "SYNO.Core.Certificate set|delete are not used"
no_key(lines, data)
# without the id in the import answer, the new certificate is the one that was not listed before
s.answer_id = False
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--yes")
assert rc == 0 and data["id"] == "New002" and data["description"] == "", data

# 3. replace in place, keeping its services; --assign moves a package's services; the description stays
s = CertSession()
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--chain", CHAIN, "--replace", "Ef34Gh",
                         "--assign", "MailPlus-Server", "--yes")
assert rc == 0 and data["id"] == "Ef34Gh" and data["moves"] == [], (lines, data)
assert s.uploads[-1][3] == {"id": "Ef34Gh", "desc": "mail.example.com (old)", "as_default": "false"}
assert where(s) == {"system:default": "Ab12Cd", "system:ftpd": "Ab12Cd", "MailPlus-Server:postfix": "Ef34Gh",
                    "MailPlus-Server:dovecot": "Ef34Gh"} and s.by_id("Ab12Cd")["is_default"], where(s)
assert "MailPlus Server SMTP (MailPlus-Server:postfix) is on it already" in "\n".join(
    run(s, "import", "--key", KEY, "--cert", CRT, "--replace", "Ef34Gh", "--assign", "MailPlus-Server",
        "--dry-run")[0])
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--assign", "MailPlus-Server", "--yes")
moved = [x for x in s.sent if x[:2] == ("SYNO.Core.Certificate.Service", "set")]
settings = json.loads(moved[-1][3]["settings"])
assert rc == 0 and [(x["service"]["service"], x["old_id"], x["id"]) for x in settings] == [
    ("postfix", "Ef34Gh", "New001"), ("dovecot", "Ef34Gh", "New001")], (lines, settings)
assert settings[0]["service"] == s.certs[-1]["services"][0], "the service object goes back as listed"
assert where(s)["MailPlus-Server:postfix"] == where(s)["MailPlus-Server:dovecot"] == "New001"
assert where(s)["system:default"] == "Ab12Cd" and s.by_id("Ab12Cd")["is_default"]
assert [m["to"] for m in data["moves"]] == ["New001", "New001"] and data["problems"] == [], data

# 4. the DSM web pages: --assign system, --replace of their certificate and assign --service system:default are held
# back until --include-dsm, which also prints what the pin does; --make-default keeps the new default
s = CertSession()
raises(NasError, run, s, "import", "--key", KEY, "--cert", CRT, "--assign", "system", want="add --include-dsm")
raises(NasError, run, s, "import", "--key", KEY, "--cert", CRT, "--replace", "Ab12Cd", want="add --include-dsm")
raises(NasError, run, s, "assign", "Ij56Kl", "--service", "system:default", want="add --include-dsm")
raises(NasError, run, s, "assign", "Ij56Kl", "--subscriber", "system", want="nothing was sent")
assert not writes(s)
lines, data, rc, _ = run(s, "assign", "Ij56Kl", "--service", "system:default", "--include-dsm", "--dry-run")
note = data["warnings"][0]
assert rc == 0 and "nas trust --reset https://192.0.2.10:5001" in note and KNOWN in note and "exit 7" in note, note
assert "note: nas pins the certificate" in "\n".join(lines) and not writes(s)
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--make-default", "--yes")
assert rc == 0 and data["default_after"] == "New001" and s.by_id("New001")["is_default"], (lines, data)
assert s.uploads[-1][3]["as_default"] == "true" and data["warnings"] and not [
    x for x in s.sent if x[:2] == ("SYNO.Core.Certificate.CRT", "set")], s.sent
_env.use_config({"tls": {"verify": True}})
assert "tls.verify is on" in run(s, "assign", "Ij56Kl", "--service", "system:default", "--include-dsm",
                                 "--dry-run")[1]["warnings"][0]
_env.use_config({"tls": {"verify": False, "known_certs_file": KNOWN}})

# 5. assign: the plan, a fresh read before sending, the read-back; nothing to move; unknown names
s = CertSession()
lines, data, rc, _ = run(s, "assign", "Ij56Kl", "--subscriber", "MailPlus-Server", "--service", "system:ftpd")
assert rc == 3 and not writes(s) and len(data["moves"]) == 3, (rc, data)
assert "  MailPlus Server SMTP (MailPlus-Server:postfix): Ef34Gh -> Ij56Kl" in lines, lines
lines, data, rc, _ = run(s, "assign", "Ij56Kl", "--subscriber", "MailPlus-Server", "--service", "system:ftpd",
                         "--yes")
assert rc == 0 and data["applied"] and where(s) == {"system:default": "Ab12Cd", "system:ftpd": "Ij56Kl",
                                                    "MailPlus-Server:postfix": "Ij56Kl",
                                                    "MailPlus-Server:dovecot": "Ij56Kl"}, (lines, where(s))
lines, data, rc, _ = run(s, "assign", "Ij56Kl", "--subscriber", "MailPlus-Server", "--yes")
assert rc == 0 and not data["applied"] and lines[0].startswith("nothing to move") and len(
    [x for x in s.sent if x[:2] == ("SYNO.Core.Certificate.Service", "set")]) == 1, lines
raises(NasError, run, s, "assign", "Ij56Kl", "--subscriber", "Nope", want="subscribers: MailPlus-Server, system")
raises(NasError, run, s, "assign", "Zz99", "--subscriber", "MailPlus-Server", want="no certificate 'Zz99'")
raises(NasError, run, s, "assign", "Ij56Kl", "--service", "postfix", want="SUBSCRIBER:SERVICE")
raises(NasError, run, s, "assign", "Ij56Kl", want="usage: nas cert assign")
# DSM answers success but a service did not move: the read-back says so, exit 1
s = CertSession()
real = s.call


def lazy(api, method, params=None, version=None, timeout=None):
    if (api, method) == ("SYNO.Core.Certificate.Service", "set"):
        s.sent.append((api, method, version, params))
        return {"ok": True, "data": {}}
    return real(api, method, params, version, timeout)


s.call = lazy
lines, data, rc, _ = run(s, "assign", "Ij56Kl", "--subscriber", "MailPlus-Server", "--yes")
assert rc == 1 and data["applied"] and any("is on Ef34Gh, expected Ij56Kl" in p for p in data["problems"]), data
s.call = real
# a DSM error: nothing moved, said
s.fail[("SYNO.Core.Certificate.Service", "set")] = 120
raises(NasError, run, s, "assign", "Ij56Kl", "--subscriber", "MailPlus-Server", "--yes", want="nothing was moved")
del s.fail[("SYNO.Core.Certificate.Service", "set")]

# 6. the default not set back (CRT set fails, and DSM moved its web service with the default): exit 1, said how to
# fix it, no service moved
s = CertSession()
s.dsm_follows_default = True
s.fail[("SYNO.Core.Certificate.CRT", "set")] = 105
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--assign", "MailPlus-Server", "--yes")
assert rc == 1 and data["applied"] and data["default_after"] == "New001", (lines, data)
assert "the default certificate is New001, not Ab12Cd" in data["problems"][0] and "Set as default" in lines[-1]
assert not [x for x in s.sent if x[:2] == ("SYNO.Core.Certificate.Service", "set")]
# the same with CRT set working: the web service comes back with the default and nothing is reported
s = CertSession()
s.dsm_follows_default = True
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--yes")
assert rc == 0 and where(s)["system:default"] == "Ab12Cd" and data["problems"] == [], (lines, data)
# a service DSM moved on its own and did not move back is reported (with how to move the DSM web pages back)
s = CertSession()
real_set = s.call


def drop_back(api, method, params=None, version=None, timeout=None):
    got = real_set(api, method, params, version, timeout)
    if (api, method) == ("SYNO.Core.Certificate.CRT", "set"):  # the default comes back, the web service does not
        s.by_id("Ab12Cd")["services"] = [x for x in s.by_id("Ab12Cd")["services"] if x["service"] != "default"]
        s.by_id("New001")["services"].append({"display_name": "DSM Desktop Service", "subscriber": "system",
                                              "service": "default"})
    return got


s.call = drop_back
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--yes")
assert rc == 1 and any("DSM Desktop Service (system:default) is on New001, expected Ab12Cd" in p and
                       "nas cert assign Ab12Cd --service system:default --include-dsm" in p
                       for p in data["problems"]), data["problems"]

# 7. import failures: a DSM error (nothing else sent), no answer (it may have been applied), the certificate changed
# under the run (exit 7 naming what was sent)
s = CertSession()
s.fail[("SYNO.Core.Certificate", "import")] = 5508
raises(NasError, run, s, "import", "--key", KEY, "--cert", CRT, "--yes", want="nothing else was sent")
assert not [x for x in s.sent if (x[0], x[1]) in WRITES]
s = CertSession()
s.upload_files = lambda *a, **k: (_ for _ in ()).throw(NasError("HTTP to x failed: timeout"))
raises(NasError, run, s, "import", "--key", KEY, "--cert", CRT, "--yes", want="it may have been applied")
s = CertSession()
real_list = s.call


def pin_changes(api, method, params=None, version=None, timeout=None):
    if s.uploads and (api, method) == ("SYNO.Core.Certificate.CRT", "list"):
        raise CertificateChanged("the TLS certificate of https://192.0.2.10:5001 changed (...). If you replaced the "
                                 "DSM certificate yourself: nas trust --reset https://192.0.2.10:5001")
    return real_list(api, method, params, version, timeout)


s.call = pin_changes
e = raises(CertificateChanged, run, s, "import", "--key", KEY, "--cert", CRT, "--yes",
           want="sent: the import. DSM now presents another certificate")
assert e.exit_code == 7 and "nas trust --reset" in str(e)

# 7b. the default is set back before the imported certificate is looked for: a replace that comes back under a new
# id (said, services followed it), an imported certificate not in the list (exit 1, the default still set back)
s = CertSession()
s.replace_new_id = True
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--replace", "Ef34Gh", "--yes")
assert rc == 0 and data["id"] == "New001" and s.by_id("Ab12Cd")["is_default"] and data["problems"] == [], (lines, data)
assert "DSM gave the replaced certificate a new id: New001 (was Ef34Gh)" in lines, lines
s = CertSession()
real_hide = s.call
s.call = lambda api, method, params=None, version=None, timeout=None: (
    lambda got: {"ok": True, "data": {"certificates": [c for c in got["data"]["certificates"] if c["id"] != "New001"]}}
    if (api, method) == ("SYNO.Core.Certificate.CRT", "list") else got)(real_hide(api, method, params, version, timeout))
lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--assign", "MailPlus-Server", "--yes")
assert rc == 1 and s.by_id("Ab12Cd")["is_default"] and "not in the list" in data["problems"][0], (lines, data)
assert not [x for x in s.sent if x[:2] == ("SYNO.Core.Certificate.Service", "set")]
# a failure after the import says what DSM was left with: a read-back that fails (exit 1, verify_error), a sign-in
# failure after the default went back (its own exit code)
from nas.errors import Unreachable  # noqa: E402
for exc, after_set, want in ((NasError, False, "may still be the imported one"), (Unreachable, True, "setting it back was sent")):
    s = CertSession()
    real_fail = s.call

    def fails(api, method, params=None, version=None, timeout=None, exc=exc, after_set=after_set):
        if s.uploads and (api, method) == ("SYNO.Core.Certificate.CRT", "list") and (
                not after_set or any(x[:2] == ("SYNO.Core.Certificate.CRT", "set") for x in s.sent)):
            raise exc("HTTP to https://192.0.2.10:5001 failed: ConnectionResetError")
        return real_fail(api, method, params, version, timeout)

    s.call = fails
    if exc is NasError:
        lines, data, rc, _ = run(s, "import", "--key", KEY, "--cert", CRT, "--yes")
        assert rc == 1 and data["applied"] and want in data["verify_error"] and "Ab12Cd" in data["verify_error"], data
    else:
        e = raises(exc, run, s, "import", "--key", KEY, "--cert", CRT, "--yes", want=want)
        assert e.exit_code == 6 and "sent: the import; SYNO.Core.Certificate.CRT set (default set back to Ab12Cd)" in str(e), str(e)

# 8. delete: the default and a used certificate are refused before anything is sent; an unused one is deleted and
# read back; a certificate DSM keeps because it became the default meanwhile is detected (quirk 2)
s = CertSession()
raises(NasError, run, s, "delete", "Ab12Cd", "--yes", want="is the default certificate")
raises(NasError, run, s, "delete", "Ef34Gh", "--yes", want="is used by MailPlus Server SMTP")
raises(NasError, run, s, "delete", "Zz99", "--yes", want="no certificate 'Zz99'")
lines, data, rc, _ = run(s, "delete", "Ij56Kl", "--dry-run")
assert rc == 0 and data["call"]["params"] == {"ids": '["Ij56Kl"]'} and not writes(s), data
lines, data, rc, _ = run(s, "delete", "Ij56Kl", "--yes")
assert rc == 0 and data["still_listed"] is False and s.by_id("Ij56Kl") is None and lines[-1] == "deleted Ij56Kl", data
s = CertSession()
s.on_delete = lambda ids: s._make_default(ids[0])  # it becomes the default between the last read and the delete
lines, data, rc, _ = run(s, "delete", "Ij56Kl", "--yes")
assert rc == 1 and data["still_listed"] and data["applied"], (lines, data)
assert "DSM keeps a default certificate it is asked to delete" in lines[-1] and s.by_id("Ij56Kl"), lines
# changed since the plan: checked again right before sending
s = CertSession()
real_d = s.call
calls = []


def becomes_default(api, method, params=None, version=None, timeout=None):
    if (api, method) == ("SYNO.Core.Certificate.CRT", "list"):
        calls.append(1)
        if len(calls) == 2:
            s._make_default("Ij56Kl")
    return real_d(api, method, params, version, timeout)


s.call = becomes_default
raises(NasError, run, s, "delete", "Ij56Kl", "--yes", want="(changed since the plan); nothing was sent")
assert not writes(s)

# 9. options: each with its action; files checked before anything is read on the NAS; the key's content never shown
s = CertSession()
raises(NasError, run, s, "list", "--key", KEY, want="--key goes with nas cert import")
raises(NasError, run, s, "delete", "Ij56Kl", "--subscriber", "x", want="--subscriber goes with nas cert assign")
raises(NasError, run, s, "assign", "Ij56Kl", "--make-default", want="--make-default goes with nas cert import")
raises(NasError, run, s, "import", "Ij56Kl", "--key", KEY, "--cert", CRT, want="--replace ID")
raises(NasError, run, s, "import", "--key", KEY, want="usage: nas cert import")
raises(NasError, run, s, "import", "--key", CRT, "--cert", CRT, want="no PEM private key")
raises(NasError, run, s, "import", "--key", KEY, "--cert", KEY, want="holds a private key")
raises(NasError, run, s, "import", "--key", KEY, "--cert", CRT, "--chain", KEY, want="--chain")
raises(NasError, run, s, "import", "--key", KEY, "--cert", D, want="not a regular file")
raises(NasError, run, s, "import", "--key", os.path.join(D, "missing.pem"), "--cert", CRT, want="No such file")
enc = pem("enc.pem", "ENCRYPTED PRIVATE KEY", "MIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkq" + MARK)
raises(NasError, run, s, "import", "--key", enc, "--cert", CRT, want="encrypted")
raises(NasError, run, s, "import", "--key", KEY, "--cert", CRT, "--desc", "a\r\nb", want="printable text")
assert not s.sent and not s.uploads, "file and option checks come before any call"
raises(NasError, run, s, "import", "--key", KEY, "--cert", CRT, "--replace", "Zz99", want="no certificate")
assert not writes(s)
s.backend_name = "chrome"
raises(NasError, run, s, "import", "--key", KEY, "--cert", CRT, "--dry-run", want="use --backend password")

# 10. through cli.main: plain and --json output, stderr, a refusal: no key content anywhere
s = CertSession()
cli.open_session = lambda *a, **k: s
s.close = lambda: None
for argv in (["cert", "import", "--key", KEY, "--cert", CRT, "--yes"],
             ["--json", "cert", "import", "--key", KEY, "--cert", CRT, "--chain", CHAIN, "--yes"],
             ["--json", "cert", "import", "--key", KEY, "--cert", CRT, "--dry-run"],
             ["cert", "import", "--key", enc, "--cert", CRT, "--yes"], ["--json", "cert"]):
    out, errs = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(errs):
        rc = cli.main(argv)
    no_key(out.getvalue(), errs.getvalue())
    assert rc == (1 if "enc.pem" in " ".join(argv) else 0), (argv, rc, errs.getvalue())
assert json.loads(out.getvalue())["certificates"][-1]["description"] == ""

# 11. MCP: cert_list reads; cert_import returns the plan, confirm: true imports; replace and cert_delete need confirm:
# true in the call; paths must be absolute; strings starting with '-' are refused; no key content in any result
s = CertSession()
srv, auto = mcp.Server(lambda: s), mcp.Server(lambda: s, auto_confirm=True)


def J(r):
    no_key(r)
    return json.loads(r["content"][0]["text"])


assert [c["id"] for c in J(srv.call_tool("cert_list", {}))["certificates"]] == ["Ab12Cd", "Ef34Gh", "Ij56Kl"]
body = J(srv.call_tool("cert_import", {"key": KEY, "cert": CRT, "assign": ["MailPlus-Server"]}))
assert body["dry_run"] and not s.uploads, body
r = srv.call_tool("cert_import", {"key": KEY, "cert": CRT, "chain": CHAIN, "desc": "m", "assign": ["MailPlus-Server"],
                                  "confirm": True})
assert r["_meta"]["exit_code"] == 0 and J(r)["applied"] and where(s)["MailPlus-Server:postfix"] == "New001", r
assert J(auto.call_tool("cert_import", {"key": KEY, "cert": CRT, "replace": "New001"}))["dry_run"], \
    "replace: only with confirm: true"
assert J(auto.call_tool("cert_import", {"key": KEY, "cert": CRT, "replace": "New001", "confirm": True}))["applied"]
assert J(auto.call_tool("cert_delete", {"id": "Ij56Kl"}))["dry_run"] and s.by_id("Ij56Kl"), "delete: confirm: true"
assert J(srv.call_tool("cert_delete", {"id": "Ij56Kl", "confirm": True}))["still_listed"] is False
r = srv.call_tool("cert_assign", {"id": "Ef34Gh", "subscriber": ["system"], "confirm": True})
assert r["isError"] and "--include-dsm" in r["content"][0]["text"] and where(s)["system:default"] == "Ab12Cd", r
assert J(auto.call_tool("cert_assign", {"id": "Ef34Gh", "service": ["system:ftpd"]}))["applied"]
r = srv.call_tool("cert_import", {"key": "key.pem", "cert": CRT})
assert r["isError"] and "an absolute path" in r["content"][0]["text"], r
r = srv.call_tool("cert_import", {"key": KEY, "cert": CRT, "chain": enc})
assert r["isError"] and "--chain" in r["content"][0]["text"], r
r = srv.call_tool("cert_import", {"key": enc, "cert": CRT, "confirm": True})
assert r["isError"] and "encrypted" in r["content"][0]["text"], r
no_key(r)
for tool, a in (("cert_assign", {"id": "--yes"}), ("cert_assign", {"id": "x", "service": ["-h"]}),
                ("cert_delete", {"id": "-x"}), ("cert_import", {"key": KEY, "cert": CRT, "desc": "--yes"}),
                ("cert_import", {"key": KEY, "cert": CRT, "replace": "--dry-run"})):
    reply = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": a}})
    assert reply["error"]["code"] == -32602 and "start with '-'" in reply["error"]["message"], (tool, reply)
tools = {t["name"]: t for t in mcp.tool_list()}
assert tools["cert_list"]["annotations"] == mcp.READ and all(
    tools[n]["annotations"] == mcp.WRITE and "confirm" in tools[n]["inputSchema"]["properties"]
    for n in ("cert_import", "cert_assign", "cert_delete"))
assert not {"include_dsm", "make_default"} & set(tools["cert_import"]["inputSchema"]["properties"])


# 12. PasswordBackend.upload_files on the wire: api, method, version and _sid in the query (SynoToken too), the form
# fields first, then each file under its form field and file name, Content-Length right; DSM errors and an API that
# is not registered come back as results; reserved parameter names are refused before anything is sent
class Import(BaseHTTPRequestHandler):
    got, answer = [], b'{"success": true, "data": {"id": "Xy78"}}'

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        Import.got.append((self.path, self.headers.get("Content-Type"), self.rfile.read(n), n))
        self.send_response(200)
        self.send_header("Content-Length", str(len(Import.answer)))
        self.end_headers()
        self.wfile.write(Import.answer)

    def log_message(self, *a):
        pass


srv_http = ThreadingHTTPServer(("127.0.0.1", 0), Import)
threading.Thread(target=srv_http.serve_forever, daemon=True).start()
from nas.backends import PasswordBackend, Session  # noqa: E402
b = PasswordBackend([f"http://127.0.0.1:{srv_http.server_address[1]}"], use_cache=False)
b.origin, b._sid, b._token = b.origins[0], "sid1", "tok1"
b._info = {"SYNO.Core.Certificate": {"path": "entry.cgi", "minVersion": 1, "maxVersion": 1, "requestFormat": "JSON"}}
files = [("key", "key.pem", KEY), ("cert", "cert.pem", CRT), ("inter_cert", "chain.pem", CHAIN)]
r = Session(b).upload_files("SYNO.Core.Certificate", "import", 1, {"id": "", "desc": "mail", "as_default": "false"},
                            files)
assert r == {"ok": True, "data": {"id": "Xy78"}, "version": 1}, r
path_, ctype, body, n = Import.got[-1]
q = urllib.parse.parse_qs(urllib.parse.urlsplit(path_).query)
assert path_.startswith("/webapi/entry.cgi?") and q == {"api": ["SYNO.Core.Certificate"], "method": ["import"],
                                                          "version": ["1"], "_sid": ["sid1"], "SynoToken": ["tok1"]}, q
assert ctype.startswith("multipart/form-data; boundary=") and n == len(body), ctype
boundary = ctype.split("boundary=", 1)[1].encode()
names = [seg.split(b"\r\n", 2)[1] for seg in body.split(b"--" + boundary)[1:-1]]
assert names == [b'Content-Disposition: form-data; name="id"', b'Content-Disposition: form-data; name="desc"',
                 b'Content-Disposition: form-data; name="as_default"',
                 b'Content-Disposition: form-data; name="key"; filename="key.pem"',
                 b'Content-Disposition: form-data; name="cert"; filename="cert.pem"',
                 b'Content-Disposition: form-data; name="inter_cert"; filename="chain.pem"'], names
assert open(KEY, "rb").read() in body and open(CHAIN, "rb").read() in body and b'name="api"' not in body
assert body.endswith(b"--" + boundary + b"--\r\n")
Import.answer = b'{"success": false, "error": {"code": 5508}}'
assert b.upload_files("SYNO.Core.Certificate", "import", 1, {"id": ""}, files[:2]) == {
    "ok": False, "error": {"code": 5508}, "version": 1}
assert b.upload_files("SYNO.Nope", "import", 1, {}, files[:2]) == {"ok": False, "noapi": True}
sent_before = len(Import.got)
raises(NasError, b.upload_files, "SYNO.Core.Certificate", "import", 1, {"_sid": "x"}, files, want="nothing was sent")
raises(NasError, b.upload_files, "SYNO.Core.Certificate", "import", 1, {}, [("key", "k", D + "/missing")],
       want="No such file")
assert len(Import.got) == sent_before
srv_http.shutdown()
raises(NasError, Session(type("B", (), {"name": "chrome"})()).upload_files, "a", "b", 1, {}, [],
       want="cannot upload files")
assert err(1)["ok"] is False
print(f"cert checks ok (python {sys.version.split()[0]})")
