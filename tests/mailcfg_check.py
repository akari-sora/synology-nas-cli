"""Offline checks of the `nas mail` configuration actions (setup, domain add|primary|delete, hostname, dkim, dns,
antispam|antivirus|postscreen on|off, license activate|deactivate, blacklist-check, send-test) against
fakenas.MailSession: the exact parameters sent (shapes from MailPlus Server's UI), plan / dry run / --no-input send no
write, --yes applies and reads back; and the stdlib DNS client (dnsq) against a local fake resolver."""
import json
import os
import socket
import struct
import sys
import tempfile
import threading

import _env

from nas import cli, dnsq, ioc, mail, mailcfg
from nas.errors import InputRequired, NasError, set_no_input
from fakenas import MailSession

mail.time.sleep = lambda s: None
_env.use_config({})
set_no_input(True)
MP = "SYNO.MailPlusServer."
READS = {"list", "get", "get_spam", "initial_check", "get_user_limit", "get_active_user_num", "get_security",
         "get_antivirus", "get_node_ip_list", "blacklist_check_cache", "list_active_member", "get_threat_info",
         "mailserver_check", "check_health", "check"}


def run(s, *argv):
    out = mail.mail(s, cli.parse_args(["mail", *argv]))
    return out if len(out) == 3 else (out[0], out[1], 0)


def raises(exc, fn, *a, want=""):
    try:
        fn(*a)
    except exc as e:
        assert want in str(e), (want, str(e))
        return e
    raise AssertionError(f"{fn.__name__}{a} did not raise {exc.__name__}")


def writes(s):
    return [(a[len(MP):] if a.startswith(MP) else a, m) for a, m, _, _ in s.sent if m not in READS]


def params(s, method):
    return [p for _, m, _, p in s.sent if m == method]


# --- setup: refused when set up; plan; the wizard's calls in order with the weight from get_node_weight -----------
s = MailSession()
raises(NasError, run, s, "setup", "--domain", "example.org", want="set up already")
s.initialized = False
lines, data, rc = run(s, "setup", "--domain", "example.org")
assert rc == InputRequired.exit_code and not data["applied"] and writes(s) == [], (rc, writes(s))
assert data["ip"] == "192.0.2.10" and data["volume"] == "/volume1" and data["hostname"] == "mail.example.org", data
assert [c["method"] for c in data["calls"]] == ["env_check", "get_node_weight", "setup", "set", "set", "set",
                                                "create_primary"], data["calls"]
lines, data, rc = run(s, "setup", "--domain", "Example.ORG", "--hostname", "mx.example.org", "--yes")
assert rc == 0 and data["applied"] and data["initialized"] and data["primary_domain"] == "example.org", (lines, data)
assert writes(s) == [("CreateWizard", "env_check"), ("CreateWizard", "get_node_weight"), ("Cluster", "setup"),
                     ("Service.SMTP", "set"), ("SMTP.General", "set"), ("IMAP_POP3", "set"),
                     ("Domain", "create_primary")], writes(s)
assert s.setup_params == {"peer_info": [{"server": "192.0.2.10", "account": "", "password": ""}],
                          "role": {"mailer": ["192.0.2.10"], "storager": ["192.0.2.10"], "balancer": ["192.0.2.10"]},
                          "mapping_info": [{"client": "192.0.2.10", "server": "192.0.2.10"}],
                          "mailer_info": [{"ip": "192.0.2.10", "weight": 42}],
                          "storage_info": [{"server": "192.0.2.10", "volume": "volume1"}]}, s.setup_params
merged = params(s, "create_primary")[0]
assert merged == mailcfg.setup_values("example.org", "mx.example.org") and merged["name"] == "example.org"
assert all(p == merged for p in params(s, "set")), "the four calls get the same merged object"
assert s.general["hostname"] == "mx.example.org"
for bad, want in ((("setup",), "needs --domain"), (("setup", "--domain", "bad_domain"), "not a host or domain name"),
                  (("setup", "--domain", "example.net", "--volume", "data"), "set up already")):
    raises(NasError, run, MailSession(), *bad, want=want)
s = MailSession()
s.initialized = False
raises(NasError, run, s, "setup", "--domain", "example.net", "--volume", "/data", want="use /volumeN")
raises(NasError, run, s, "setup", "--domain", "example.net", "--ip", "999.1.1.1", want="not an IPv4 address")
raises(NasError, run, s, "setup", "--domain", "example.net", "--since", "1h", want="setup does not take --since")

# --- domains ---------------------------------------------------------------------------------------------------------
s = MailSession()
lines, data, rc = run(s, "domain", "add", "example.net", "--desc", "second")
assert rc == 3 and writes(s) == [] and data["calls"][0]["params"] == {
    "name": "example.net", "desc": "second", "default_alias_pattern": "<a>", "is_automatically_adding_users": True}
lines, data, rc = run(s, "domain", "add", "example.net", "--yes")
assert rc == 0 and data["domain_id"] == 2 and writes(s) == [("Domain", "create")], data
raises(NasError, run, s, "domain", "add", "EXAMPLE.net", "--yes", want="exists already")
lines, data, rc = run(s, "domain", "primary", "example.net", "--yes")
assert rc == 0 and params(s, "set_primary") == [{"domain_id": 2}] and s.domains[1]["is_primary"], (lines, data)
assert run(s, "domain", "primary", "2")[0][0].endswith("primary domain already; nothing to do")
raises(NasError, run, s, "domain", "delete", "example.net", "--yes", want="is the primary domain")
lines, data, rc = run(s, "domain", "delete", "1", "--dry-run")
assert rc == 0 and data["dry_run"] and "delete the mail domain example.com" in lines[0], lines
lines, data, rc = run(s, "domain", "delete", "example.com", "--yes")
assert rc == 0 and params(s, "delete") == [{"domain_ids": [1]}] and [d["name"] for d in s.domains] == ["example.net"]
raises(NasError, run, s, "domain", "delete", "example.org", want="no mail domain 'example.org'")
raises(NasError, run, s, "domain", "rename", "x", want="usage: nas mail domain")
raises(NasError, run, s, "domain", "primary", "example.net", "--desc", "x", want="domain does not take --desc")

# --- host name: the whole SMTP.General object, host name changed ---------------------------------------------------
s = MailSession()
lines, data, rc = run(s, "hostname", "MX.example.com", "--yes")
assert rc == 0 and data["after"] == "mx.example.com", data
assert params(s, "set") == [dict(MailSession().general, hostname="mx.example.com")], params(s, "set")
assert run(s, "hostname", "mx.example.com")[0][0].startswith("host name is mx.example.com already")

# --- DKIM --------------------------------------------------------------------------------------------------------------
s = MailSession()
lines, data, rc = run(s, "dkim", "example.com")
assert rc == 0 and data["enabled"] is False and data["record"] is None and "--generate" in lines[0], (lines, data)
raises(NasError, run, s, "dkim", "example.com", "--enable", "--yes", want="no DKIM key yet: add --generate")
raises(NasError, run, s, "dkim", "example.com", "--bits", "1024", want="--bits goes with --generate")
lines, data, rc = run(s, "dkim", "example.com", "--generate", "--enable", "--selector", "s1", "--yes")
assert rc == 0 and writes(s) == [("Domain", "generate_dkim_key"), ("Domain", "set_security")], writes(s)
assert params(s, "generate_dkim_key") == [{"domain_id": 1, "dkim_sign_key_length": 2048}]
assert params(s, "set_security") == [{"domain_id": 1, "enable_dkim_sign": True, "dkim_selector": "s1"}]
rec = data["after"]["record"]
assert rec["name"] == "s1._domainkey.example.com" and rec["value"].startswith("v=DKIM1; k=rsa; p=MIIB"), rec
assert all(len(c) <= 255 for c in json.loads("[" + rec["zone"].split(" TXT ", 1)[1].replace('" "', '","') + "]")), rec
assert any("Publish this TXT record" in l for l in lines) and lines[-1].startswith("  s1._domainkey.example.com. IN TXT")
lines, data, rc = run(s, "dkim", "example.com", "--generate", "--dry-run")
assert any("NOTE: a new key replaces the published one" in l for l in lines), lines
assert mailcfg.dkim_record("example.com", "k", "-----BEGIN PUBLIC KEY-----\nAB\nCD\n-----END PUBLIC KEY-----\n")[
    "value"] == "v=DKIM1; k=rsa; p=ABCD"
assert mailcfg.dkim_record("example.com", "k", '"v=DKIM1; k=rsa;" "p=AB"')["value"] == "v=DKIM1; k=rsa; p=AB"

# --- anti-spam, anti-virus, postscreen: read-modify-write in the UI's shapes ------------------------------------------
s = MailSession()
lines, data, rc = run(s, "antispam", "on", "--yes")
p = s.set_spam_params
assert rc == 0 and s.spam["enable"] is True and p["spamassassin"]["enable"] is True, (lines, p)
assert p["enable_postscreen"] is False and p["enable_greylist"] is False and "rspamd" not in p["spamassassin"]
assert p["spamassassin"]["required_score"] == 5 and p["spamassassin"]["bitdefender_spam_types"] == ["spam"]
lines, data, rc = run(s, "postscreen", "on", "--yes")
assert rc == 0 and s.set_spam_params == {"enable_postscreen": True, "enable_greylist": False} and s.spam["enable"]
lines, data, rc = run(s, "antivirus", "on", "--yes")
assert rc == 0 and s.av["enable"] is True and "engine starting" in lines[-1], lines
sent = params(s, "set_antivirus")[0]["anti_virus"]
assert sent["enable"] is True and "status" not in sent and "clamav" not in sent and sent["virus_action"] == "reject"
assert run(s, "antivirus", "on")[0][0] == "anti-virus is on already; nothing to do"
lines, data, rc = run(s, "antispam", "off")
assert rc == 3 and s.spam["enable"] is True, "no --yes: nothing sent"
raises(NasError, run, s, "postscreen", "maybe", want="usage: nas mail postscreen on|off")

# --- licenses -----------------------------------------------------------------------------------------------------------
s = MailSession()
lines, data, rc = run(s, "license", "activate", "bob", "alice", "--yes")
assert rc == 0 and data["users"] == ["bob"] and data["unchanged"] == ["alice"], data
assert params(s, "edit_activate_member") == [{"activate_list": [{"name": "bob", "type": "user"}], "deactivate_list": [],
                                              "unselect_list": []}]
assert any("skipped (already activated): alice" in l for l in lines), lines
lines, data, rc = run(s, "license", "deactivate", "alice", "--yes")
assert rc == 0 and params(s, "edit_activate_member")[-1]["deactivate_list"] == [{"name": "alice", "type": "user"}]
raises(NasError, run, s, "license", "activate", "mallory", want="no mail user mallory")
s.license_limit = 1
raises(NasError, run, s, "license", "activate", "alice", want="would make 2 of 1 licenses")
assert run(s, "license", "deactivate", "alice")[0][0].startswith("alice: not activated already")

# --- blacklist check: the cached result only -----------------------------------------------------------------------------
s = MailSession()
lines, data, rc = run(s, "blacklist-check")
assert rc == 0 and data == {"cached": False, "results": [], "code": 5587} and "5587" in lines[0], data
s.blacklist = [{"blacklist": "zen.example.org", "listed": False}, {"blacklist": "bl.example.net", "listed": True}]
lines, data, rc = run(s, "blacklist-check")
assert rc == 1 and data["listed"] == ["bl.example.net"] and "LISTED on 1" in lines[-1], (lines, data)
assert writes(s) == []

# --- send-test: the root program hands the message to sendmail without a shell; the log entry is reported ----------
tmp = tempfile.mkdtemp(dir=_env.TMP)
fake_sendmail = os.path.join(tmp, "sendmail")
with open(fake_sendmail, "w") as f:
    f.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.argv\"\ncat > \"$0.msg\"\n")
os.chmod(fake_sendmail, 0o755)
mailcfg.SENDMAIL = fake_sendmail
s = MailSession()
real_run = ioc.run_root_python


def local_root(sess, code, cfg, task, what, timeout=600, **kw):
    res = real_run(sess, code, cfg, task, what, root=tmp, timeout=timeout)
    s.log.append({"log_id": 99, "subject": cfg["subject"], "sender": cfg["from"], "rcpt": [cfg["to"]],
                  "status": "complete", "status_detail": "", "timestamp": 1797999999})
    return res


ioc.run_root_python = local_root
raises(NasError, run, s, "send-test", "bob@example.com", "--yes", want="needs a staging folder")
lines, data, rc = run(s, "send-test", "bob@example.com", "--stage-dir", "/docker/.stage")
assert rc == 3 and data["from"] == "postmaster@example.com" and not os.path.exists(fake_sendmail + ".msg"), data
lines, data, rc = run(s, "send-test", "bob@example.com", "--from", "alice@example.com", "--stage-dir", "/docker/.stage",
                      "--yes")
assert rc == 0 and data["status"] == "complete" and data["sendmail_rc"] == 0, (lines, data)
argv = open(fake_sendmail + ".argv").read().split("\n")
assert argv[:5] == ["-i", "-f", "alice@example.com", "--", "bob@example.com"], argv
msg = open(fake_sendmail + ".msg").read()
assert f"Subject: {data['subject']}" in msg and "To: bob@example.com" in msg, msg
for bad in ("bob@example.com; rm -rf /", "bob@example.com\n-oQ/tmp", "bob"):
    raises(NasError, run, s, "send-test", bad, "--stage-dir", "/x", want="is not a mail address")
ioc.run_root_python = real_run

# --- the DNS client against a local resolver: A, MX (name compression), TXT over TCP after TC, PTR, NXDOMAIN ---------


def answer(query, records, truncate=False, rcode=0):
    tid = struct.unpack(">H", query[:2])[0]
    qend = 12
    while query[qend]:
        qend += 1 + query[qend]
    question = query[12:qend + 5]
    out = struct.pack(">HHHHHH", tid, 0x8180 | (0x0200 if truncate else 0) | rcode, 1, 0 if truncate else len(records),
                      0, 0) + question
    if not truncate:
        for rtype, rdata in records:
            out += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 300, len(rdata)) + rdata
    return out


def txt(*parts):
    return b"".join(bytes([len(x)]) + x.encode() for x in parts)


ZONE = {("example.com", 15): [(15, struct.pack(">H", 10) + b"\x04mail\xc0\x0c")],
        ("mail.example.com", 1): [(1, bytes([192, 0, 2, 7]))],
        ("example.com", 16): [(16, txt("v=spf1 ip4:192.0.2.7 mx ~all")), (16, txt("other"))],
        ("big.example.com", 16): [(16, txt("v=DKIM1; k=rsa; p=" + "A" * 200, "B" * 100))],
        ("7.2.0.192.in-addr.arpa", 12): [(12, b"\x04mail\x07example\x03com\x00")]}


def lookup(q):
    off, labels = 12, []
    while q[off]:
        labels.append(q[off + 1:off + 1 + q[off]].decode())
        off += 1 + q[off]
    return ".".join(labels), struct.unpack(">H", q[off + 1:off + 3])[0]


u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(("127.0.0.1", 0))
port = u.getsockname()[1]
tcp = socket.socket()
tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp.bind(("127.0.0.1", port))
tcp.listen(4)


def serve_udp():
    while True:
        q, addr = u.recvfrom(4096)
        name, qt = lookup(q)
        if name == "nx.example.com":
            u.sendto(answer(q, [], rcode=3), addr)
        else:
            u.sendto(answer(q, ZONE.get((name, qt), []), truncate=name.startswith("big.")), addr)


def serve_tcp():
    while True:
        c, _ = tcp.accept()
        n = struct.unpack(">H", c.recv(2))[0]
        q = c.recv(n)
        a = answer(q, ZONE.get(lookup(q), []))
        c.sendall(struct.pack(">H", len(a)) + a)
        c.close()


threading.Thread(target=serve_udp, daemon=True).start()
threading.Thread(target=serve_tcp, daemon=True).start()
q = lambda n, t: dnsq.query(n, t, "127.0.0.1", 2, port)  # noqa: E731
assert q("mail.example.com", "A") == ["192.0.2.7"]
assert q("example.com", "MX") == [{"preference": 10, "exchange": "mail.example.com"}]
assert q("example.com", "TXT") == ["v=spf1 ip4:192.0.2.7 mx ~all", "other"]
assert q("big.example.com", "TXT") == ["v=DKIM1; k=rsa; p=" + "A" * 200 + "B" * 100], "TC -> TCP, strings joined"
assert q("7.2.0.192.in-addr.arpa", "PTR") == ["mail.example.com"] and q("nx.example.com", "A") == []
assert dnsq.reverse_name("192.0.2.7") == "7.2.0.192.in-addr.arpa"
try:
    dnsq.query("example.com", "A", "127.0.0.1", 0.3, port + 1 if port < 65535 else port - 1)
    raise AssertionError("no error without a resolver")
except dnsq.DnsError:
    pass

# --- mail dns: expected records, compared with what the resolver answers --------------------------------------------
s = MailSession()
s.dkim[1].update(dkim_public_key="ABCDEF", dkim_selector="s1", enable_dkim_sign=True)
public = {("mail.example.com", "A"): ["192.0.2.7"], ("example.com", "MX"): [{"preference": 10, "exchange": "mail.example.com"}],
          ("example.com", "TXT"): ["v=spf1 include:_spf.example.net ~all"],
          ("s1._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=ABCDEF"],
          ("7.2.0.192.in-addr.arpa", "PTR"): ["192-0-2-7.dynamic.example.net."]}
real_query = dnsq.query
dnsq.query = lambda n, t, server="1.1.1.1", timeout=3.0, port=53: public.get((n, t), [])
lines, data, rc = run(s, "dns", "example.com", "--public-ip", "192.0.2.7")
st = {r["kind"]: r["status"] for r in data["records"]}
assert st == {"A": "present", "MX": "present", "SPF": "different", "DKIM": "present", "DMARC": "missing",
              "PTR": "generic"}, data["records"]
assert rc == 1 and data["hostname"] == "mail.example.com" and lines[-1] == "3 of 6 present", lines
spf = [r for r in data["records"] if r["kind"] == "SPF"][0]
assert spf["expected"] == "v=spf1 ip4:192.0.2.7 mx ~all" and spf["found"] == ["v=spf1 include:_spf.example.net ~all"]
dmarc = [r for r in data["records"] if r["kind"] == "DMARC"][0]
assert dmarc["name"] == "_dmarc.example.com" and dmarc["expected"] == "v=DMARC1; p=none; rua=mailto:postmaster@example.com"
assert "ask for mail.example.com" in [r for r in data["records"] if r["kind"] == "PTR"][0]["note"]
public.update({("example.com", "TXT"): ["v=spf1 ip4:192.0.2.7 mx ~all"], ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],
               ("7.2.0.192.in-addr.arpa", "PTR"): ["mail.example.com."]})
lines, data, rc = run(s, "dns", "example.com", "--public-ip", "192.0.2.7")
assert rc == 0 and all(r["status"] == "present" for r in data["records"]), data["records"]


def down(n, t, server="1.1.1.1", timeout=3.0, port=53):
    raise dnsq.DnsError("timed out")


dnsq.query = down
lines, data, rc = run(s, "dns", "example.com", "--public-ip", "192.0.2.7", "--hostname", "mx.example.com")
assert rc == 1 and {r["status"] for r in data["records"]} == {"unchecked"} and data["hostname"] == "mx.example.com"
dnsq.query = real_query
raises(NasError, run, s, "dns", "example.com", want="usage: nas mail dns")
raises(NasError, run, s, "dns", "example.com", "--public-ip", "x", want="not an IPv4 address")
assert mailcfg._ptr_generic("host-7-2-0-192.example.net", "192.0.2.7") and not mailcfg._ptr_generic("mail.example.com",
                                                                                                    "192.0.2.7")
print(f"mail config checks ok (python {sys.version.split()[0]})")
