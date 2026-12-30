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
import time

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
         "mailserver_check", "check_health", "check", "get_authentication"}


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
# a failed step names every call sent before it (also across the wizard's stages), what was not sent, and how to
# finish; --resume sends the steps after Cluster setup
s = MailSession()
s.initialized = s.clustered = False
s.domains = []
s.fail[("IMAP_POP3", "set")] = 5566
msg = str(raises(NasError, run, s, "setup", "--domain", "example.org", "--yes", want="IMAP_POP3 set failed"))
assert ("sent before it: CreateWizard env_check, CreateWizard get_node_weight, Cluster setup, Service.SMTP set, "
        "SMTP.General set; not sent: Domain create_primary)") in msg, msg
assert "nas mail setup --domain example.org --hostname mail.example.org --resume --yes" in msg, msg
del s.fail[("IMAP_POP3", "set")]
lines, data, rc = run(s, "setup", "--domain", "example.org", "--resume")
assert rc == 3 and data["resume"] and [c["method"] for c in data["calls"]] == ["set", "set", "set", "create_primary"]
n = len(writes(s))
lines, data, rc = run(s, "setup", "--domain", "example.org", "--resume", "--yes")
assert rc == 0 and data["primary_domain"] == "example.org" and [m for _, m in writes(s)[n:]] == [
    "set", "set", "set", "create_primary"], writes(s)[n:]
raises(NasError, run, s, "setup", "--domain", "example.org", "--resume", want="the setup is complete")
s = MailSession()
s.initialized = s.clustered = False
raises(NasError, run, s, "setup", "--domain", "example.org", "--resume", want="Cluster setup has not run")
raises(NasError, run, s, "setup", "--domain", "example.org", "--resume", "--volume", "/volume1", want="does not take --volume")
s.fail[("Cluster", "setup")] = 5566
msg = str(raises(NasError, run, s, "setup", "--domain", "example.org", "--yes", want="Cluster setup failed"))
assert ("sent before it: CreateWizard env_check, CreateWizard get_node_weight; not sent: Service.SMTP set, "
        "SMTP.General set, IMAP_POP3 set, Domain create_primary)") in msg and "Cluster cleanup" in msg, msg
s = MailSession()
s.initialized = s.clustered = False
s.fail[("CreateWizard", "env_check")] = 5566
msg = str(raises(NasError, run, s, "setup", "--domain", "example.org", "--yes", want="CreateWizard env_check failed"))
assert "(nothing else was sent; not sent: CreateWizard get_node_weight, Cluster setup, " in msg, msg
assert "Only checks were sent" in msg, msg
# a request that gets no answer (timeout, dropped connection) may have been applied: the message says so, keeps the
# sent / not-sent list and the way on, and the error keeps its class (its exit code)
from nas.errors import Unreachable  # noqa: E402
for step, want in (("setup", "if Cluster setup went through, nas mail setup --domain example.org --hostname "
                             "mail.example.org --resume --yes sends the rest"),
                   ("IMAP_POP3", "send the remaining steps with: nas mail setup --domain example.org")):
    s = MailSession()
    s.initialized = s.clustered = False
    s.domains = []
    real = s.call
    s.call = (lambda real: lambda a, m, params=None, version=None, timeout=None: (_ for _ in ()).throw(
        Unreachable("timed out")) if step in (a + " " + m) else real(a, m, params, version, timeout))(real)
    e = raises(Unreachable, run, s, "setup", "--domain", "example.org", "--yes", want="no answer (timed out)")
    assert "it may have been applied on the NAS (sent before it: CreateWizard env_check, CreateWizard " \
           "get_node_weight" in str(e) and want in str(e) and "not sent:" in str(e), str(e)
    assert type(e) is Unreachable and e.exit_code == 6
    if step == "setup":
        assert "if not: MailPlus Server's wizard undoes a failed setup with Cluster cleanup" in str(e), str(e)
# --resume needs a healthy, initialized cluster, checked again after the confirmation
s = MailSession()
s.domains = []
s.cluster_healthy = False
raises(NasError, run, s, "setup", "--domain", "example.org", "--resume", want="cluster_is_health true")
s.cluster_healthy, s.initialized = True, False
raises(NasError, run, s, "setup", "--domain", "example.org", "--resume", want="plusserver_initialized true")
s.initialized = True
lines, data, rc = run(s, "setup", "--domain", "example.org", "--resume", "--dry-run")
assert any("default SMTP and IMAP/POP3 settings again" in l for l in lines), lines
real = s.call


def unhealthy_after_plan(a, m, params=None, version=None, timeout=None):
    r = real(a, m, params, version, timeout)
    if m == "check_health":
        s.cluster_healthy = False  # changes while the plan waits for a yes
    return r


s.call = unhealthy_after_plan
raises(NasError, run, s, "setup", "--domain", "example.org", "--resume", "--yes", want="cluster_is_health true")
assert writes(s) == [], writes(s)
s = MailSession()
s.initialized = s.clustered = False
s.env_check_answer = {"has_fail": True}
raises(NasError, run, s, "setup", "--domain", "example.org", "--yes", want="env_check answered has_fail")
assert [m for _, m in writes(s)] == ["env_check", "get_node_weight"] and not s.clustered, writes(s)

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
s2 = MailSession()  # an existing dotted selector is kept as it is; only a new --selector is checked
s2.dkim[1].update(dkim_public_key="AB", dkim_selector="2026.mail", enable_dkim_sign=True, dkim_sign_key_length=2048)
_, data2, rc2 = run(s2, "dkim", "example.com", "--disable", "--yes")
assert rc2 == 0 and params(s2, "set_security") == [{"domain_id": 1, "enable_dkim_sign": False,
                                                   "dkim_selector": "2026.mail"}], params(s2, "set_security")
for bad in ("a..b", "x-", "x_y", "a" * 64):
    raises(NasError, run, s2, "dkim", "example.com", "--selector", bad, want="--selector")
assert run(s2, "dkim", "example.com", "--selector", "s1.example", "--dry-run")[1]["calls"][0]["params"][
    "dkim_selector"] == "s1.example"
assert any("NOTE: a new key replaces the published one" in l for l in lines), lines
assert mailcfg.dkim_record("example.com", "k", "-----BEGIN PUBLIC KEY-----\nAB\nCD\n-----END PUBLIC KEY-----\n")[
    "value"] == "v=DKIM1; k=rsa; p=ABCD"
assert mailcfg.dkim_record("example.com", "k", '"v=DKIM1; k=rsa;" "p=AB"')["value"] == "v=DKIM1; k=rsa; p=AB"

# --- anti-spam, anti-virus, postscreen: read-modify-write in the UI's shapes ------------------------------------------
# The settings dialogs send the whole object they read (engine objects included) with the change applied.
s = MailSession()
lines, data, rc = run(s, "antispam", "on", "--yes")
p = s.set_spam_params
assert rc == 0 and s.spam["enable"] is True and p["spamassassin"]["enable"] is True, (lines, p)
assert p["enable_postscreen"] is False and p["enable_greylist"] is False and p["spamassassin"]["rspamd"] == {"db_version": 1}
assert p["spamassassin"]["required_score"] == 5 and p["spamassassin"]["bitdefender_spam_types"] == ["spam"]
assert p["spamassassin"] == dict(MailSession().spam, enable=True), p["spamassassin"]
lines, data, rc = run(s, "postscreen", "on", "--yes")
assert rc == 0 and s.set_spam_params == {"enable_postscreen": True, "enable_greylist": False} and s.spam["enable"]
lines, data, rc = run(s, "antivirus", "on", "--yes")
assert rc == 0 and s.av["enable"] is True and "engine starting" in lines[-1], lines
sent = params(s, "set_antivirus")[0]["anti_virus"]
assert sent == dict(MailSession().av, enable=True) and sent["clamav"] == {"engine_version": ""}, sent
assert run(s, "antivirus", "on")[0][0] == "anti-virus is on already; nothing to do"
lines, data, rc = run(s, "antispam", "off")
assert rc == 3 and s.spam["enable"] is True, "no --yes: nothing sent"
raises(NasError, run, s, "postscreen", "maybe", want="usage: nas mail postscreen on|off")
# the settings are read again after the confirmation: what changed meanwhile is kept, not overwritten by the plan
s = MailSession()
real_call = s.call


def changed_meanwhile(api, method, params=None, version=None, timeout=None):
    if method == "set_spam" and params.get("spamassassin", {}).get("required_score") == 5:
        raise AssertionError("sent the settings of the plan, not a fresh read")
    r = real_call(api, method, params, version, timeout)
    if method == "get_spam":
        s.spam["required_score"] = 7  # someone changes it in DSM after the plan was read
    return r


s.call = changed_meanwhile
lines, data, rc = run(s, "antispam", "on", "--yes")
assert rc == 0 and s.spam["required_score"] == 7 and data["calls"][0]["params"]["spamassassin"]["required_score"] == 7
assert "required_score\": 5" in "\n".join(lines), "the plan showed what was read first"
s.call = real_call
s = MailSession()
del s.spam["spam_engine"]  # an answer that is not the object this tool knows is not sent back
raises(NasError, run, s, "antispam", "on", "--yes", want="answered without spam_engine")
assert writes(s) == []
lines, data, rc = run(s, "postscreen", "on", "--yes")  # postscreen needs only the two keys it sends
assert rc == 0 and s.set_spam_params == {"enable_postscreen": True, "enable_greylist": False}, s.set_spam_params
del s.spam["enable_greylist"]
raises(NasError, run, s, "postscreen", "off", "--yes", want="answered without enable_greylist")
s = MailSession()
del s.general["max_recipients"]
raises(NasError, run, s, "hostname", "mx.example.com", "--yes", want="answered without max_recipients")
assert writes(s) == []
s = MailSession()
real_call = s.call


def banner_meanwhile(api, method, params=None, version=None, timeout=None):
    r = real_call(api, method, params, version, timeout)
    if method == "get" and api.endswith("SMTP.General"):
        s.general["banner"] = "changed meanwhile"
    return r


s.call = banner_meanwhile
lines, data, rc = run(s, "hostname", "mx.example.com", "--yes")
assert rc == 0 and params(s, "set")[-1]["banner"] == "changed meanwhile" and s.general["hostname"] == "mx.example.com"

# --- inbound checks: the whole authentication object back, DMARC needs SPF and DKIM ------------------------------
s = MailSession()
lines, data, rc = run(s, "verify")
assert rc == 0 and (data["spf"], data["dkim"], data["dmarc"]) == (True, False, False) and writes(s) == [], data
assert lines[0].startswith("SPF    check on incoming mail: on") and any("need SPF and DKIM" in l for l in lines), lines
assert run(s, "verify", "dkim")[1]["dkim"] is False
raises(NasError, run, s, "verify", "dmarc", "on", "--yes", want="DMARC checks need SPF and DKIM checks on")
lines, data, rc = run(s, "verify", "dkim", "on")
assert rc == 3 and not data["applied"] and writes(s) == [], "no --yes: nothing sent"
assert data["calls"][0]["params"] == {"authentication": dict(MailSession().auth, enable_dkim=True)}, data["calls"]
lines, data, rc = run(s, "verify", "dkim", "on", "--yes")
assert rc == 0 and data["applied"] and s.auth["enable_dkim"] and data["after"] == {"spf": True, "dkim": True,
                                                                                    "dmarc": False}, data
lines, data, rc = run(s, "verify", "dmarc", "on", "--yes")
assert rc == 0 and s.auth["enable_dmarc"] and params(s, "set_authentication")[-1] == {
    "authentication": dict(MailSession().auth, enable_dkim=True, enable_dmarc=True)}, params(s, "set_authentication")
assert run(s, "verify", "dmarc", "on")[0][0] == "DMARC check is on already; nothing to do"
lines, data, rc = run(s, "verify", "spf", "off", "--dry-run")  # SPF off takes DMARC with it, as the UI does
assert rc == 0 and data["also_off"] == ["dmarc"] and any("turns DMARC checks off too" in l for l in lines), lines
assert data["calls"][0]["params"]["authentication"]["enable_dmarc"] is False and s.auth["enable_spf"]
lines, data, rc = run(s, "verify", "spf", "off", "--yes")
assert rc == 0 and (s.auth["enable_spf"], s.auth["enable_dmarc"], s.auth["enable_dkim"]) == (False, False, True), s.auth
# read again after the confirmation: a change made meanwhile is kept
s = MailSession()
real_auth = s.call


def min_length_meanwhile(api, method, params=None, version=None, timeout=None):
    r = real_auth(api, method, params, version, timeout)
    if method == "get_authentication":
        s.auth["dkim_key_min_length"] = 2048
    return r


s.call = min_length_meanwhile
lines, data, rc = run(s, "verify", "dkim", "on", "--yes")
assert rc == 0 and params(s, "set_authentication")[0]["authentication"]["dkim_key_min_length"] == 2048
s = MailSession()
del s.auth["enable_dmarc"]
raises(NasError, run, s, "verify", "spf", "off", "--yes", want="answered without enable_dmarc")
assert writes(s) == []
for bad in (("verify", "arc"), ("verify", "spf", "maybe"), ("verify", "spf", "on", "x")):
    raises(NasError, run, MailSession(), *bad, want="usage: nas mail verify")
raises(NasError, run, MailSession(), "verify", "spf", "--dry-run", want="verify does not take --dry-run")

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
                  "status": "complete", "status_detail": "", "timestamp": int(time.time())})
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
s.domains[0]["name"] = "example.com\n-oQ/tmp"  # the default sender is checked like --from
raises(NasError, run, s, "send-test", "bob@example.com", "--stage-dir", "/x", want="the default sender")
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
        elif name == "stray.example.com":  # first a datagram for another query, then the answer
            u.sendto(struct.pack(">H", struct.unpack(">H", q[:2])[0] ^ 1) + answer(q, [])[2:], addr)
            u.sendto(answer(q, ZONE[("mail.example.com", 1)]), addr)
        else:
            u.sendto(answer(q, ZONE.get((name, qt), []), truncate=name.startswith(("big.", "slow."))), addr)


def tcp_one(c):
    n = struct.unpack(">H", c.recv(2))[0]
    q = c.recv(n)
    if lookup(q)[0].startswith("slow."):  # answers one byte, then nothing: the lookup's deadline ends it
        c.sendall(b"\x00")
        time.sleep(3)
    else:
        a = answer(q, ZONE.get(lookup(q), []))
        c.sendall(struct.pack(">H", len(a)) + a)
    c.close()


def serve_tcp():
    while True:
        c, _ = tcp.accept()
        threading.Thread(target=tcp_one, args=(c,), daemon=True).start()


threading.Thread(target=serve_udp, daemon=True).start()
threading.Thread(target=serve_tcp, daemon=True).start()
q = lambda n, t: dnsq.query(n, t, "127.0.0.1", 2, port)  # noqa: E731
assert q("mail.example.com", "A") == ["192.0.2.7"]
assert q("example.com", "MX") == [{"preference": 10, "exchange": "mail.example.com"}]
assert q("example.com", "TXT") == ["v=spf1 ip4:192.0.2.7 mx ~all", "other"]
assert q("big.example.com", "TXT") == ["v=DKIM1; k=rsa; p=" + "A" * 200 + "B" * 100], "TC -> TCP, strings joined"
assert q("7.2.0.192.in-addr.arpa", "PTR") == ["mail.example.com"] and q("nx.example.com", "A") == []
assert dnsq.reverse_name("192.0.2.7") == "7.2.0.192.in-addr.arpa"
assert q("stray.example.com", "A") == ["192.0.2.7"], "a datagram for another query is skipped"
t0 = time.monotonic()
try:
    dnsq.query("slow.example.com", "TXT", "127.0.0.1", 1.0, port)
    raise AssertionError("a TCP answer that never ends was accepted")
except dnsq.DnsError:
    assert time.monotonic() - t0 < 2.5, "the whole lookup is bounded by its timeout"
for bad in ("a..b.example.com", "\udcff.example.com", "x" * 64 + ".example.com"):
    try:
        dnsq.query(bad, "A", "127.0.0.1", 0.5, port)
        raise AssertionError(bad)
    except dnsq.DnsError:
        pass


# malformed answers are a DnsError, never a crash (struct.error, AddressValueError, IndexError)
def msg(rrs, flags=0x8180, qname=b"\x07example\x03com\x00", qtype=1, tid=7, ancount=None):
    head = struct.pack(">HHHHHH", tid, flags, 1, len(rrs) if ancount is None else ancount, 0, 0)
    body = qname + struct.pack(">HH", qtype, 1)
    for rtype, rdata, rdlen in rrs:
        body += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 60, len(rdata) if rdlen is None else rdlen) + rdata
    return head + body


for m, qt in ((msg([(1, b"\xc0\x00\x02", None)]), 1),           # A with 3 bytes
              (msg([(28, b"\x00" * 4, None)]), 1),               # AAAA with 4 bytes
              (msg([(15, b"\x00\x0a", None)], qtype=15), 15),     # MX without a name
              (msg([(1, b"\xc0\x00", 4)]), 1),                    # rdlength past the end
              (msg([(16, b"\x09abc", None)], qtype=16), 16),       # TXT string longer than its record
              (msg([], ancount=1), 1),                            # a record that is not there
              (msg([]) [:15], 1)):                                # cut inside the question
    try:
        dnsq.parse(m, 7, qt, "example.com")
        raise AssertionError(m)
    except dnsq.DnsError:
        pass
for m in (msg([], flags=0x0100), msg([], qtype=16), msg([], qname=b"\x05other\x03com\x00"), msg([], tid=8)):
    try:
        dnsq.parse(m, 7, 1, "example.com")
        raise AssertionError(m)
    except dnsq.DnsError as e:  # a query, another question or another id: not this answer
        assert isinstance(e, dnsq._Mismatch), e
assert dnsq.parse(msg([(1, bytes([192, 0, 2, 9]), None)]), 7, 1, "EXAMPLE.com.") == (["192.0.2.9"], False)
# REFUSED / SERVFAIL without the question section: reported as that rcode (same id and QR), not waited out
for rcode in (1, 2, 5):
    try:
        dnsq.parse(struct.pack(">HHHHHH", 7, 0x8180 | rcode, 0, 0, 0, 0), 7, 1, "example.com")
        raise AssertionError(rcode)
    except dnsq.DnsError as e:
        assert not isinstance(e, dnsq._Mismatch) and f"rcode {rcode}" in str(e), e
assert dnsq.parse(struct.pack(">HHHHHH", 7, 0x8183, 0, 0, 0, 0), 7, 1, "example.com") == ([], False)
for m in (struct.pack(">HHHHHH", 8, 0x8185, 0, 0, 0, 0), struct.pack(">HHHHHH", 7, 0x0105, 0, 0, 0, 0)):
    try:
        dnsq.parse(m, 7, 1, "example.com")
        raise AssertionError(m)
    except dnsq._Mismatch:
        pass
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
