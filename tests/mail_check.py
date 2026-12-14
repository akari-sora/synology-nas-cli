"""Offline checks of `nas mail`: status (one call per read in one session, each failure an entry in errors), MailPlus
Server not installed, queue / log / quarantine / reported / domains / users / aliases / license / diagnose / security, and the
writes (queue flush|delete, quarantine release|delete, antispam-update): IDs resolved against a fresh list and sent
back as DSM listed them, dry run and --no-input send no write, --yes applies and reads back. The DSM side is
fakenas.MailSession."""
import json
import sys

import _env

from nas import cli, mail
from nas.errors import InputRequired, NasError, set_no_input
from fakenas import MailSession

mail.time.sleep = lambda s: None
_env.use_config({})
set_no_input(True)
MP = "SYNO.MailPlusServer."
READS = {"list", "get", "get_spam", "initial_check", "check_health", "check", "mailserver_check", "get_user_limit",
         "get_active_user_num", "list_active_member", "get_threat_info", "get_anti_spam_update_status"}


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
    return [(a, m) for a, m, _, _ in s.sent if m not in READS]


# status: one call_many, an explicit version on every call
s = MailSession()
lines, data, rc = run(s)
assert rc == 0 and data["installed"] and data["initialized"] is True and data["problems"] == [] and data["errors"] == {}, data
assert all(v is not None for _, _, v, _ in s.sent), s.sent
assert len(s.sent) == 14 and len({a for a, _, _, _ in s.sent}) >= 13, s.sent
assert data["package"] == {"version": "4.1.2-31787", "status": "running"}, data["package"]
assert data["smtp"]["hostname"] == "mail.example.com" and data["smtp"]["smtp_port"] == 25 and data["queue_total"] == 2
assert data["license"] == {"limit": 5, "active": 1} and data["domains"][0] == {
    "id": 1, "name": "example.com", "is_primary": True, "user_num": 2}, data
assert data["security"]["threat_count"]["spam"] == 3 and data["diagnosis"][1] == {"key": "enable_dkim", "status": "warning"}
assert any(l.startswith("Diagnosis        1 good, enable_dkim warning") for l in lines), lines
assert any("POP3 off" in l for l in lines) and any(l.startswith("Licenses         1 of 5") for l in lines), lines
# a read that fails is a field, not a crash; exit 1
s = MailSession()
s.fail[("Diagnosis", "mailserver_check")] = 5566
s.fail[("Cluster", "check_health")] = 105
lines, data, rc = run(s, "status")
assert rc == 1 and data["diagnosis"] is None and data["cluster_healthy"] is None and set(data["errors"]) == {
    "diagnosis", "cluster"}, data
assert "code 5566: missing or invalid parameters (MailPlus Server)" in data["errors"]["diagnosis"] and data["smtp"]["hostname"] == "mail.example.com"
assert any(l.startswith("could not read diagnosis (SYNO.MailPlusServer.Diagnosis mailserver_check)") for l in lines)
# not installed
s = MailSession()
s.installed = False
lines, data, rc = run(s, "status")
assert rc == 1 and data["installed"] is False and "nas pkg install MailPlus-Server" in data["problems"][0], data
raises(NasError, run, s, "queue", want="MailPlus Server is not installed or not running")
# stopped package and problems
s = MailSession()
s.pkg_status = "stop"
assert "nas pkg start MailPlus-Server" in run(s)[1]["problems"][0]

# queue
s = MailSession()
lines, data, rc = run(s, "queue")
assert data["total"] == 2 and [i["id"] for i in data["items"]] == ["4B1F2C0A9", "7D3E5A11C"] and rc == 0, data
assert lines[1].startswith("4B1F2C0A9") and "reason=connect to mx.example.net" in lines[1], lines
assert run(s, "queue", "--limit", "1", "--offset", "1")[1]["items"][0]["id"] == "7D3E5A11C"

# writes: without --yes and without a terminal -> plan, exit 3, nothing sent
s = MailSession()
lines, data, rc = run(s, "queue", "delete", "7D3E5A11C")
assert rc == InputRequired.exit_code and not data["applied"] and writes(s) == [], (rc, data, s.sent)
assert data["params"] == {"queue_list": ["7D3E5A11C"]} and "Not applied: add --yes" in lines[-1], (data, lines)
assert "dave@example.org" in "\n".join(lines) and "removed from the queue and not delivered" in "\n".join(lines)
# --dry-run beats --yes / NAS_YES (what MCP sends for confirm: false)
lines, data, rc = run(s, "queue", "delete", "7D3E5A11C", "--dry-run", "--yes")
assert rc == 0 and data["dry_run"] and not data["applied"] and writes(s) == [] and lines[-1].startswith("Dry run")
# unknown IDs stop before anything is sent; IDs or --all, not both
raises(NasError, run, s, "queue", "delete", "NOPE", "--yes", want="not in the mail queue: NOPE")
raises(NasError, run, s, "queue", "delete", "7D3E5A11C", "--all", "--yes", want="IDs or --all, not both")
raises(NasError, run, s, "queue", "delete", "--yes", want="usage: nas mail queue delete")
raises(NasError, run, s, "queue", "frob", want="usage: nas mail queue")
raises(NasError, run, s, "domains", "--all", want="nas mail domains does not take --all; nothing was sent")
# an option that does not belong to the action stops it (queue delete --all --since 1h is not "every message")
for argv, want in ((("queue", "delete", "--all", "--since", "1h", "--yes"), "queue delete does not take --since"),
                   (("queue", "flush", "4B1F2C0A9", "--limit", "5", "--yes"), "queue flush does not take --limit"),
                   (("quarantine", "virus", "release", "41", "--offset", "0", "--yes"), "does not take --offset"),
                   (("antispam-update", "--domain", "x", "--yes"), "antispam-update does not take --domain"),
                   (("log", "--offset", "3"), "log does not take --offset"), (("status", "--limit", "5"), "status"),
                   (("queue", "--timeout", "60"), "queue does not take --timeout"),
                   (("users", "--dry-run"), "users does not take --dry-run")):
    raises(NasError, run, s, *argv, want=want)
assert writes(s) == []
# --yes: sent with DSM's IDs, read back
lines, data, rc = run(s, "queue", "delete", "7D3E5A11C", "--yes")
assert rc == 0 and data["applied"] and data["still_queued"] == [] and writes(s) == [(MP + "Queue", "delete")], data
assert [q["id"] for q in s.queue] == ["4B1F2C0A9"] and "deleted 1 of 1" in lines[-1], lines
lines, data, rc = run(s, "queue", "flush", "4B1F2C0A9", "--yes")
assert rc == 0 and data["still_queued"] == ["4B1F2C0A9"] and "retry 1 message(s); 1 still queued" in lines[-1], lines
lines, data, rc = run(s, "queue", "flush", "--all", "--yes")
assert rc == 0 and data["method"] == "flush_all" and data["params"] == {} and data["count"] == 1, data
lines, data, rc = run(s, "queue", "delete", "--all", "--dry-run")
assert "Plan: delete all 1 queued message(s)" in lines[0] and writes(s)[-1] == (MP + "Queue", "flush_all"), lines
lines, data, rc = run(s, "queue", "delete", "--all", "--yes")
assert rc == 0 and s.queue == [] and writes(s)[-1] == (MP + "Queue", "delete_all"), (data, s.sent[-3:])
lines, data, rc = run(s, "queue", "delete", "--all", "--yes")
assert rc == 0 and "The queue is empty" in lines[0] and writes(s)[-1] == (MP + "Queue", "delete_all")
assert len(writes(s)) == 4

# --all needs --yes typed on the command line: NAS_YES, config assume_yes and a yes at the prompt are not enough
import os  # noqa: E402
s = MailSession()
os.environ["NAS_YES"] = "1"
for verb in ("flush", "delete"):
    lines, data, rc = run(s, "queue", verb, "--all")
    assert rc == InputRequired.exit_code and not data["applied"] and writes(s) == [], (verb, rc, data)
    assert "add --yes to this command line" in lines[-1] and data["count"] == 2, lines
assert run(s, "queue", "delete", "7D3E5A11C")[1]["applied"], "NAS_YES still applies a write by ID"
del os.environ["NAS_YES"]
s = MailSession()
_env.use_config({"assume_yes": True})
assert run(s, "queue", "delete", "--all")[2] == InputRequired.exit_code and writes(s) == []
_env.use_config({})
_confirm, mail._confirm = mail._confirm, lambda q: True  # someone answers y at the prompt
set_no_input(False)
lines, data, rc = run(s, "queue", "delete", "--all")
assert rc == InputRequired.exit_code and writes(s) == [] and len(s.queue) == 2, (rc, lines)
mail._confirm = _confirm
set_no_input(True)
lines, data, rc = run(s, "queue", "flush", "--all", "--yes")
assert rc == 0 and data["applied"] and writes(s) == [(MP + "Queue", "flush_all")], data
lines, data, rc = run(s, "--yes", "queue", "delete", "--all")  # --yes anywhere on the line counts
assert rc == 0 and data["applied"] and s.queue == [] and writes(s)[-1] == (MP + "Queue", "delete_all"), data

# log: newest first, --since as a JSON string (a bare number is ignored by DSM), control characters escaped
s = MailSession()
lines, data, rc = run(s, "log")
assert [e["log_id"] for e in data["entries"]] == [5, 4, 3, 2, 1] and data["total"] == 5, data
assert "\x1b" not in "\n".join(lines) and "report 3\\x1b[31m" in "\n".join(lines), lines
assert "alice@example.com -> bob@example.com" in lines[1], lines
lines, data, rc = run(s, "log", "--since", "1797000180", "--limit", "2")
sent = [p for a, m, _, p in s.sent if a == MP + "Audit.TransactionLog"][-1]
assert sent["time_from"] == '"1797000180"' and [e["log_id"] for e in data["entries"]] == [5, 4], (sent, data)
# an oldest-first answer with more than one page: the last page is read
s = MailSession()
lines, data, rc = run(s, "log", "--limit", "2")
assert [e["log_id"] for e in data["entries"]] == [5, 4], data
assert [p["offset"] for a, m, _, p in s.sent if a == MP + "Audit.TransactionLog"] == [0, 3], s.sent
s = MailSession()
assert [e["log_id"] for e in run(s, "log", "--limit", "1")[1]["entries"]] == [5], "one entry: the newest"
s.log.reverse()  # newest first from DSM
assert [e["log_id"] for e in run(s, "log", "--limit", "1")[1]["entries"]] == [5]
assert [p["offset"] for a, m, _, p in s.sent if a == MP + "Audit.TransactionLog"][-1] == 0
assert mail._since("2h") > mail._since("1d") and mail._since("2026-12-14") > 0
raises(NasError, mail._since, "yesterday", want="--since 'yesterday'")

# quarantine and reported
s = MailSession()
lines, data, rc = run(s, "quarantine")
assert [x["kind"] for x in data["lists"]] == ["virus", "content", "moderation"] and rc == 0, data
assert data["lists"][0]["items"][0]["virus"] == "EICAR-Test" and "EICAR-Test" in lines[1], lines
s.fail[("Security.MCPQuarantine", "list")] = 105
lines, data, rc = run(s, "quarantine")
assert rc == 1 and data["lists"][1]["error"].startswith("code 105") and data["lists"][0]["total"] == 1
raises(NasError, run, s, "quarantine", "spam", want="unknown quarantine 'spam'")
lines, data, rc = run(s, "quarantine", "virus", "release", "41")
assert rc == 3 and writes(s) == [] and data["params"] == {"mail_uid_list": [41]}, data
raises(NasError, run, s, "quarantine", "virus", "delete", "42", "--yes", want="not in the virus quarantine: 42")
lines, data, rc = run(s, "quarantine", "virus", "release", "41", "--yes")
assert rc == 0 and data["applied"] and writes(s) == [(MP + "Security.VirusQuarantine", "release")], s.sent[-3:]
assert [v for a, m, v, _ in s.sent if m == "release"] == [2] and "released 1 of 1" in lines[-1], lines
lines, data, rc = run(s, "reported")
assert [x["kind"] for x in data["lists"]] == ["spam", "ham"] and data["lists"][0]["total"] == 1, data
assert run(s, "reported", "ham")[1]["lists"][0]["kind"] == "ham"
raises(NasError, run, s, "reported", "eggs", want="usage: nas mail reported")

# domains, users, aliases, license, diagnose, security
s = MailSession()
assert run(s, "domains")[1]["domains"][0]["name"] == "example.com"
lines, data, rc = run(s, "users")
assert data["users"][0] == {"domain_id": 1, "domain": "example.com", "id": 1026, "name": "alice",
                            "is_activated": True, "role": "user", "aliases": ["info"]}, data
assert data["users"][1]["is_activated"] is False and "NO" in lines[2], lines
assert run(s, "users", "--domain", "example.com")[1] == data and run(s, "users", "--domain", "1")[1] == data
raises(NasError, run, s, "users", "--domain", "example.org", want="no mail domain 'example.org' (have: example.com (1))")
lines, data, rc = run(s, "aliases")
assert data["aliases"][0]["alias"] == "sales" and data["aliases"][0]["domain"] == "example.com", data
lines, data, rc = run(s, "license")
assert data == {"limit": 5, "active": 1, "members": [{"name": "1026", "type": "alice"}]} and "alice" in lines[1], data
lines, data, rc = run(s, "diagnose")
assert rc == 1 and data["not_good"] == ["enable_dkim"] and lines[-1] == "1 of 2 good", (lines, data)
lines, data, rc = run(s, "security")
assert rc == 0 and data["anti_spam"]["enable"] is False and data["anti_spam_update_status"] == "none", data
assert "report_spam_account" not in json.dumps(data) and data["threats"]["threat_count"]["virus"] == 1
raises(NasError, run, s, "license", "x", want="takes no further arguments")
assert writes(s) == []

# antispam-update: plan, then applied and polled until the status is final
s = MailSession()
lines, data, rc = run(s, "antispam-update", "--dry-run")
assert rc == 0 and writes(s) == [] and data["status_before"] == "none", data
lines, data, rc = run(s, "antispam-update", "--yes")
assert rc == 0 and data["applied"] and data["statuses"] == ["updating", "success"] and data["finished"], data
assert writes(s) == [(MP + "Security", "update_anti_spam")] and "none" not in lines[-1], lines
# review fixes: a read-back that fails keeps applied: true; a timeout on one status read is an entry in errors and a
# sign-in failure still stops; the status reads stay within a budget; one missing quarantine API is a per-kind error;
# a string recipient is one recipient; items without an id never match; only in-progress states keep the poll going
from nas.errors import AuthFailed  # noqa: E402


def wrap(s, fn):
    real = s.call

    def call(api, method, params=None, version=None, timeout=None):
        return fn(real, api, method, params, version, timeout)
    s.call = call


s = MailSession()
wrap(s, lambda real, a, m, p, v, t: (_ for _ in ()).throw(NasError(a + ": timed out")) if m == "list" and any(
    x == "delete" for _, x, _, _ in s.sent) else real(a, m, p, v, t))
lines, data, rc = run(s, "queue", "delete", "7D3E5A11C", "--yes")
assert rc == 1 and data["applied"] and "timed out" in data["verify_error"] and "list it again" in lines[-1], (lines, data)
seen_timeouts = []


def slow(real, a, m, p, v, t):
    seen_timeouts.append(t)
    if m == "mailserver_check":
        raise NasError(a + ": timed out after 60 s")
    return real(a, m, p, v, t)


s = MailSession()
wrap(s, slow)
lines, data, rc = run(s, "status")
assert rc == 1 and set(data["errors"]) == {"diagnosis"} and "timed out" in data["errors"]["diagnosis"], data
assert data["smtp"]["hostname"] == "mail.example.com" and all(0 < x <= 60 for x in seen_timeouts), seen_timeouts
s = MailSession()
wrap(s, lambda real, a, m, p, v, t: (_ for _ in ()).throw(AuthFailed("DSM login failed")))
raises(AuthFailed, run, s, "status", want="login failed")
mail.STATUS_BUDGET, _budget = 0, mail.STATUS_BUDGET
s = MailSession()
lines, data, rc = run(s, "status")
assert rc == 1 and s.sent == [] and len(data["errors"]) == 14 and data["errors"]["init"].startswith("skipped"), data
mail.STATUS_BUDGET = _budget
s = MailSession()
s.quarantine.pop("Security.ModerationQuarantine")
real_handle = s.handle
s.handle = lambda a, m, v, p: ({"ok": False, "noapi": True} if a.endswith("ModerationQuarantine") else
                               real_handle(a, m, v, p))
lines, data, rc = run(s, "quarantine")
assert rc == 1 and data["lists"][0]["total"] == 1 and "not registered" in data["lists"][2]["error"], data
s = MailSession()
s.log[-1]["ori_rcpt"], s.log[-1]["sec_event"] = "bob@example.com", "spam"
lines = run(s, "log")[0]
assert "-> bob@example.com " in lines[1] and "security: spam" in lines[1], lines[1]
assert mail._resolve([{"id": None, "x": 1}, {"id": "A"}], ["A"], "id", "q") == [{"id": "A"}]
raises(NasError, mail._resolve, [{"id": None}], ["None"], "id", "q", want="not in q: None")
assert not mail._BUSY.search("warning") and not mail._BUSY.search("nothing") and not mail._BUSY.search("success")
assert mail._BUSY.search("updating") and mail._BUSY.search("rule_update_running")


class Endless:  # every page full: the read stops at MAX_ITEMS whatever --limit says
    calls = 0

    def call(self, api, method, params=None, version=None, timeout=None):
        Endless.calls += 1
        return {"ok": True, "data": {"items": [{"id": "x"}] * params["limit"], "total": 10 ** 9}}


assert len(mail._fetch(Endless(), mail.QUEUE, 1, "items", limit=10 ** 7)[0]) == mail.MAX_ITEMS
assert Endless.calls == mail.MAX_ITEMS // mail.PAGE, Endless.calls
s = MailSession()
s.pkg_status = None
assert "not reported as running (no status)" in run(s)[1]["problems"][0]
print(f"mail checks ok (python {sys.version.split()[0]})")
