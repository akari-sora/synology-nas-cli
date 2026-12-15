"""Offline checks of `nas firewall` and `nas security` against fakenas.FakeNas: the firewall list, a custom allow rule
added to global and removed again with every other rule kept as read, the profile applied (set, Apply start, status,
stop) and read back, the lockout check (a change that would drop the address DSM sees for this session, or an address
that cannot be told, waits for --force-firewall), dry runs that send nothing; AutoBlock, account protection and
trusted proxies: plan, settings sent back as read with the change, read back."""
import contextlib
import copy
import io
import sys

import _env

from nas import cli, incident, security
from nas.errors import NasError, set_no_input
from fakenas import FakeNas, FakeSession

_env.use_config({})
set_no_input(True)
WRITES = {("SYNO.Core.Security.Firewall.Profile", "set"), ("SYNO.Core.Security.Firewall.Profile.Apply", "start"),
          ("SYNO.Core.Security.AutoBlock", "set"), ("SYNO.Core.SmartBlock", "set"),
          ("SYNO.Core.Security.DSM.Proxy", "set")}
LAN_RULE = {"enable": True, "log": False, "name": "", "policy": "allow", "port_direction": "destination",
            "port_group": "all", "ports": "all", "protocol": "all", "source_ip": "192.0.2.0/255.255.255.0",
            "source_ip_group": "netmask"}


def nas_with(fw_on=True, lan_rule=True):
    n = FakeNas()
    n.st["fw_on"] = fw_on
    n.st["profile"]["eth0"]["policy"] = "drop"
    n.st["profile"]["pppoe"]["policy"] = "drop"
    if lan_rule:
        n.st["profile"]["global"]["rules"].append(dict(LAN_RULE))
    return n


def run(n, *argv):
    out = io.StringIO()
    with contextlib.redirect_stderr(out):
        ns = cli.parse_args(list(argv))
        r = getattr(security, ns.cmd)(FakeSession(n), ns)
    return r[0], r[1], (r[2] if len(r) > 2 else 0)


def raises(exc, fn, *a, want=""):
    try:
        fn(*a)
    except exc as e:
        assert want in str(e), (want, str(e))
        return e
    raise AssertionError(f"{fn.__name__}{a} did not raise {exc.__name__}")


def writes(n):
    return [x for x in n.sent if x in WRITES]


# 1. list: on/off, the profile, each interface's policy and rules
n = nas_with()
lines, data, rc = run(n, "firewall")
assert rc == 0 and data["enabled"] and data["profile"] == "default" and set(data["interfaces"]) == {
    "global", "eth0", "pppoe"}, data
text = "\n".join(lines)
assert "eth0 (unmatched traffic: drop)" in text and "allow all ports (any protocol) from 192.0.2.0/255.255.255.0" in text, text
assert "allow ports 5001 (any protocol) from any" in text and not writes(n)

# 2. allow: plan, dry run, not confirmed, --yes: one rule appended to global, every other rule as read, applied
n = nas_with()
before = copy.deepcopy(n.st["profile"])
lines, data, rc = run(n, "firewall", "allow", "8080,8443,8080", "--name", "web", "--dry-run")
assert rc == 0 and data["dry_run"] and not writes(n), data
rule = data["rules"][0]
assert rule == {"enable": True, "log": False, "name": "web", "policy": "allow", "port_direction": "destination",
                "port_group": "custom", "ports": "8080,8443", "protocol": "tcp", "source_ip": "all",
                "source_ip_group": "all"}, rule
assert "only lets more traffic in" in "\n".join(lines)
lines, data, rc = run(n, "firewall", "allow", "8080,8443", "--name", "web")
assert rc == 3 and not writes(n) and "Not applied: add --yes" in lines[-1], lines
lines, data, rc = run(n, "firewall", "allow", "8080,8443", "--name", "web", "--yes")
assert rc == 0 and data["applied"] and data["problems"] == [], (lines, data)
prof = n.st["profile"]
assert prof["name"] == "default" and prof["global"]["rules"] == before["global"]["rules"] + [rule], prof["global"]
assert prof["eth0"] == before["eth0"] and prof["pppoe"] == before["pppoe"], prof
assert [x for x in n.sent if x[0].startswith("SYNO.Core.Security.Firewall.Profile") and x[1] != "get"] == [
    ("SYNO.Core.Security.Firewall.Profile", "set"), ("SYNO.Core.Security.Firewall.Profile.Apply", "start"),
    ("SYNO.Core.Security.Firewall.Profile.Apply", "status"), ("SYNO.Core.Security.Firewall.Profile.Apply", "stop")]
# a source network and udp; a name in use; bad ports, names and sources: nothing sent
lines, data, rc = run(n, "firewall", "allow", "51820", "--name", "wg", "--proto", "udp", "--from", "192.168.1.0/24",
                      "--yes")
assert rc == 0 and n.st["profile"]["global"]["rules"][-1]["source_ip"] == "192.168.1.0/255.255.255.0" and \
    n.st["profile"]["global"]["rules"][-1]["source_ip_group"] == "netmask" and \
    n.st["profile"]["global"]["rules"][-1]["protocol"] == "udp", n.st["profile"]["global"]
sent = len(writes(n))
raises(NasError, run, n, "firewall", "allow", "80", "--name", "web", want="exists on global")
raises(NasError, run, n, "firewall", "allow", "80,x", "--name", "a", want="port numbers 1-65535")
raises(NasError, run, n, "firewall", "allow", "70000", "--name", "a", want="port numbers 1-65535")
raises(NasError, run, n, "firewall", "allow", "80", want="--name NAME")
raises(NasError, run, n, "firewall", "allow", "80", "--name", "a;b", want="--name NAME")
raises(NasError, run, n, "firewall", "allow", "80", "--name", "a", "--from", "192.168.1.5/24", want="host bits")
raises(NasError, run, n, "firewall", "allow", "80", "--name", "a", "--from", "2001:db8::/32", want="IPv4 only")
raises(NasError, run, n, "firewall", "remove", "web", "--proto", "udp", want="go with nas firewall allow")
raises(NasError, run, n, "firewall", "list", "--name", "x", want="usage: nas firewall [list]")
raises(NasError, run, n, "firewall", "allow", want="usage: nas firewall allow")
assert len(writes(n)) == sent

# 3. remove: only that rule goes; not found (or on another interface) stops before anything is sent
lines, data, rc = run(n, "firewall", "remove", "web", "--yes")
assert rc == 0 and [r.get("name") for r in n.st["profile"]["global"]["rules"]] == ["", "wg"], n.st["profile"]["global"]
assert data["rules"][0]["ports"] == "8080,8443" and "rule removed" in lines[-1], lines
n.st["profile"]["eth0"]["rules"].append(dict(LAN_RULE, name="lan"))
raises(NasError, run, n, "firewall", "remove", "lan", want="it is on eth0")
raises(NasError, run, n, "firewall", "remove", "nope", want="no rule named 'nope' in global")
assert len(writes(n)) == sent + 2

# 4. the lockout check: removing the rule that lets this session in waits for --force-firewall; with the firewall
# off, applying a profile whose policies drop this session waits too; an address that cannot be told waits
n = nas_with()
n.st["profile"]["global"]["rules"][-1]["name"] = "lan"
e = raises(NasError, run, n, "firewall", "remove", "lan", "--yes", want="would drop (or may drop) 192.0.2.50")
assert "on eth0 (DSM port 5001)" in str(e) and "override: --force-firewall" in str(e) and not writes(n), e
lines, data, rc = run(n, "firewall", "remove", "lan", "--yes", "--force-firewall")
assert rc == 0 and data["applied"] and "except on eth0 (--force-firewall)" in "\n".join(lines), lines
n = nas_with(fw_on=False, lan_rule=False)
raises(NasError, run, n, "firewall", "allow", "8080", "--name", "web", "--yes", want="would drop")
n = nas_with(fw_on=False)
lines, data, rc = run(n, "firewall", "allow", "8080", "--name", "web", "--yes")
assert rc == 0 and n.st["fw_on"] and data["firewall_was"] is False and data["client"] == "192.0.2.50", data
assert "applying the profile turns it on" in "\n".join(lines) and "stays reachable from it" in "\n".join(lines)
n = nas_with()
n.st["profile"]["global"]["rules"][-1]["name"] = "lan"
n.st["own_signin"] = [{"time": "2026/10/30 11:59:00", "descr": "User [ops] from [192.0.2.99] signed in to [DSM] "
                                                               "successfully via [password]"}]
raises(NasError, run, n, "firewall", "remove", "lan", "--yes", want="but this machine uses 192.0.2.50")
assert run(n, "--force", "firewall", "remove", "lan", "--yes")[2] == 0  # the global --force counts too
# a rule this tool cannot read (ports as a service group) decides nothing: counted as a possible drop
assert security._match({"port_group": "dsm", "ports": "dsm", "source_ip_group": "all"}, None, 5001) is None
import ipaddress  # noqa: E402
ip = ipaddress.ip_address("192.0.2.50")
assert security._match(dict(LAN_RULE, source_ip="192.0.2.40-192.0.2.60", source_ip_group="iprange"), ip, 5001)
assert not security._match(dict(LAN_RULE, ports="80,443", port_group="custom"), ip, 5001)
assert security._match(dict(LAN_RULE, ports="5000-5001", port_group="custom"), ip, 5001)
assert not security._match(dict(LAN_RULE, enable=False), ip, 5001)
# the read-back: a rule missing after the apply, a failed fresh sign-in
n = nas_with()
real = n.handle
n.handle = lambda api, method, p: real(api, method, p) if (api, method) != (
    "SYNO.Core.Security.Firewall.Profile", "set") else {"ok": True, "data": None}
lines, data, rc = run(n, "firewall", "allow", "8080", "--name", "alt", "--yes")
assert rc == 1 and "is not in global as planned" in data["problems"][0], data
n = nas_with()
incident.fresh_login_error = lambda s: "code 400"
lines, data, rc = run(n, "firewall", "allow", "8080", "--name", "alt", "--yes")
assert rc == 1 and "a fresh sign-in over the same origin failed: code 400" in data["problems"][0], data
incident.fresh_login_error = lambda s: None

# 5. security show: AutoBlock, its allow list, account protection, trusted proxies; a read that fails is listed
n = FakeNas()
n.st.update(ab=True, ab_allow={"192.0.2.0/255.255.255.0"}, proxies=["172.16.0.0/16"])
lines, data, rc = run(n, "security")
assert rc == 0 and data["autoblock"]["attempts"] == 10 and data["allow_list"] == ["192.0.2.0/255.255.255.0"], data
assert data["protection"]["enabled"] is False and data["trusted_proxies"] == ["172.16.0.0/16"], data
assert "AutoBlock: on, 10 failed sign-ins within 5 min" in lines[0] and "blocks never expire" in lines[0], lines
n.st["ab_list_broken"] = True
lines, data, rc = run(n, "security", "show")
assert rc == 1 and data["allow_list"] is None and "SYNO.Core.Security.AutoBlock.Rules list" in data["errors"][0]

# 6. autoblock: the object as read with the changes, read back; nothing to change; options with their action
n = FakeNas()
lines, data, rc = run(n, "security", "autoblock", "on", "--attempts", "5", "--within", "10", "--expire-days", "7")
assert rc == 3 and not writes(n), lines
lines, data, rc = run(n, "security", "autoblock", "on", "--attempts", "5", "--within", "10", "--expire-days", "7",
                      "--yes")
assert rc == 0 and data["applied"] and data["read_back"] == {"enable": True, "attempts": 5, "within_mins": 10,
                                                             "expire_day": 7}, data
sets = [x for x in n.sent if x == ("SYNO.Core.Security.AutoBlock", "set")]
assert len(sets) == 1 and "blocks expire after 7 day(s)" in lines[-2], lines
lines, data, rc = run(n, "security", "autoblock", "--attempts", "5", "--yes")
assert rc == 0 and not data["applied"] and "nothing to change" in lines[0], lines
lines, data, rc = run(n, "security", "autoblock", "off", "--dry-run")
assert rc == 0 and data["dry_run"] and data["after"]["enable"] is False and n.st["ab"] is True, data
raises(NasError, run, n, "security", "autoblock", "--attempts", "0", want="at least 1")
raises(NasError, run, n, "security", "autoblock", "maybe", want="usage: nas security autoblock")
raises(NasError, run, n, "security", "protection", "on", "--attempts", "3", want="go with nas security autoblock")
raises(NasError, run, n, "security", "show", "--dry-run", want="usage: nas security [show]")

# 7. account protection: the whole object as read plus enabled
n = FakeNas()
lines, data, rc = run(n, "security", "protection", "on", "--yes")
assert rc == 0 and n.st["smart"] == {"enabled": True, "trust_try": 10, "trust_minute": 1, "trust_lock": 30,
                                     "untrust_try": 5, "untrust_minute": 1, "untrust_lock": 30}, n.st["smart"]
raises(NasError, run, n, "security", "protection", want="usage: nas security protection on|off")

# 8. trusted proxies: add (CIDR or address), the same network again, remove, a public range needs --force
n = FakeNas()
lines, data, rc = run(n, "security", "trusted-proxy", "add", "172.16.0.0/16", "--yes")
assert rc == 0 and n.st["proxies"] == ["172.16.0.0/16"] and "X-Forwarded-For" in "\n".join(lines), lines
lines, data, rc = run(n, "security", "trusted-proxy", "add", "10.0.0.7", "--yes")
assert rc == 0 and n.st["proxies"] == ["172.16.0.0/16", "10.0.0.7"], n.st["proxies"]
lines, data, rc = run(n, "security", "trusted-proxy", "add", "172.16.0.0/16", "--yes")
assert rc == 0 and not data["applied"] and "nothing to change" in lines[0], lines
lines, data, rc = run(n, "security", "trusted-proxy", "remove", "172.16.0.0/16", "--yes")
assert rc == 0 and n.st["proxies"] == ["10.0.0.7"], n.st["proxies"]
raises(NasError, run, n, "security", "trusted-proxy", "remove", "10.0.0.0/8", want="is not a trusted proxy")
sets = len(writes(n))
for wide in ("8.8.8.0/24", "0.0.0.0/0", "0.0.0.0/1", "10.0.0.0/7", "2001:db8::/32"):
    raises(NasError, run, n, "security", "trusted-proxy", "add", wide, want="override: --force")
assert len(writes(n)) == sets
raises(NasError, run, n, "security", "trusted-proxy", "add", "172.16.0.1/16", want="host bits")
raises(NasError, run, n, "security", "trusted-proxy", "add", want="usage: nas security trusted-proxy")
assert run(n, "--force", "security", "trusted-proxy", "add", "8.8.8.0/24", "--dry-run")[1]["dry_run"]
# the setting is sent from a fresh read: an entry added while the plan waited is kept
n = FakeNas()
n.st["proxies"] = ["10.0.0.7"]
real_h = n.handle
reads = []


def concurrent(api, method, p):
    got = real_h(api, method, p)
    if (api, method) == ("SYNO.Core.Security.DSM.Proxy", "get"):
        reads.append(1)
        if len(reads) == 1:
            n.st["proxies"].append("10.0.0.8")  # someone else's change after our first read
    return got


n.handle = concurrent
lines, data, rc = run(n, "security", "trusted-proxy", "add", "172.16.0.0/16", "--yes")
assert rc == 0 and n.st["proxies"] == ["10.0.0.7", "10.0.0.8", "172.16.0.0/16"], n.st["proxies"]
# AutoBlock --expire-days also sends enable_expire (as incident fix does); a field DSM does not read back is named
n = FakeNas()
lines, data, rc = run(n, "security", "autoblock", "--expire-days", "3", "--yes")
assert rc == 0 and data["after"]["enable_expire"] is True and "not in the read-back: enable_expire" in lines[-1], lines

# 9. the lockout check and rules this tool cannot read: one that decides the same way before and after counts for
# nothing; removing the rule in front of it hands the decision to it, which is held back
n = nas_with()
n.st["profile"]["pppoe"]["rules"] = [{"enable": True, "policy": "allow", "port_direction": "destination",
                                      "port_group": "dsm", "ports": "dsm", "protocol": "all", "source_ip": "all",
                                      "source_ip_group": "all"}]
n.st["profile"]["eth0"]["policy"] = "allow"
n.st["profile"]["global"]["rules"].append(dict(LAN_RULE, name="other", source_ip="198.51.100.0/255.255.255.0"))
assert run(n, "firewall", "remove", "other", "--yes")[2] == 0  # the LAN rule still decides; pppoe's unchanged
n.st["profile"]["global"]["rules"][-1]["name"] = "lan"
raises(NasError, run, n, "firewall", "remove", "lan", "--yes", want="on pppoe (DSM port 5001)")
assert security._match(dict(LAN_RULE, port_direction="source"), ip, 5001) is None

# 10. the apply cut short after Apply start (e.g. the session dropped): what was sent and the rescue steps
n = nas_with()
real_a = n.handle
n.handle = lambda api, method, p: (_ for _ in ()).throw(NasError("HTTP to https://192.0.2.10:5001 failed: timeout")) \
    if (api, method) == ("SYNO.Core.Security.Firewall.Profile.Apply", "status") else real_a(api, method, p)
e = raises(NasError, run, n, "firewall", "allow", "8080", "--name", "web", "--yes",
           want="sent: SYNO.Core.Security.Firewall.Profile set and SYNO.Core.Security.Firewall.Profile.Apply start")
assert "may now be on with the new profile" in str(e) and incident.RESCUE in str(e), e
# --json --dry-run shows the profile that would be sent
lines, data, rc = run(nas_with(), "firewall", "allow", "8080", "--name", "web", "--dry-run")
assert data["calls"][0]["params"]["profile"]["global"]["rules"][-1]["name"] == "web", data["calls"][0]
print(f"firewall / security checks ok (python {sys.version.split()[0]})")
