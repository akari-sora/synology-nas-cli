"""`net static IFACE IP/PREFIX --gateway GW --dns DNS` and `net dhcp IFACE`: change a LAN interface's IPv4 setup.

Without --yes they print the plan. With --yes a root script (rootexec.run_as_root) runs on the NAS: it backs up
/etc/sysconfig/network-scripts/ifcfg-IFACE and /etc/sysconfig/network into /root/nas-cli-net-backup/<time>, runs
synonet, waits 20 s and checks from the NAS itself: the gateway answers ping and the default route goes through it.
If the check fails it returns the interface to DHCP (`synonet --dhcp`). The check and the revert do not depend on
this computer's connection; reading the result back tolerates the connection dropping while the NIC changes.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import urllib.parse

from . import config
from .backends import NasError
from .commands import _t, need, part

SYNONET = "/usr/syno/sbin/synonet"
IFCFG_DIR, NETWORK_FILE, BACKUP_DIR = "/etc/sysconfig/network-scripts", "/etc/sysconfig/network", "/root/nas-cli-net-backup"
WAIT = 20


def _backup() -> str:
    return f"""B={BACKUP_DIR}/$(date +%Y%m%d-%H%M%S)
mkdir -p "$B" && cp -p "{IFCFG_DIR}/ifcfg-$IF" {NETWORK_FILE} "$B/" || {{
  echo "backup failed: nothing changed"; echo "NET_RESULT backup_failed"; exit 2; }}
echo "backup: $B"
state() {{ echo "$1: $(ip -4 -o addr show dev "$IF" | awk '{{print $4}}' | tr '\\n' ' ')default via $(ip route | awk '$1=="default" {{print $3; exit}}')"; }}
state before
"""


def static_script(iface: str, ip: str, mask: str, gw: str, dns: str) -> str:
    q = shlex.quote
    return (f"IF={q(iface)}; IP={q(ip)}; MASK={q(mask)}; GW={q(gw)}; DNS={q(dns)}; SN={SYNONET}\n" + _backup() + f"""\
$SN --manual "$IF" "$IP" "$MASK"; echo "synonet --manual: $?"
$SN --set_gateway "$GW"; echo "synonet --set_gateway: $?"
$SN --set_dns "$DNS"; echo "synonet --set_dns: $?"
sleep {WAIT}
ok=1
ping -c 3 -W 2 "$GW" >/dev/null 2>&1 || {{ echo "check: gateway $GW does not answer ping"; ok=0; }}
ip route | awk -v gw="$GW" '$1=="default" && $2=="via" && $3==gw {{f=1}} END {{exit !f}}' || {{
  echo "check: no default route via $GW"; ok=0; }}
state after
if [ $ok = 1 ]; then echo "NET_RESULT ok"; exit 0; fi
echo "reverting $IF to DHCP"
$SN --dhcp "$IF"; echo "synonet --dhcp: $?"
sleep {WAIT}
state reverted
echo "NET_RESULT reverted"; exit 3
""")


def dhcp_script(iface: str) -> str:
    return (f"IF={shlex.quote(iface)}; SN={SYNONET}\n" + _backup() + f"""\
$SN --dhcp "$IF"; echo "synonet --dhcp: $?"
sleep {WAIT}
state after
if ip route | awk '$1=="default" {{f=1}} END {{exit !f}}'; then echo "NET_RESULT ok"; exit 0; fi
echo "check: no default route after DHCP"; echo "NET_RESULT no_default_route"; exit 3
""")


def _ifaces(s) -> tuple:
    r_if, r_net = s.call_many([{"api": "SYNO.Core.Network.Interface", "method": "list", "version": 1},
                               {"api": "SYNO.Core.Network", "method": "get", "version": 1}])
    netg, _ = part("SYNO.Core.Network", r_net)
    return need("SYNO.Core.Network.Interface", r_if) or [], netg or {}


def _state(i: dict, netg: dict) -> dict:
    return {"ip": i.get("ip"), "mask": i.get("mask"), "dhcp": bool(i.get("use_dhcp")), "status": i.get("status"),
            "gateway": netg.get("gateway"), "gateway_iface": (netg.get("gateway_info") or {}).get("ifname"),
            "dns": netg.get("dns_primary")}


def change(s, args):
    act, iface = args.action, args.iface
    if not iface or (act == "static" and (not args.address or not args.gateway or not args.dns)):
        raise NasError("usage: nas net static IFACE IP/PREFIX --gateway GW --dns DNS [--yes] | nas net dhcp IFACE [--yes]")
    ifaces, netg = _ifaces(s)
    cur = next((i for i in ifaces if i.get("ifname") == iface), None)
    if cur is None or cur.get("type") != "lan":
        raise NasError(f"{iface} is not a LAN interface (have: "
                       + ", ".join(i.get("ifname") for i in ifaces if i.get("type") == "lan") + ")")
    before = _state(cur, netg)
    problems = []
    if act == "static":
        try:
            new = ipaddress.ip_interface(args.address)
            gw, dns = ipaddress.ip_address(args.gateway), ipaddress.ip_address(args.dns)
        except ValueError as e:
            raise NasError(f"{e}")
        if "/" not in args.address or new.version != 4 or gw.version != 4 or dns.version != 4:
            raise NasError("IPv4 only, with the prefix: e.g. 192.168.1.20/24 --gateway 192.168.1.1 --dns 192.168.1.1")
        try:
            now_net = ipaddress.ip_interface(f"{cur.get('ip')}/{cur.get('mask')}").network
        except ValueError:
            now_net = None
        if now_net is None or new.ip not in now_net:
            problems.append(f"{new.ip} is not in {iface}'s current subnet ({now_net or 'none'}): the NAS would move to "
                            "another network and this computer can lose it")
        if new.ip in (new.network.network_address, new.network.broadcast_address):
            problems.append(f"{new.ip} is the network or broadcast address of {new.network}")
        if gw not in new.network:
            problems.append(f"gateway {gw} is not in {new.network}")
        if problems and not args.force:
            raise NasError("; ".join(problems) + " (--force to do it anyway)")
        after = {"ip": str(new.ip), "mask": str(new.netmask), "dhcp": False, "gateway": str(gw), "dns": str(dns)}
        script = static_script(iface, after["ip"], after["mask"], after["gateway"], after["dns"])
        commands = [f"{SYNONET} --manual {iface} {after['ip']} {after['mask']}", f"{SYNONET} --set_gateway {gw}",
                    f"{SYNONET} --set_dns {dns}"]
        plan = (f"{iface}: static {new.ip}/{new.network.prefixlen}, gateway {gw}, DNS {dns}  (now: "
                f"{'DHCP' if before['dhcp'] else 'static'} {_t(before['ip'])}/{_t(before['mask'])}, gateway "
                f"{_t(before['gateway'])}, DNS {_t(before['dns'])})")
        same = (not before["dhcp"] and before["ip"] == after["ip"] and before["mask"] == after["mask"]
                and before["gateway"] == after["gateway"] and before["dns"] == after["dns"])
        guard = f"then check the gateway answers ping and the default route goes through it; else synonet --dhcp {iface}"
    else:
        after = {"dhcp": True}
        script = dhcp_script(iface)
        commands = [f"{SYNONET} --dhcp {iface}"]
        plan = f"{iface}: DHCP  (now: {'DHCP' if before['dhcp'] else 'static'} {_t(before['ip'])}/{_t(before['mask'])})"
        same = before["dhcp"]
        guard = "then check there is a default route"
    data = {"iface": iface, "action": act, "before": before, "after": after, "commands": commands, "applied": False,
            "result": None, "output": None, "now": None}
    lines = [plan + ("  [same as now: re-applied]" if same else ""),
             f"On the NAS, as root: back up ifcfg-{iface} and /etc/sysconfig/network, " + "; ".join(commands)
             + f"; wait {WAIT} s, {guard}."]
    if problems:  # only with --force
        lines.append("WARNING (--force): " + "; ".join(problems))
    host = urllib.parse.urlsplit(getattr(s.backend, "origin", None) or "").hostname
    moving = host == before["ip"] and (act == "dhcp" or after["ip"] != before["ip"])
    if moving:
        lines.append(f"NOTE: this computer reaches the NAS at {host}, "
                     + (f"which this change gives up (new address {after['ip']})" if act == "static"
                        else "which DHCP can replace")
                     + ": then the result cannot be read back (expect a timeout); check with "
                     + (f"`nas --lan-origin https://{after['ip']}:5001 net`" if act == "static" else "`nas discover`")
                     + " and delete the leftover task nas-net and nas-net-* files in the staging folder.")
    if not args.yes:
        lines.append("Plan only: apply with --yes")
        return lines, data, 0
    from .rootexec import run_as_root
    if args.stage_dir:
        config.get()["deploy"]["stage_dir"] = args.stage_dir  # this run only
    if s.backend_name == "password" and not config.get()["deploy"]["stage_dir"]:
        raise NasError("net static/dhcp runs a root script and needs a staging folder: --stage-dir "
                       "/SHARE/.nas-cli-deploy, or deploy.stage_dir (nas setup --stage-dir PATH); nothing changed")
    try:
        res = run_as_root(s, script.encode(), timeout=3 * WAIT + 120, task="nas-net", tolerate_errors=True)
    except NasError as e:
        where = (f"`nas --lan-origin https://{after['ip']}:5001 net`" if moving and act == "static"
                 else "`nas discover`" if moving else "`nas net`")
        raise NasError(f"{e}. The NAS may have applied the change: its own check returns {iface} to DHCP within about "
                       f"{2 * WAIT} s if the gateway does not answer. Look with {where}"
                       + ("; then delete the temporary task nas-net (Control Panel > Task Scheduler) and the nas-net-* "
                          "files in the staging folder, which could not be cleaned up over the old address" if moving
                          else "") + ".")
    m = re.findall(r"^NET_RESULT (\w+)", res["output"], re.M)
    data.update(applied=True, result=m[-1] if m else "unknown", output=res["output"])
    try:
        ifaces, netg = _ifaces(s)
        now = next((i for i in ifaces if i.get("ifname") == iface), None)
        data["now"] = _state(now, netg) if now else None
    except NasError as e:
        lines.append(f"(could not read the interface back: {e})")
    lines += [l for l in res["output"].rstrip("\n").split("\n") if not l.startswith("NET_RESULT ")]
    n = data["now"]
    lines.append(f"result: {data['result']}" + (f"; {iface} now {'DHCP' if n['dhcp'] else 'static'} {_t(n['ip'])}/"
                                                 f"{_t(n['mask'])}, gateway {_t(n['gateway'])}, DNS {_t(n['dns'])}"
                                                 if n else ""))
    return lines, data, (0 if data["result"] == "ok" else 1)
