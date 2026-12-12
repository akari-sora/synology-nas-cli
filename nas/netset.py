"""`net static IFACE IP/PREFIX --gateway GW --dns DNS` and `net dhcp IFACE`: change a LAN interface's IPv4 setup.

Without --yes they print the plan. With --yes a root script (rootexec.run_as_root; detached from its task, so it
runs to the end when the task is deleted or this computer loses the NAS) runs on the NAS: it backs up
/etc/sysconfig/network-scripts/ifcfg-IFACE and /etc/sysconfig/network into /root/nas-cli-net-backup/<time>, runs
synonet, waits 20 s and checks from the NAS itself: static: the new address is on the interface, the gateway
answers ping and the default route goes through it; dhcp: the interface has a leased (not link-local) address and
there is a default route. If the check fails it restores the setup from before the change: DHCP if it was DHCP,
else the old address, mask, gateway and DNS (`synonet --manual`, `--set_gateway`, `--set_dns`), and checks that.
`change` then compares what DSM reports with what was asked for: ok only when they match.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import urllib.parse

from . import config
from .backends import NasError
from .commands import _t, need, part
from .ioc import clean

SYNONET = "/usr/syno/sbin/synonet"
IFCFG_DIR, NETWORK_FILE, BACKUP_DIR = "/etc/sysconfig/network-scripts", "/etc/sysconfig/network", "/root/nas-cli-net-backup"
WAIT = 20
TIMEOUT, POLL = 600, 300  # the root script is killed after TIMEOUT (change + check + revert take < 3 min); the
# result is polled for POLL seconds


def _backup() -> str:
    return f"""B={BACKUP_DIR}/$(date +%Y%m%d-%H%M%S)
mkdir -p "$B" && cp -p "{IFCFG_DIR}/ifcfg-$IF" {NETWORK_FILE} "$B/" || {{
  echo "backup failed: nothing changed"; echo "NET_RESULT backup_failed"; exit 2; }}
echo "backup: $B"
state() {{ echo "$1: $(ip -4 -o addr show dev "$IF" | awk '{{print $4}}' | tr '\\n' ' ')default via $(ip route | awk '$1=="default" {{print $3; exit}}')"; }}
has_addr() {{ ip -4 -o addr show dev "$IF" | grep -qF " $1/"; }}
has_lease() {{ ip -4 -o addr show dev "$IF" | grep -v " 169\\.254\\." | grep -q " inet "; }}
route_via() {{ ip route | awk -v gw="$1" '$1=="default" && $2=="via" && $3==gw {{f=1}} END {{exit !f}}'; }}
any_route() {{ ip route | awk '$1=="default" {{f=1}} END {{exit !f}}'; }}
state before
"""


def revert_plan(before: dict) -> dict:
    """How to restore `before` (NAS-reported values, parsed and validated like the new ones): {"dhcp": True} or
    {"ip", "mask", "gateway" (or None), "dns" (or None)}. Raises NasError when a static setup cannot be rebuilt."""
    if before.get("dhcp"):
        return {"dhcp": True}
    try:
        ip = ipaddress.ip_address(before.get("ip") or "")
        net = ipaddress.ip_network(f"0.0.0.0/{before.get('mask') or ''}")
    except ValueError:
        raise NasError(f"the interface's current static setup ({before.get('ip')!r}/{before.get('mask')!r}) cannot be "
                       "restored if the check fails")
    if ip.version != 4 or ip.is_link_local or ip.is_unspecified:
        raise NasError(f"the interface's current address {ip} cannot be restored if the check fails")
    out = {"dhcp": False, "ip": str(ip), "mask": str(net.netmask), "gateway": None, "dns": None}
    for k in ("gateway", "dns"):
        try:
            v = ipaddress.ip_address(before.get(k) or "")
            if v.version == 4 and not v.is_unspecified:
                out[k] = str(v)
        except ValueError:
            pass  # none set: nothing to restore (never `--set_gateway ''`)
    return out


def _restore(old: dict) -> str:
    """Shell lines that put `old` back and print NET_RESULT reverted / revert_failed."""
    if old["dhcp"]:
        return f"""echo "restoring the previous setup: DHCP"
$SN --dhcp "$IF"; echo "synonet --dhcp: $?"
sleep {WAIT}
state reverted
if has_lease; then echo "NET_RESULT reverted"; exit 3; fi
echo "NET_RESULT revert_failed"; exit 4
"""
    q = shlex.quote
    lines = [f"OIP={q(old['ip'])}; OMASK={q(old['mask'])}",
             f'echo "restoring the previous setup: static $OIP/$OMASK'
             + (f" gateway {old['gateway']}" if old["gateway"] else "") + (f" DNS {old['dns']}" if old["dns"] else "")
             + '"',
             '$SN --manual "$IF" "$OIP" "$OMASK"; echo "synonet --manual: $?"']
    if old["gateway"]:
        lines.append(f'$SN --set_gateway {q(old["gateway"])}; echo "synonet --set_gateway: $?"')
    if old["dns"]:
        lines.append(f'$SN --set_dns {q(old["dns"])}; echo "synonet --set_dns: $?"')
    lines += [f"sleep {WAIT}", "state reverted",
              'if has_addr "$OIP"; then echo "NET_RESULT reverted"; exit 3; fi',
              'echo "NET_RESULT revert_failed"; exit 4']
    return "\n".join(lines) + "\n"


def static_script(iface: str, ip: str, mask: str, gw: str, dns: str, old: dict) -> str:
    q = shlex.quote
    return (f"IF={q(iface)}; IP={q(ip)}; MASK={q(mask)}; GW={q(gw)}; DNS={q(dns)}; SN={SYNONET}\n" + _backup() + f"""\
$SN --manual "$IF" "$IP" "$MASK"; echo "synonet --manual: $?"
$SN --set_gateway "$GW"; echo "synonet --set_gateway: $?"
$SN --set_dns "$DNS"; echo "synonet --set_dns: $?"
sleep {WAIT}
ok=1
has_addr "$IP" || {{ echo "check: $IP is not on $IF"; ok=0; }}
ping -c 3 -W 2 "$GW" >/dev/null 2>&1 || {{ echo "check: gateway $GW does not answer ping"; ok=0; }}
route_via "$GW" || {{ echo "check: no default route via $GW"; ok=0; }}
state after
if [ $ok = 1 ]; then echo "NET_RESULT ok"; exit 0; fi
""" + _restore(old))


def dhcp_script(iface: str, old: dict) -> str:
    return (f"IF={shlex.quote(iface)}; SN={SYNONET}\n" + _backup() + f"""\
$SN --dhcp "$IF"; echo "synonet --dhcp: $?"
sleep {WAIT}
ok=1
has_lease || {{ echo "check: no DHCP address on $IF"; ok=0; }}
any_route || {{ echo "check: no default route after DHCP"; ok=0; }}
state after
if [ $ok = 1 ]; then echo "NET_RESULT ok"; exit 0; fi
""" + _restore(old))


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
    try:
        old = revert_plan(before)
    except NasError as e:
        if not args.force:
            raise NasError(f"{e}: --force goes ahead and falls back to DHCP then")
        old = {"dhcp": True}
        problems.append(f"{e}; a failed check falls back to DHCP")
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
        script = static_script(iface, after["ip"], after["mask"], after["gateway"], after["dns"], old)
        commands = [f"{SYNONET} --manual {iface} {after['ip']} {after['mask']}", f"{SYNONET} --set_gateway {gw}",
                    f"{SYNONET} --set_dns {dns}"]
        plan = (f"{iface}: static {new.ip}/{new.network.prefixlen}, gateway {gw}, DNS {dns}  (now: "
                f"{'DHCP' if before['dhcp'] else 'static'} {_t(before['ip'])}/{_t(before['mask'])}, gateway "
                f"{_t(before['gateway'])}, DNS {_t(before['dns'])})")
        same = (not before["dhcp"] and before["ip"] == after["ip"] and before["mask"] == after["mask"]
                and before["gateway"] == after["gateway"] and before["dns"] == after["dns"])
        guard = (f"then check {after['ip']} is on {iface}, the gateway answers ping and the default route goes "
                 "through it")
    else:
        after = {"dhcp": True}
        script = dhcp_script(iface, old)
        commands = [f"{SYNONET} --dhcp {iface}"]
        plan = f"{iface}: DHCP  (now: {'DHCP' if before['dhcp'] else 'static'} {_t(before['ip'])}/{_t(before['mask'])})"
        same = before["dhcp"]
        guard = f"then check {iface} has a leased address and there is a default route"
    data = {"iface": iface, "action": act, "before": before, "after": after, "revert_to": old, "commands": commands,
            "applied": False, "result": None, "output": None, "now": None}
    lines = [plan + ("  [same as now: re-applied]" if same else ""),
             f"On the NAS, as root: back up ifcfg-{iface} and /etc/sysconfig/network, " + "; ".join(commands)
             + f"; wait {WAIT} s, {guard}; if not, restore "
             + ("DHCP" if old["dhcp"] else f"static {old['ip']}/{old['mask']}"
                + (f", gateway {old['gateway']}" if old["gateway"] else "")
                + (f", DNS {old['dns']}" if old["dns"] else "")) + "."]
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
                     + " and delete the leftover temporary task nas-net-* and the nas-net-* files and folder in the staging folder.")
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
        res = run_as_root(s, script.encode(), timeout=TIMEOUT, task="nas-net", tolerate_errors=True, wait=POLL)
    except NasError as e:
        where = (f"`nas --lan-origin https://{after['ip']}:5001 net`" if moving and act == "static"
                 else "`nas discover`" if moving else "`nas net`")
        raise NasError(f"{e}. The NAS may have applied the change: if its own check fails, it restores the previous "
                       f"setup within a few minutes. Look with {where}"
                       + ("; then delete the temporary task nas-net-* (Control Panel > Task Scheduler) and the "
                          "nas-net-* files and folder in the staging folder, which could not be cleaned up over the "
                          "old address" if moving else "") + ".")
    m = re.findall(r"^NET_RESULT (\w+)", res["output"], re.M)
    data.update(applied=True, result=m[-1] if m else "unknown", output=res["output"])
    try:
        ifaces, netg = _ifaces(s)
        now = next((i for i in ifaces if i.get("ifname") == iface), None)
        data["now"] = _state(now, netg) if now else None
    except NasError as e:
        lines.append(f"(could not read the interface back: {e})")
    lines += [clean(l, 400) for l in res["output"].rstrip("\n").split("\n") if not l.startswith("NET_RESULT ")]
    n = data["now"]
    if data["result"] == "ok":  # the NAS's own check passed: does DSM now report what was asked for?
        if n is None:
            data["result"] = "unconfirmed"
        elif act == "dhcp" and not n["dhcp"] or act == "static" and (
                n["dhcp"] or (n["ip"], n["mask"], n["gateway"], n["dns"]) !=
                (after["ip"], after["mask"], after["gateway"], after["dns"])):
            data["result"] = "mismatch"
            lines.append("DSM does not report the setup that was asked for")
    lines.append(f"result: {data['result']}" + (f"; {iface} now {'DHCP' if n['dhcp'] else 'static'} {_t(n['ip'])}/"
                                                 f"{_t(n['mask'])}, gateway {_t(n['gateway'])}, DNS {_t(n['dns'])}"
                                                 if n else ""))
    return lines, data, (0 if data["result"] == "ok" else 1)
