"""
src/telemetry/netwatch.py: network-side signals a single laptop can honestly see, and how they are judged.

What this CAN see: the laptop's own default gateway, DNS servers and proxy setting; which of its programs hold connections and
to how many outside servers; and, for the few programs that merit a look (invalid signature, or running from Temp/Downloads),
which public address and port they talk to.

What it CANNOT see (so the dashboard says so): other devices on the network, the content or volume of traffic, DNS queries,
traffic that leaves through a VPN tunnel, or anything the router does. A gateway or DNS "change" is only called suspicious when
it happens while the laptop stays on the same network, because moving between Wi-Fi networks changes both legitimately.

Privacy: the router's MAC address never leaves the laptop, only the first 16 hex characters of its SHA-256 (enough to notice a
change). The proxy's address is reduced to a class (none / local / private / public / auto_config) on the laptop.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple

from telemetry.security import RISKY_LOCS

LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}
KNOWN_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
                   "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001"}
SAME_NETWORK_GAP_S = 180.0   # consecutive snapshots closer than this, with the same gateway, count as "still on the same network"
MAX_OUTBOUND = 30


def script() -> str:
    """Gateway, DNS, proxy, VPN and Wi-Fi in one PowerShell run. Raw values only; parse() reduces them before anything leaves."""
    return r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$o = [ordered]@{}
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
if ($r) {
  $gw = [string]$r.NextHop; $o.gateway_ip = $gw
  $n = Get-NetNeighbor -IPAddress $gw -AddressFamily IPv4 | Where-Object { $_.LinkLayerAddress -and $_.State -ne 'Unreachable' } | Select-Object -First 1
  if ($n) { $o.mac = [string]$n.LinkLayerAddress }
  $o.dns = @(Get-DnsClientServerAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses })
}
$ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($ie) { $o.proxy_enable = [int]$ie.ProxyEnable; $o.proxy_server = [string]$ie.ProxyServer; $o.pac = [bool]$ie.AutoConfigURL }
$ad = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
$o.vpn = [bool]($ad | Where-Object { $_.InterfaceDescription -match 'VPN|TAP-|WireGuard|Wintun|OpenVPN|AnyConnect|Fortinet|GlobalProtect|ProtonVPN|NordLynx' })
$o.wifi = [bool]($ad | Where-Object { $_.PhysicalMediaType -match '802\.11|Native 802' })
$o | ConvertTo-Json -Depth 3 -Compress
"""


def proxy_kind(enable: Any, server: Any, pac: Any) -> Optional[str]:
    """none | local | private | public | auto_config. Only the class survives; the address is dropped here."""
    try:
        on = int(enable) == 1
    except (TypeError, ValueError):
        return None
    if not on:
        return "auto_config" if pac is True else "none"
    s = str(server or "")
    m = re.search(r"(?:^|[=;\s])(?:[a-z]+://)?(\[[0-9a-f:]+\]|[^:;=\s/]+)", s, re.I)
    host = (m.group(1).strip("[]").lower() if m else "")
    if not host:
        return "public"
    if host in LOOPBACK_NAMES:
        return "local"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "public"          # a name: could be anywhere, so treat as outside until the person marks it safe
    return "local" if ip.is_loopback else "private" if (ip.is_private or ip.is_link_local) else "public"


def mac_fp(mac: Any) -> Optional[str]:
    m = re.sub(r"[^0-9a-f]", "", str(mac or "").lower())
    return hashlib.sha256(m.encode()).hexdigest()[:16] if len(m) == 12 else None


def parse(raw: Any) -> Optional[Dict[str, Any]]:
    """Decoded JSON from script() -> the NetIn fields it can fill (gateway, dns, proxy, vpn, wifi). None if nothing came back."""
    if not isinstance(raw, dict) or not raw:
        return None
    out: Dict[str, Any] = {}
    gw = raw.get("gateway_ip")
    if isinstance(gw, str):
        try:
            ip = ipaddress.ip_address(gw)
            if ip.is_private or ip.is_link_local:
                out["gateway_ip"] = str(ip)
        except ValueError:
            pass
    fp = mac_fp(raw.get("mac"))
    if fp:
        out["gateway_mac"] = fp
    dns = raw.get("dns")
    dns = [dns] if isinstance(dns, str) else dns
    if isinstance(dns, list):
        good = []
        for d in dns:
            try:
                good.append(str(ipaddress.ip_address(str(d).split("%")[0])))
            except ValueError:
                continue
        out["dns"] = sorted(set(good))[:6]
    if "proxy_enable" in raw:
        k = proxy_kind(raw.get("proxy_enable"), raw.get("proxy_server"), raw.get("pac"))
        if k:
            out["proxy"] = k
    for k in ("vpn", "wifi"):
        if isinstance(raw.get(k), bool):
            out[k] = raw[k]
    return out or None


def outbound_worth_reporting(loc: str, sig: str) -> bool:
    """Only programs that merit a look are ever named with their destination."""
    return sig == "invalid" or loc in RISKY_LOCS


# ----------------------------------------------------------------------- judgement

def _det(rule: str, key: str, sev: str, conf: str, **data: Any) -> Dict[str, Any]:
    return {"rule": rule, "key": key[:128], "severity": sev, "confidence": conf, "data": data}


def proxy_key(kind: str) -> str:
    return f"proxy:{kind}"


def evaluate(net: Optional[Dict[str, Any]], prev: Optional[Dict[str, Any]], gap_s: Optional[float],
             baseline: set, learning: bool) -> Tuple[List[Dict[str, Any]], List[str]]:
    """(detections, baseline keys to absorb). prev is the previous snapshot's net block (or None), gap_s the time between them."""
    out: List[Dict[str, Any]] = []
    absorb: List[str] = []
    if not net:
        return out, absorb
    kind = net.get("proxy")
    if kind in ("local", "private", "public", "auto_config"):
        key = proxy_key(kind)
        if key not in baseline:
            if learning:
                absorb.append(key)
            else:
                out.append(_det("proxy_changed", key, "low" if kind in ("local", "private") else "medium", "medium", kind=kind))
    same_net = bool(prev and gap_s is not None and gap_s < SAME_NETWORK_GAP_S and prev.get("gateway_ip") and prev.get("gateway_ip") == net.get("gateway_ip"))
    if same_net:
        a, b = prev.get("gateway_mac"), net.get("gateway_mac")
        if a and b and a != b:
            out.append(_det("gateway_mac_changed", f"gw:{net['gateway_ip']}", "medium", "medium", gateway=net["gateway_ip"]))
        elif (not a or a == b) and prev.get("dns") and net.get("dns") and set(prev["dns"]) != set(net["dns"]):
            added = sorted(set(net["dns"]) - set(prev["dns"]))
            if added:
                unknown = [d for d in added if d not in KNOWN_RESOLVERS and not _private(d)]
                out.append(_det("dns_changed", "dns", "medium" if unknown else "low", "low" if not unknown else "medium",
                                added=added[:3], known_resolver=not unknown))
    for o in net.get("outbound") or []:
        loc, sig = o.get("loc", "unknown"), o.get("sig", "unknown")
        if sig == "invalid":
            sev = "high"
        elif loc in RISKY_LOCS and sig == "unsigned":
            sev = "medium"
        elif loc in RISKY_LOCS:
            sev = "low"
        else:
            continue
        out.append(_det("outbound_risky", f"{o['proc']}>{o['dest']}:{o['port']}", sev, "medium", proc=o["proc"], dest=o["dest"],
                        port=o["port"], n=o.get("n", 1), loc=loc, sig=sig))
    return out, absorb


def _private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local
    except ValueError:
        return False


_LOC = {"temp": "a Temp folder", "downloads": "the Downloads folder", "user_profile": "your user folder", "other": "another folder"}
_SIG = {"unsigned": "not signed", "invalid": "signature invalid", "signed": "signed", "microsoft": "signed by Microsoft"}


def describe(rule: str, data: Dict[str, Any]) -> Dict[str, Any]:
    if rule == "proxy_changed":
        k = data.get("kind", "")
        words = {"local": "a proxy program on this laptop", "private": "a proxy on your local network", "public": "a proxy outside your network",
                 "auto_config": "an automatic proxy script (PAC file)"}.get(k, "a proxy")
        return {"title": "Your Windows proxy setting points to " + words,
                "summary": "All web traffic from programs that follow the system proxy goes through it, so whoever runs it can see and change that traffic. Corporate networks, VPN and developer tools set this on purpose; malware does it to read or redirect browsing.",
                "steps": ["Settings > Network & internet > Proxy: check whether you recognise the setting. If you use a VPN or a tool such as Fiddler or Clash, use Mark as safe.",
                          "If you do not recognise it: turn off 'Use a proxy server' and 'Use setup script', then run a full Defender scan."],
                "evidence": [{"label": "Proxy", "value": k}], "mitre": {"id": "T1090", "name": "Proxy", "url": "https://attack.mitre.org/techniques/T1090/"}}
    if rule == "gateway_mac_changed":
        return {"title": "The router's hardware address changed while you stayed on the same network",
                "summary": f"The default gateway {data.get('gateway', '')} kept its address, but the device answering for it changed. That happens when someone on the network impersonates the router (ARP spoofing) to read your traffic. It also happens if the router was replaced or restarted, or you switched between two networks that both use this address.",
                "steps": ["If you just moved between Wi-Fi networks or restarted the router, this is expected: acknowledge it.", "Otherwise leave the network, use mobile data, and avoid signing in to anything until you are somewhere you trust.",
                          "On a trusted network, run `arp -a` in a terminal and check that the gateway's hardware address is the same as on the router's label."],
                "evidence": [{"label": "Gateway", "value": str(data.get("gateway", ""))}],
                "mitre": {"id": "T1557.002", "name": "Adversary-in-the-Middle: ARP Cache Poisoning", "url": "https://attack.mitre.org/techniques/T1557/002/"}}
    if rule == "dns_changed":
        added = ", ".join(data.get("added", []))
        return {"title": "DNS servers changed while you stayed on the same network",
                "summary": ("The new DNS server is a well-known public resolver, so this may be a deliberate change. " if data.get("known_resolver") else
                            "A DNS server the laptop did not use a moment ago is now being asked where websites are. ") +
                           "Whoever controls your DNS can send you to fake copies of real sites. Router or VPN software changes it routinely.",
                "steps": ["If you changed DNS or connected a VPN, this is expected: acknowledge it.",
                          "Otherwise Settings > Network & internet > your connection > DNS server assignment: set it back to automatic, and check the router's DNS setting."],
                "evidence": [{"label": "New DNS server(s)", "value": added}], "mitre": {"id": "T1584.002", "name": "Compromise Infrastructure: DNS Server", "url": "https://attack.mitre.org/techniques/T1584/002/"}}
    if rule == "outbound_risky":
        return {"title": f"{data.get('proc')} is talking to an outside server",
                "summary": f"A program that {'runs from ' + _LOC.get(data.get('loc'), 'an unusual folder') if data.get('loc') in _LOC and data.get('sig') != 'invalid' else 'has an invalid digital signature'} has connected to {data.get('dest')} on port {data.get('port')}. Programs started from Temp or Downloads are how most malware begins; installers and updaters also do this briefly.",
                "steps": ["If you just ran an installer or downloaded program, this is likely it.", "Otherwise Task Manager > Details > right-click the program > Open file location, and check it. End it and run a full scan if you do not recognise it."],
                "evidence": [{"label": "Program", "value": str(data.get("proc"))}, {"label": "Server", "value": f"{data.get('dest')}:{data.get('port')}"},
                             {"label": "Where it runs from", "value": _LOC.get(data.get("loc"), "unknown")}, {"label": "Signature", "value": _SIG.get(data.get("sig"), "unknown")}],
                "mitre": {"id": "T1071", "name": "Application Layer Protocol", "url": "https://attack.mitre.org/techniques/T1071/"}}
    return {"title": rule.replace("_", " "), "summary": "", "steps": [], "evidence": [], "mitre": None}
