"""Read-only network discovery (v0.16): Tailscale status and LAN neighbours as seen from configured hosts.

Two fixed reads per configured host, composed by the server: `tailscale status --json` and
`ip -j neigh show`, both projected on the host to a few fields and re-validated here. No
scanning, no API token, no new credential and no per-host configuration. Neighbours are kept
only inside the owner's authorised diagnostic subnets (diagnostics.cidrs). The result is
evidence for the topology overlay; it never adds a host, an address or any access.
"""
import ipaddress
import json
import os
import re

import core
import diagnostics

ENV = "HOMELAB_NETWORK_DISCOVERY"
MAX_HOSTS = 16
MAX_PEERS = 256
MAX_NEIGHBOURS = 512
MAX_ROUTES = 16
MAX_SEEN_FROM = 4

# Runs on a configured host with `python3 -I`. Only the projected fields leave the host:
# no user or login data, no node keys, no public endpoints and no tailnet name.
PROBE = r'''
import ipaddress,json,re,subprocess,sys
local=re.compile(sys.argv[2])
nets=[ipaddress.ip_network(c) for c in json.loads(sys.argv[1])]
def read(args):
    try:
        p=subprocess.run(args,capture_output=True,timeout=8)
    except FileNotFoundError:
        return "absent",None
    except Exception:
        return "failed",None
    if p.returncode!=0 or len(p.stdout)>4000000:
        return "failed",None
    try:
        return "ok",json.loads(p.stdout)
    except ValueError:
        return "failed",None
out={"neigh_state":"failed","neigh":[],"ts_state":"failed","ts":None,"gw":[]}
_,routes=read(["ip","-j","route","show","default"])
state,data=read(["ip","-j","neigh","show"])
out["neigh_state"]=state
if state=="ok" and isinstance(data,list) and isinstance(routes,list):
    # The default gateway's MAC names the L2 segment, so equal CIDRs on different networks stay apart.
    for r in routes[:4]:
        if not isinstance(r,dict) or not isinstance(r.get("gateway"),str) or not isinstance(r.get("dev"),str): continue
        for n in data[:8192]:
            if isinstance(n,dict) and n.get("dst")==r["gateway"] and n.get("dev")==r["dev"] and isinstance(n.get("lladdr"),str):
                out["gw"].append([n["lladdr"].lower(),r["dev"]]); break
if state=="ok" and isinstance(data,list):
    for n in data[:8192]:
        if not isinstance(n,dict): continue
        ip=n.get("dst");mac=n.get("lladdr");flags=n.get("state") or []
        if not isinstance(ip,str) or not isinstance(mac,str) or not isinstance(flags,list): continue
        if any(f in ("FAILED","INCOMPLETE","NOARP") for f in flags): continue
        try: a=ipaddress.ip_address(ip)
        except ValueError: continue
        if a.version!=4 or not any(a in x for x in nets): continue
        if isinstance(n.get("dev"),str) and local.fullmatch(n["dev"]): continue
        out["neigh"].append([ip,mac.lower(),n.get("dev") if isinstance(n.get("dev"),str) else None])
        if len(out["neigh"])>=512: break
state,data=read(["tailscale","status","--json"])
out["ts_state"]=state
if state=="ok" and isinstance(data,dict):
    def peer(p,is_self):
        if not isinstance(p,dict): return None
        ips=[x for x in (p.get("TailscaleIPs") or []) if isinstance(x,str)][:4]
        routes=[x for x in (p.get("PrimaryRoutes") or []) if isinstance(x,str)][:16]
        dns=p.get("DNSName") if isinstance(p.get("DNSName"),str) else None
        return [p.get("HostName") if isinstance(p.get("HostName"),str) else None,
                dns.rstrip(".") if dns else None,ips,
                p.get("OS") if isinstance(p.get("OS"),str) else None,
                True if is_self else p.get("Online") is True,routes]
    tailnet=data.get("CurrentTailnet") if isinstance(data.get("CurrentTailnet"),dict) else {}
    peers=data.get("Peer") if isinstance(data.get("Peer"),dict) else {}
    out["ts"]={"magic_dns":tailnet.get("MagicDNSEnabled") is True,
               "backend":data.get("BackendState") if isinstance(data.get("BackendState"),str) else None,
               "self":peer(data.get("Self"),True),
               "peers":[x for x in (peer(p,False) for p in list(peers.values())[:256]) if x]}
print(json.dumps(out,separators=(",",":")))
'''

DNS_NAME = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?){1,8}")
HOST_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
OS_NAME = re.compile(r"[A-Za-z0-9]{1,16}")
DEVICE = re.compile(r"[A-Za-z0-9._@-]{1,15}")
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
# Host-local container and overlay bridges: their neighbours are containers on that host, not LAN devices
# (Docker reuses the same 172.x addresses on every host, which looked like IP/MAC conflicts).
LOCAL_BRIDGE = re.compile(r"(?:docker\d*|docker_gwbridge|br-[0-9a-f]{12}|veth.*|cni\d*|flannel.*|cali.*|vxlan.*|tailscale\d*|lo)")
BACKENDS = {"Running", "Stopped", "Starting", "NeedsLogin", "NeedsMachineAuth", "NoState"}
STATES = {"ok", "absent", "failed"}
PRIVATE_ROUTES = tuple(ipaddress.ip_network(c) for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))


def enabled():
    """On unless the owner set HOMELAB_NETWORK_DISCOVERY=off. Any other value fails closed (off)."""
    value = os.environ.get(ENV, "").strip().lower()
    return value in ("", "on")


def _ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except (ipaddress.AddressValueError, ValueError, TypeError):
        return None


def _ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None


def _peer(row, authorised):
    if not isinstance(row, list) or len(row) != 6:
        return None
    hostname, dns, ips, os_name, online, routes = row
    ips = [x for x in (_ip(v) for v in (ips if isinstance(ips, list) else [])[:4]) if x]
    if not ips:
        return None
    nets = []
    for value in (routes if isinstance(routes, list) else [])[:MAX_ROUTES]:
        try:
            net = ipaddress.ip_network(value, strict=True)
        except (ValueError, TypeError):
            continue
        # Only authorised or RFC 1918 / CGNAT IPv4 subnet routes; exit-node defaults and public
        # prefixes are dropped. Explicit ranges: ipaddress.is_private differs between Python versions.
        if net.version != 4 or net.prefixlen == 0:
            continue
        inside = any(net.subnet_of(a) for a in authorised)
        if inside or any(net.subnet_of(r) for r in PRIVATE_ROUTES):
            nets.append({"cidr": str(net), "authorised": inside})
    return {"hostname": hostname if isinstance(hostname, str) and HOST_NAME.fullmatch(hostname) else None,
            "dns_name": dns.lower() if isinstance(dns, str) and DNS_NAME.fullmatch(dns.lower()) else None,
            "ips": ips,
            "os": os_name if isinstance(os_name, str) and OS_NAME.fullmatch(os_name) else None,
            "online": online is True,
            "subnet_routes": nets}


def parse(data, cidrs):
    """Validate one host's projected probe output; never trust the host's own filtering."""
    if not isinstance(data, dict):
        raise ValueError("Invalid network projection")
    authorised = [ipaddress.ip_network(c) for c in cidrs]
    neigh = []
    for row in (data.get("neigh") if isinstance(data.get("neigh"), list) else [])[:MAX_NEIGHBOURS]:
        if not isinstance(row, list) or len(row) != 3:
            continue
        ip = _ipv4(row[0])
        mac = row[1] if isinstance(row[1], str) and MAC.fullmatch(row[1]) and row[1] != "00:00:00:00:00:00" else None
        if not ip or not mac or not any(ipaddress.IPv4Address(ip) in a for a in authorised):
            continue
        dev = row[2] if isinstance(row[2], str) and DEVICE.fullmatch(row[2]) else None
        if dev and LOCAL_BRIDGE.fullmatch(dev):
            continue
        neigh.append({"ip": ip, "mac": mac, "dev": dev})
    gateways = []
    for row in (data.get("gw") if isinstance(data.get("gw"), list) else [])[:4]:
        if (isinstance(row, list) and len(row) == 2 and isinstance(row[0], str) and MAC.fullmatch(row[0])
                and row[0] != "00:00:00:00:00:00" and isinstance(row[1], str) and DEVICE.fullmatch(row[1])):
            gateways.append({"mac": row[0], "dev": row[1]})
    ts = data.get("ts")
    tailscale = None
    if isinstance(ts, dict):
        backend = ts.get("backend") if ts.get("backend") in BACKENDS else None
        peers = [p for p in (_peer(r, authorised) for r in (ts.get("peers") if isinstance(ts.get("peers"), list) else [])[:MAX_PEERS]) if p]
        tailscale = {"magic_dns": ts.get("magic_dns") is True, "backend": backend,
                     "self": _peer(ts.get("self"), authorised), "peers": peers}
    return {"neigh_state": data.get("neigh_state") if data.get("neigh_state") in STATES else "failed",
            "neigh": neigh,
            "gateways": gateways,
            "tailscale_state": data.get("ts_state") if data.get("ts_state") in STATES else "failed",
            "tailscale": tailscale}


def read(host, cidrs):
    r = core.run(host, ["python3", "-I", "-c", PROBE, json.dumps(cidrs), LOCAL_BRIDGE.pattern], timeout=20)
    if diagnostics.status_of(r) != "ok":
        raise RuntimeError("network read unavailable")
    return parse(json.loads(r["output"]), cidrs)


def collect(hosts):
    """Fixed reads on the given configured hosts (at most MAX_HOSTS); zero network I/O when switched off."""
    if not enabled():
        return {"status": "not_configured", "reads": {}}
    try:
        cidrs, _ = diagnostics.policy()
    except Exception:
        return {"status": "unknown", "reason": "policy_invalid", "reads": {}}
    selected = sorted(h for h in hosts if core.managed_host(h))[:MAX_HOSTS]
    if not selected:
        return {"status": "not_configured", "reads": {}}

    def one(host):
        try:
            return read(host, cidrs)
        except Exception:
            return {"error": "read_unavailable"}
    reads = diagnostics.read_parallel({h: (lambda h=h: one(h)) for h in selected}, max_workers=4)
    failed = sum(1 for r in reads.values() if "error" in r)
    status = "ok" if not failed else "failed" if failed == len(reads) else "partial"
    return {"status": status, "cidrs": cidrs, "reads": reads}


def address_of(peer, magic_dns):
    """MagicDNS name where available, otherwise the first Tailscale IPv4 (or IP)."""
    if magic_dns and peer.get("dns_name"):
        return peer["dns_name"]
    v4 = [x for x in peer["ips"] if ":" not in x]
    return (v4 or peer["ips"])[0]



def _onboarded(host):
    """The alias when `host` is a verified onboarded host; configured hosts (SSH, NAS, Proxmox) win."""
    if not host or host in core.HOSTS or host in core.NAS_HOSTS or host in core.PVE_HOSTS:
        return None
    return host if core.onboarded_entry(host) is not None else None


def _segments(reads):
    """observer -> {dev: segment, None: the observer's own default segment}, and segment -> observers.
    A segment is the default gateway's MAC: hosts behind the same router share it, a cloud VCN with the
    same CIDR does not. An interface without a default route is its own segment (observer/dev). An
    observer without gateway data gets a provisional segment of its own ("unknown:<observer>"): its
    neighbours stay visible, but are never merged with, or linked by address to, a proven segment."""
    segment_of, observers_of = {}, {}
    for observer, r in sorted(reads.items()):
        if not isinstance(r, dict) or "error" in r:
            continue
        gws = {g["dev"]: "gw:" + g["mac"] for g in r.get("gateways") or []}
        mapping = dict(gws)
        if gws:
            mapping[None] = sorted(gws.values())[0] if len(set(gws.values())) == 1 else gws[sorted(gws)[0]]
        for n in r.get("neigh") or []:
            dev = n.get("dev")
            if gws and dev not in mapping:
                mapping[dev] = "if:" + observer + "/" + str(dev)
        segment_of[observer] = mapping
        for seg in set(mapping.values()):
            observers_of.setdefault(seg, set()).add(observer)
    for observer, mapping in segment_of.items():
        if not mapping:
            mapping[None] = "unknown:" + observer
            observers_of[mapping[None]] = {observer}
    return segment_of, observers_of

def merge(network, hosts, guests, onboarded_addresses):
    """Fold the reads into topology nodes and edges, each with its management state.

    hosts: host -> {"addresses": [...], "macs": [...]} from the snapshot (configured hosts).
    guests: mac -> (guest id, guest name, management) from the Proxmox overlay.
    onboarded_addresses: address or name -> alias from the onboarding registry.
    configured = matches a configured host; onboarded = matches a registration; guest = a Proxmox
    guest's MAC (its own management state); otherwise discovered. Nothing here grants access.
    """
    nodes, edges = [], []
    counts = {"configured": 0, "onboarded": 0, "discovered": 0}
    by_addr = {a: h for h, x in hosts.items() for a in x.get("addresses") or []}
    by_mac = {m.lower(): h for h, x in hosts.items() for m in x.get("macs") or []}
    reads = network.get("reads") or {}
    peers, magic, routed, conflicts = {}, False, {}, 0
    for observer, r in sorted(reads.items()):
        ts = r.get("tailscale") if isinstance(r, dict) else None
        if not ts:
            continue
        magic = magic or ts["magic_dns"]
        for p, is_self in ([(ts["self"], True)] if ts.get("self") else []) + [(p, False) for p in ts["peers"]]:
            key = p["ips"][0]
            cur = peers.get(key)
            if cur is None:
                cur = peers[key] = {**p, "self_of": None}
            cur["online"] = cur["online"] or p["online"]
            if is_self:
                cur["self_of"] = observer
    for key, p in sorted(peers.items()):
        host = p["self_of"] or next((by_addr[i] for i in p["ips"] if i in by_addr), None)
        alias = next((onboarded_addresses[x] for x in [p.get("dns_name"), *p["ips"]] if x and x in onboarded_addresses), None) or _onboarded(host)
        management = "onboarded" if alias else "configured" if host else "discovered"
        counts[management] += 1
        nid = "tailscale:" + key
        short = (p.get("dns_name") or "").split(".")[0] or p.get("hostname")
        nodes.append({"id": nid, "kind": "tailscale_peer", "name": short, "host": host, "onboarded_alias": alias,
                      "address": address_of(p, magic), "dns_name": p.get("dns_name"), "tailscale_ips": p["ips"],
                      "os": p.get("os"), "online": p["online"], "management": management,
                      "subnet_routes": p["subnet_routes"]})
        if host:
            edges.append({"from": nid, "to": "host:" + host, "kind": "tailscale_identity",
                          "confidence": "self_report" if p["self_of"] == host else "address_match",
                          "source": "tailscale status", "host": host})
        for route in p["subnet_routes"]:
            routed.setdefault(route["cidr"], route["authorised"])
            edges.append({"from": nid, "to": "subnet:" + route["cidr"], "kind": "subnet_route",
                          "confidence": "api_reported", "source": "tailscale status PrimaryRoutes", "host": host})
    for cidr, authorised in sorted(routed.items()):
        nodes.append({"id": "subnet:" + cidr, "kind": "lan_subnet", "name": cidr, "authorised": authorised})
    segment_of, observers_of = _segments(reads)
    # Proven segments first (largest = "lan"); provisional ones last and labelled as such.
    order = sorted(observers_of, key=lambda g: (g.startswith("unknown:"), -len(observers_of[g]), g))
    label = {g: ("lan" if i == 0 and not g.startswith("unknown:") else
                 ("unverified-" if g.startswith("unknown:") else "segment-") + str(i + 1)) for i, g in enumerate(order)}
    host_segment = {o: segs[None] for o, segs in segment_of.items() if None in segs}
    neighbours = {}
    for observer, r in sorted(reads.items()):
        for n in (r.get("neigh") if isinstance(r, dict) else None) or []:
            seg = segment_of[observer].get(n.get("dev"), segment_of[observer].get(None, order[0] if order else None))
            key = (seg, n["ip"])
            cur = neighbours.get(key)
            if cur is None:
                neighbours[key] = {"mac": n["mac"], "seen_from": [observer]}
            elif cur["mac"] != n["mac"]:
                conflicts += 1
            elif observer not in cur["seen_from"] and len(cur["seen_from"]) < MAX_SEEN_FROM:
                cur["seen_from"].append(observer)
    for (seg, ip), n in sorted(neighbours.items(), key=lambda x: (order.index(x[0][0]) if x[0][0] in order else 0, ipaddress.IPv4Address(x[0][1]))):
        named = by_addr.get(ip)
        # An address names a host only on that host's own segment (same CIDR on another network is someone else).
        if named and (host_segment.get(named, seg) != seg or seg.startswith("unknown:")):
            named = None
        host = named or by_mac.get(n["mac"])
        guest = guests.get(n["mac"])
        alias = (onboarded_addresses.get(ip) if label.get(seg) == "lan" else None) or _onboarded(host)
        management = ("onboarded" if alias else "configured" if host else
                      guest[2] if guest and guest[2] in counts else "discovered")
        counts[management] += 1
        seg_label = label.get(seg, "lan")
        nid = "lan:" + ip if seg_label == "lan" else "lan:" + seg_label + ":" + ip
        nodes.append({"id": nid, "kind": "lan_neighbour", "name": guest[1] if guest else host, "host": host,
                      "onboarded_alias": alias, "address": ip, "mac": n["mac"], "seen_from": n["seen_from"],
                      "segment": seg_label, "segment_proven": not seg.startswith("unknown:"),
                      "guest": guest[0] if guest else None, "management": management})
        if host:
            edges.append({"from": nid, "to": "host:" + host, "kind": "lan_identity",
                          "confidence": "address_match" if named == host else "mac_match",
                          "source": "ip neigh", "host": host})
        if guest:
            edges.append({"from": nid, "to": guest[0], "kind": "lan_guest_identity", "confidence": "mac_match",
                          "source": "ip neigh + pve guest config hwaddr", "host": host})
    segments = [{"id": label[g], "observers": sorted(observers_of[g]),
                 "basis": "default_gateway_mac" if g.startswith("gw:") else
                 "unknown_gateway_provisional" if g.startswith("unknown:") else "observer_interface"} for g in order]
    summary = {"status": network.get("status", "not_configured"),
               "hosts_read": sum(1 for r in reads.values() if "error" not in r),
               "hosts_failed": sum(1 for r in reads.values() if "error" in r),
               "tailscale_observers": sum(1 for r in reads.values() if isinstance(r, dict) and r.get("tailscale")),
               "magic_dns": magic, "tailscale_peers": len(peers), "lan_neighbours": len(neighbours),
               "subnet_routes": len(routed), "address_mac_conflicts": conflicts, "management": counts,
               "segments": segments,
               "note": "Seen in Tailscale status or ARP/neighbour tables of managed hosts, inside authorised subnets only; "
                       "neighbours are grouped per network segment (default gateway MAC), so equal subnets on different networks do not mix; an observer without gateway data has a provisional segment (unverified-N): "
                       "its neighbours are listed but only linked to hosts by MAC, never by address. "
                       "discovered = neither configured nor onboarded; no access, identity or reachability implied."}
    return nodes, edges, summary
