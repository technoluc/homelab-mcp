"""DNS records for Coolify application domains, through Coolify's own DNS integration.

Coolify (4.7+) holds the Cloudflare token, creates the record and refuses to
overwrite another one; this module never sees that token. It adds what Coolify
does not tell: whether a hostname has its own record or only a wildcard answer.
Reads need no card. Creating a record is one card for one exact hostname.
"""
import ipaddress
import secrets
import time

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

import coolify_app_config as cac
import coolify_ops as cf
import coolify_provision as provision

OPERATION = "dns_record"
READBACK_WAIT = 60  # seconds to look for a record after an unconfirmed create
VERIFY_WAIT = 360  # longer than the 300 s a resolver may keep the old wildcard answer


# ---------- reads ----------

def _nameservers(hostname):
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 8
    zone = dns.resolver.zone_for_name(hostname, resolver=resolver)
    names = sorted(str(r.target) for r in resolver.resolve(zone, "NS"))[:3]
    return str(zone).rstrip("."), [str(a) for n in names for a in resolver.resolve(n, "A")][:4]


def _ask(name, servers):
    """(name exists, addresses, CNAME targets) from an authoritative server, so no cached answer counts."""
    query = dns.message.make_query(name, "A")
    for server in servers:
        try:
            answer = dns.query.udp_with_fallback(query, server, timeout=4)[0]
        except (dns.exception.DNSException, OSError):
            continue
        if answer.flags & dns.flags.AA and answer.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            found = {t: sorted(str(r).rstrip(".") for rrset in answer.answer if rrset.rdtype == t for r in rrset)
                     for t in (dns.rdatatype.A, dns.rdatatype.CNAME)}
            return answer.rcode() == dns.rcode.NOERROR, found[dns.rdatatype.A], found[dns.rdatatype.CNAME]
    raise dns.exception.DNSException("no authoritative answer")


def observe(hostname):
    """own, wildcard, no_address (the name exists without A or CNAME), none or unknown. A proxied record and a proxied wildcard give the same addresses, so ask for a
    random name below the hostname: a wildcard does not cover names below a name that exists (RFC 4592)."""
    out = {"hostname": hostname, "status": "unknown", "zone": None, "addresses": [], "cname": []}
    try:
        out["zone"], servers = _nameservers(hostname)
        exists, out["addresses"], out["cname"] = _ask(hostname, servers)
        if not exists:
            out["status"] = "none"
        elif not out["addresses"] and not out["cname"]:
            out["status"] = "no_address"
        elif hostname == out["zone"]:
            out["status"] = "own"
        else:
            label = "mcp-" + secrets.token_hex(6) + "."
            below = _ask(label + hostname, servers)
            beside = _ask(label + hostname.split(".", 1)[1], servers)
            # shortcut: with *.host and *.parent both giving the host's own answer this says wildcard; Coolify still checks the zone before a create.
            wildcard = below == beside == (exists, out["addresses"], out["cname"])
            out["status"] = "wildcard" if wildcard else "own"
    except (dns.exception.DNSException, OSError):
        out["status"] = "unknown"
    return out


def providers(hostname):
    """Coolify's Cloudflare zones that manage the hostname (no token values), or None when Coolify does not say."""
    try:
        zones = provision.request("GET", "/dns/zones")
        tokens = {t["uuid"]: t for t in provision.request("GET", "/security/integration-tokens")}
        match = [z for z in zones if hostname == z["zone"] or hostname.endswith("." + z["zone"])]
        longest = max((len(z["zone"]) for z in match), default=0)
        return [{"zone": z["zone"], "token_name": z["integration_token_name"],
                 "automatic_dns": tokens.get(z["integration_token_uuid"], {}).get("automatic_dns"),
                 "proxied_dns": tokens.get(z["integration_token_uuid"], {}).get("proxied_dns")}
                for z in match if len(z["zone"]) == longest]
    except (provision.ApiError, KeyError, TypeError):
        return None


def app_dns(app_uuid):
    cf.valid_uuid(app_uuid)
    status = provision.request("GET", f"/applications/{app_uuid}/dns")
    if not isinstance(status, dict) or not isinstance(status.get("hostnames"), list):
        raise RuntimeError("Coolify DNS status not confirmed")
    return status


def server_addresses(app_uuid):
    """Public addresses Coolify publishes for the application's server; empty when unknown."""
    try:
        return set(app_dns(app_uuid).get("public_addresses") or [])
    except (ValueError, RuntimeError):
        return set()


def status(hostname):
    import diagnostics
    hostname, _, _ = diagnostics.validate_target(hostname, 443)
    if not isinstance(hostname, str) or hostname.replace(".", "").isdigit():
        raise ValueError("Use a DNS name")
    return {**observe(hostname), "coolify_zones": providers(hostname),
            "note": "own: the name has its own record; wildcard: only a wildcard answers, so HTTP 200 does not prove the intended app; "
                    "no_address: the name exists without A or CNAME; none: no record. Proxied records show the proxy's addresses, not the origin. coolify_zones: [] means no DNS "
                    "token in Coolify manages this name, null means Coolify did not say."}


def planned(hosts, addresses):
    """DNS facts for the domains on a provision or clone card."""
    out = []
    for h in hosts:
        seen, zones = observe(h), providers(h)
        out.append({"hostname": h, "status": seen["status"], "answers": seen["addresses"] + seen["cname"],
                    "points_here": bool(set(seen["addresses"]) & addresses) if addresses else None,
                    "automatic": None if zones is None else len(zones) == 1 and zones[0]["automatic_dns"] is True})
    return out


def planned_lines(rows):
    lines = []
    for r in rows:
        answers = ", ".join(r["answers"]) or "geen adres"
        here = {True: "deze server", False: "NIET het adres van deze server", None: "serveradres onbekend"}[r["points_here"]]
        text = {"own": f"eigen record ({answers}; {here})",
                "wildcard": f"geen eigen record, alleen de wildcard antwoordt ({answers}; {here})",
                "no_address": "geen adresrecord; het domein is niet bereikbaar",
                "none": "geen record; het domein is niet bereikbaar"}.get(r["status"], "niet vast te stellen")
        if r["status"] == "own" and r["points_here"] is False:
            text += "; dit kan ook een Cloudflare-proxy zijn"
        elif r["status"] in ("wildcard", "no_address", "none") and r["points_here"] is not True:
            text += (". Coolify maakt zelf een record aan (automatische DNS staat aan)" if r["automatic"] else
                     ". Bezoekers komen niet bij deze app uit tot er een record is (coolify_app_dns_create, eigen kaart)")
        fine = r["points_here"] is True or (r["status"] == "own" and r["points_here"] is None)
        lines.append(("DNS " if fine else "LET OP DNS ") + r["hostname"] + ": " + text)
    return lines


def misrouted(hostname, probe, addresses):
    """Why an HTTP answer does not come from this server: wildcard_dns, stale_dns, or None when nothing contradicts it."""
    connected = probe.get("connected_address")
    if not addresses or not connected or connected in addresses or not ipaddress.ip_address(connected).is_global:
        return None
    seen = observe(hostname)
    if set(seen["addresses"]) & addresses:
        return "stale_dns"
    return "wildcard_dns" if seen["status"] == "wildcard" else None


# ---------- plan and card ----------

def make(app_uuid, hostname):
    s = cac.observe(app_uuid)
    host = cac.host_for(s["server_uuid"])
    hostname = hostname.strip().lower() if isinstance(hostname, str) else ""
    state = app_dns(app_uuid)
    entry = next((h for h in state["hostnames"] if h.get("hostname") == hostname), None)
    if entry is None:
        raise ValueError("hostname must be a saved domain of this application; see coolify_app_inspect")
    zones = entry.get("providers") or []
    if not zones:
        raise ValueError("Zone refused: no DNS token in Coolify manages this hostname. The owner adds one in Coolify under "
                         "Keys & Tokens > Integration Tokens (Cloudflare, capability DNS)")
    if len(zones) > 1:
        raise ValueError("Several DNS tokens in Coolify manage this zone; keep one, so the card names exactly one")
    address = state.get("default_address")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise ValueError("Coolify knows no public address for this server; set Public IPv4 on the server's General page") from None
    seen = observe(hostname)
    if seen["status"] == "unknown":
        raise ValueError("Current DNS state could not be read; nothing prepared")
    if seen["status"] == "own":
        if address in seen["addresses"]:
            raise ValueError("The hostname already has its own record to " + address + "; nothing to do")
        raise ValueError("Conflict: the hostname already has its own record (" + ", ".join(seen["addresses"] + seen["cname"])
                         + "). Existing records are never changed here")
    return {"operation": OPERATION, "host": host, "app": {"uuid": app_uuid, "name": s["name"]},
            "record": {"zone": zones[0]["zone"], "hostname": hostname, "type": "A" if ip.version == 4 else "AAAA",
                       "address": address, "proxied": zones[0]["proxied_dns"] is True},
            "token": {"uuid": zones[0]["integration_token_uuid"], "name": zones[0]["integration_token_name"]},
            "before": {"status": seen["status"], "answers": seen["addresses"] + seen["cname"]}}


def card(p):
    r = p["record"]
    before = ("geen adresrecord" if p["before"]["status"] != "wildcard"
              else "geen eigen record, alleen de wildcard (" + ", ".join(p["before"]["answers"]) + ")")
    lines = [f"Zone: {r['zone']}", f"Naam: {r['hostname']}", f"Type: {r['type']}", f"Doel: {r['address']} ({p['host']})",
             "Proxystatus: " + ("proxied (oranje wolk)" if r["proxied"] else "DNS only"), "TTL: automatisch",
             f"Applicatie: {p['app']['name']} ({p['app']['uuid']})", f"Nu: {before}",
             f"Via: DNS-koppeling in Coolify ({p['token']['name']})"]
    impact = ("Maakt één nieuw DNS-record; de app wordt daarmee publiek bereikbaar op dit domein. Bestaande records en wildcards blijven "
              "ongewijzigd: bij een conflict stopt de opdracht. Geen deployment.")
    return lines, impact, "DNS-record aanmaken: " + r["hostname"]


# ---------- execution ----------

def _managed(p):
    """The record as Coolify stores it, or None."""
    r = p["record"]
    for h in app_dns(p["app"]["uuid"])["hostnames"]:
        if h.get("hostname") == r["hostname"]:
            for m in h.get("records") or []:
                if (m.get("type"), m.get("address")) == (r["type"], r["address"]):
                    return m
    return None


def _read_back(p):
    """After an unconfirmed create: look, never send it again."""
    deadline = time.monotonic() + READBACK_WAIT
    while True:
        try:
            found = _managed(p)
            if found:
                return found
        except (ValueError, RuntimeError):
            pass
        seen = observe(p["record"]["hostname"])
        if seen["status"] == "own" and p["record"]["address"] in seen["addresses"]:
            return {}
        if time.monotonic() >= deadline:
            return None
        time.sleep(5)


def routed_to_app(host, hostname, app_uuid):
    """The proxy on the application's server sends this hostname to this application."""
    import diagnostics_extended
    try:
        routers = diagnostics_extended.traefik_config(host, hostname).get("routers") or []
    except (ValueError, RuntimeError):
        return False
    return any(app_uuid in str(r.get("name")) and "https" in (r.get("entrypoints") or []) for r in routers)


def execute(p, details, result, update):
    import coolify_app_lifecycle as lc
    import diagnostics
    r, uuid = p["record"], p["app"]["uuid"]
    details["record"] = r
    try:
        changed = lc.scope_changes(p, make(uuid, r["hostname"]), ignore=("before",))
    except (ValueError, RuntimeError) as e:
        return result(1, "Nothing created: " + str(e)[:300], "blocked_preflight")
    if changed:
        details["scope_changed"] = changed
        return result(1, "Changed after review (" + ", ".join(changed) + "); nothing created.", "blocked_scope_changed")
    update("creating", details)
    try:
        response = provision.request("POST", f"/applications/{uuid}/dns", {
            "hostname": r["hostname"], "integration_token_uuid": p["token"]["uuid"], "address": r["address"]})
        record = response.get("record") if isinstance(response, dict) else None
    except provision.ApiError as e:
        details["api_status"] = e.status
        if e.status == 409:
            return result(1, "Conflict: another record uses this hostname. Nothing changed.", "conflict")
        if e.status is not None and e.status < 500:
            hint = {400: " Cloudflare rejected it; the token may lack Zone > DNS > Edit.",
                    423: " Another DNS change for this hostname is running."}.get(e.status, "")
            return result(1, f"Coolify refused the record (HTTP {e.status}).{hint} No retry.", "refused")
        record = None
    if not isinstance(record, dict) or (record.get("hostname"), record.get("type"), record.get("address")) != (r["hostname"], r["type"], r["address"]):
        record = _read_back(p)
        details["confirmed_by"] = "read_back"
        if record is None:
            return result(124, "Create sent but not confirmed, and no such record is visible yet. Check dns_record_status before any new card; no retry.",
                          "outcome_unknown")
    details["created_by_coolify"] = record.get("owned")
    update("verifying", details)
    deadline = time.monotonic() + VERIFY_WAIT
    while True:
        seen = observe(r["hostname"])
        # A proxied record shows the proxy's addresses, so only its existence can be checked in DNS.
        dns_ok = seen["status"] == "own" and (r["proxied"] or seen["addresses"] == [r["address"]] or r["type"] == "AAAA")
        http = lc.probe_domains(p["host"], [r["hostname"]], {r["address"]})[r["hostname"]] if dns_ok else "unverified"
        shown = http in ("ok", "auth_redirect", "auth_required")
        if shown and r["proxied"]:  # the edge can still answer from the old wildcard: compare with this server's own answer
            details["same_page"] = shown = diagnostics.same_page(p["host"], r["hostname"])
        details.update(dns=seen["status"], answers=seen["addresses"], http=http)
        if shown or time.monotonic() >= deadline:
            break
        time.sleep(10)
    details["routed_to_app"] = routed_to_app(p["host"], r["hostname"], uuid)
    target = r["hostname"] + " " + r["type"] + " " + r["address"]
    if not dns_ok:
        return result(1, "Record created, but the zone does not show it yet: " + target + ". Check dns_record_status.", "created_unverified")
    if not shown or r["type"] == "AAAA" or not details["routed_to_app"]:
        return result(1, "Record exists: " + target + ". Not proven that the domain shows this application (HTTP " + http
                      + (", same page as this server: " + ("yes" if shown else "no") if r["proxied"] else "")
                      + ", proxy route " + ("found" if details["routed_to_app"] else "not found") + ").", "created_app_unverified")
    return result(0, "Record verified: " + target + (". Cloudflare serves the same page as this server" if r["proxied"] else ". The domain connects to this server")
                  + " and its proxy routes it to " + p["app"]["name"] + " (HTTP " + http + ").", "created_verified")
