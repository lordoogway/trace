#!/usr/bin/env python3
"""Trace: passive intelligence on IPs, domains and email headers.

Usage:
    trace.py <ip | domain | message.eml> [--history]

Only public sources are queried (DNS, RIPEstat, RDAP, Robtex, crt.sh).
The target itself is never contacted.
"""

import argparse
import ipaddress
import json
import os
import socket
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from contextlib import redirect_stdout
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from functools import lru_cache

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import dns.reversename

VERSION = "0.3.0"
USER_AGENT = f"Trace/{VERSION}"

DNS_SERVER = "8.8.8.8"
ROBTEX_API = "https://freeapi.robtex.com"
RIPESTAT_API = "https://stat.ripe.net/data"
RDAP_BOOTSTRAP = {
    4: "https://data.iana.org/rdap/ipv4.json",
    6: "https://data.iana.org/rdap/ipv6.json",
}

# Prefixes shorter than this are tagged as broad supernets in routing history.
BROAD_PREFIX_LENGTH = 12

# Substring signatures for guessing a provider from org names / MX hosts.
PROVIDER_SIGNATURES = {
    "cloudflare": ("cloudflare", "cf-ray"),
    "amazon": ("amazonaws", "aws", "cloudfront"),
    "google": ("google", "googlesyndication", "1e100.net"),
    "microsoft": ("microsoft", "outlook", "protection.outlook.com"),
    "github": ("github.com", "githubusercontent"),
    "digitalocean": ("digitalocean",),
    "hetzner": ("hetzner",),
}

HOSTING_TERMS = (
    "ovh", "hetzner", "digitalocean", "linode", "vultr", "amazon", "aws",
    "google cloud", "microsoft azure", "contabo", "leaseweb", "online sas",
    "scaleway", "hostinger", "netcup", "choopa", "vpsdedicated",
)

GRAPHML_NS = "http://graphml.graphdrawing.org/xmlns"
ET.register_namespace("", GRAPHML_NS)


# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------

def banner():
    print()
    print(f"Trace v{VERSION}")
    print("Passive intelligence for IPs, domains and email headers.")
    print("Public data sources only; the target is never contacted.")
    print()


def section(title):
    print(f"\n{'=' * 60}\n {title}\n{'=' * 60}")


def record(label, value):
    print(f"{label:<16}: {value}")


def as_list(value):
    """Wrap scalars so API fields that vary between str and list iterate alike."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def only_list(value):
    return value if isinstance(value, list) else []


def first_value(source, *keys):
    """First key in `source` holding a real value (0 counts, None/'' do not)."""
    for key in keys:
        if source.get(key) not in (None, ""):
            return source[key]
    return None


def normalize_asn(value):
    text = str(value).strip()
    if not text:
        return ""
    return text if text.upper().startswith("AS") else f"AS{text}"


def iter_pairs(mapping, limit=None):
    """Flatten {key: [values]} into (key, value) pairs."""
    if not isinstance(mapping, dict):
        return
    count = 0
    for key, values in mapping.items():
        for value in as_list(values):
            yield key, value
            count += 1
            if limit and count >= limit:
                return


def ns_label(item):
    if isinstance(item, dict):
        item = item.get("name") or item.get("hostname") or ""
    return str(item).strip().rstrip(".")


def format_timestamp(value):
    try:
        moment = datetime.fromtimestamp(int(value), timezone.utc)
        return moment.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value)


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

def fetch(url, accept="application/json", timeout=10, user_agent=USER_AGENT):
    request = urllib.request.Request(
        url, headers={"User-Agent": user_agent, "Accept": accept}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read().decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def fetch_json(url, **kwargs):
    raw = fetch(url, **kwargs)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def ripestat(endpoint, resource=None, **params):
    """Return the `data` object of a RIPEstat call, or {} on any failure."""
    if resource is not None:
        params["resource"] = resource
    url = f"{RIPESTAT_API}/{endpoint}/data.json?{urllib.parse.urlencode(params)}"
    body = fetch_json(url)
    if not isinstance(body, dict):
        return {}
    if str(body.get("status", "")).lower() == "error":
        return {}
    call_status = str(body.get("data_call_status", "")).lower()
    if "unsupported" in call_status or call_status == "error":
        return {}
    data = body.get("data")
    return data if isinstance(data, dict) else {}


# --------------------------------------------------------------------------
# GraphML evidence graph
# --------------------------------------------------------------------------

NODE_FIELDS = ("label", "type", "evidence", "metadata")
EDGE_FIELDS = (
    "relation", "source_name", "temporal", "evidence", "first_seen", "last_seen"
)


class TraceGraph:
    """Directed evidence graph for one IP case, exportable as GraphML."""

    def __init__(self, target):
        self.nodes = {}
        self.edges = {}  # dict used as an ordered set
        self.add_node(target, "ip", evidence="Initial scan target")

    def add_node(self, label, node_type, evidence="", metadata=None):
        label = str(label or "").strip()
        if not label:
            return None
        key = (node_type.lower(), label.lower())
        node = self.nodes.setdefault(
            key,
            {"label": label, "type": node_type, "evidence": set(), "metadata": {}},
        )
        if evidence:
            node["evidence"].add(evidence.strip())
        if metadata:
            node["metadata"].update(
                {str(k): v for k, v in metadata.items() if v not in (None, "")}
            )
        return key

    def add_edge(self, source, target, relation, source_name="Unknown source",
                 temporal="time not specified", evidence="", first_seen="",
                 last_seen=""):
        if source is None or target is None:
            return
        self.edges[(
            source, target, relation, source_name, temporal, evidence,
            str(first_seen or ""), str(last_seen or ""),
        )] = None

    def export(self, path):
        def tag(name):
            return f"{{{GRAPHML_NS}}}{name}"

        def add_data(parent, key_id, text):
            ET.SubElement(parent, tag("data"), {"key": key_id}).text = text

        root = ET.Element(tag("graphml"))

        # Node and edge attributes share names ("evidence"), but GraphML key
        # ids must be unique, so they are prefixed by scope.
        for scope, fields in (("node", NODE_FIELDS), ("edge", EDGE_FIELDS)):
            for name in fields:
                ET.SubElement(root, tag("key"), {
                    "id": f"{scope[0]}_{name}", "for": scope,
                    "attr.name": name, "attr.type": "string",
                })

        graph = ET.SubElement(
            root, tag("graph"), {"id": "TraceGraph", "edgedefault": "directed"}
        )

        ids = {}
        for index, (key, node) in enumerate(self.nodes.items()):
            ids[key] = f"n{index}"
            element = ET.SubElement(graph, tag("node"), {"id": ids[key]})
            add_data(element, "n_label", node["label"])
            add_data(element, "n_type", node["type"])
            add_data(element, "n_evidence", " | ".join(sorted(node["evidence"])))
            add_data(element, "n_metadata", json.dumps(
                node["metadata"], ensure_ascii=False, sort_keys=True, default=str
            ))

        for index, (source, target, *values) in enumerate(self.edges):
            element = ET.SubElement(graph, tag("edge"), {
                "id": f"e{index}", "source": ids[source], "target": ids[target],
            })
            for field, value in zip(EDGE_FIELDS, values):
                add_data(element, f"e_{field}", value)

        if hasattr(ET, "indent"):
            ET.indent(root, space="  ")
        ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def guess_node_type(value):
    value = str(value).strip().rstrip(".")
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if "." in value and not any(ch.isspace() for ch in value):
        return "hostname"
    return "entity"


def populate_ip_graph(graph, ctx):
    ip = ctx["ip"]
    target = graph.add_node(ip, "ip", evidence="Initial scan target", metadata={
        "prefix": ctx["prefix"],
        "classification": ctx["classification"],
        "country": ctx["geo"]["country"],
        "region": ctx["geo"]["region"],
        "city": ctx["geo"]["city"],
        "rdap_name": ctx["rdap"].get("name"),
        "rdap_handle": ctx["rdap"].get("handle"),
    })

    def link(source, label, node_type, relation, source_name,
             temporal="current/observed", node_evidence="", **extra):
        node = graph.add_node(label, node_type, evidence=node_evidence)
        graph.add_edge(source, node, relation, source_name=source_name,
                       temporal=temporal, **extra)
        return node

    prefix = None
    if ctx["prefix"]:
        prefix = link(target, ctx["prefix"], "prefix",
                      "currently associated with routed prefix", "RIPEstat",
                      node_evidence="Prefix reported during the scan")

    for index, asn in enumerate(ctx["asns"]):
        asn_node = link(target, asn, "asn", "observed announcing ASN",
                        "RIPEstat network-info")
        if index == 0 and ctx["organization"] != "Unknown":
            link(asn_node, ctx["organization"], "organization", "listed holder",
                 "RIPEstat as-overview",
                 node_evidence="Organization listed by ASN overview")

    for item in ctx["prefix_asns"]:
        if not isinstance(item, dict) or not item.get("asn"):
            continue
        asn_node = link(prefix, normalize_asn(item["asn"]), "asn",
                        "reported prefix origin", "RIPEstat prefix-overview")
        if item.get("holder"):
            link(asn_node, item["holder"], "organization", "listed holder",
                 "RIPEstat prefix-overview",
                 node_evidence="Holder name returned with prefix origin")

    for ptr in ctx["ptr_records"]:
        link(target, str(ptr).rstrip("."), "hostname", "current PTR record",
             "DNS PTR query", node_evidence="PTR response observed during scan")

    for host, destination in iter_pairs(ctx["forward_nodes"]):
        destination = str(destination).strip().rstrip(".")
        link(graph.add_node(host, "hostname"), destination,
             guess_node_type(destination), "DNS-chain forward relationship",
             "RIPEstat DNS-chain", temporal="time not specified")

    for address, host in iter_pairs(ctx["reverse_nodes"]):
        link(graph.add_node(address, guess_node_type(address)),
             str(host).rstrip("."), "hostname",
             "DNS-chain reverse relationship", "RIPEstat DNS-chain",
             temporal="time not specified")

    for item in ctx["authoritative_nameservers"]:
        link(target, ns_label(item), "hostname",
             "DNS-chain lists authoritative nameserver", "RIPEstat DNS-chain",
             temporal="time not specified")

    for name in ctx["rdap_entities"]:
        link(target, name, "organization", "RDAP-listed entity", "RDAP",
             temporal="registration record",
             node_evidence="Entity listed in RDAP response")

    for origin in ctx["historical_origins"]:
        link(prefix, origin, "asn", "historical routing origin observed",
             "RIPEstat routing-history", temporal="historical")

    for route in ctx["routing_routes"]:
        if route != ctx["prefix"]:
            link(prefix, route, "prefix",
                 "route observed in historical routing response",
                 "RIPEstat routing-history", temporal="historical")

    for item in ctx["historical_records"]:
        link(target, item["domain"], "hostname", "historical DNS association",
             "Passive DNS", temporal="historical",
             node_evidence="Historical passive-DNS observation",
             evidence=f"Record type: {item['type'] or 'unknown'}",
             first_seen=format_timestamp(item["first_seen"]),
             last_seen=format_timestamp(item["last_seen"]))

    for item in ctx["related_prefixes"]:
        value = (first_value(item, "resource", "prefix")
                 if isinstance(item, dict) else item)
        link(prefix, value, "prefix", "RIPEstat related-prefix association",
             "RIPEstat prefix-overview", temporal="time not specified")


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

def query_dns(name, record_type):
    try:
        query = dns.message.make_query(name, dns.rdatatype.from_text(record_type))
        response = dns.query.udp(query, DNS_SERVER, timeout=3)
        if response.flags & dns.flags.TC:
            response = dns.query.tcp(query, DNS_SERVER, timeout=3)
        return [item.to_text() for rrset in response.answer for item in rrset]
    except (dns.exception.DNSException, OSError, ValueError):
        return []


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError:
        return []
    return list(dict.fromkeys(info[4][0] for info in infos))


def reverse_lookup(ip):
    try:
        return query_dns(dns.reversename.from_address(ip), "PTR")
    except (dns.exception.DNSException, ValueError):
        return []


def show_records(domain):
    section("DNS RECORDS")
    results = {}
    for record_type in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"):
        results[record_type] = query_dns(domain, record_type)
        if results[record_type]:
            print(f"\n[{record_type}]")
            for entry in results[record_type]:
                print(f"  {entry}")
    return results


def show_spf(txt_records):
    section("SPF")
    # TXT rdata comes back quoted, so strip before matching.
    spf = [t for t in txt_records if t.strip('"').lower().startswith("v=spf1")]
    if not spf:
        record("SPF", "No SPF record found")
    for entry in spf:
        record("SPF", entry)


def print_host_addresses(host):
    addresses = resolve_host(host)
    if not addresses:
        record("IP", "No address found")
    for address in addresses:
        record("IP", address)


def show_mx_infrastructure(mx_records):
    section("MX INFRASTRUCTURE")
    if not mx_records:
        record("MX", "No MX records found")
        return
    for entry in mx_records:
        parts = entry.split()
        if len(parts) < 2:
            continue
        host = parts[1].rstrip(".")
        print()
        record("Priority", parts[0])
        record("Host", host)
        print_host_addresses(host)


def show_ns_infrastructure(ns_records):
    section("NS INFRASTRUCTURE")
    if not ns_records:
        record("NS", "No NS records found")
        return
    for entry in ns_records:
        host = entry.rstrip(".")
        print()
        record("Nameserver", host)
        print_host_addresses(host)


def show_summary(domain, mx_records, ns_records):
    section("DNS SUMMARY")
    addresses = resolve_host(domain)
    for address in addresses or ["No address found"]:
        record("Address", address)
    record("MX Records", len(mx_records))
    record("NS Records", len(ns_records))


# --------------------------------------------------------------------------
# Certificate transparency and fingerprinting
# --------------------------------------------------------------------------

def query_crt_sh(domain):
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    entries = fetch_json(
        url, timeout=15, user_agent=f"Mozilla/5.0 (compatible; {USER_AGENT})"
    )
    if not isinstance(entries, list):
        return []
    names = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value", "")).split("\n"):
            name = name.strip().lower()
            if name and "*" not in name and (
                name == domain or name.endswith("." + domain)
            ):
                names.add(name)
    return sorted(names)


def show_certificate_transparency(domain):
    section("CERTIFICATE TRANSPARENCY & PASSIVE DNS")
    record("Target Domain", domain)
    print("\n[Querying public CT logs (crt.sh)]")

    names = query_crt_sh(domain)
    if not names:
        print()
        record("Discovered Assets", "No public CT log entries or connection failed")
        return

    shown = 30
    print()
    record("Discovered Assets", f"{len(names)} unique subdomain(s) found")
    print("\n[Subdomain Assets]")
    for name in names[:shown]:
        print(f"  - {name}")
    if len(names) > shown:
        print(f"  ... and {len(names) - shown} more not shown.")


def match_provider(text):
    text = text.lower()
    for provider, keywords in PROVIDER_SIGNATURES.items():
        if any(keyword in text for keyword in keywords):
            return provider.capitalize()
    return None


def show_fingerprint(target, is_ip=False, organization="Unknown", mx_records=()):
    section("INFRASTRUCTURE FINGERPRINT")
    record("Target", target)
    record("Target Type", "IP Address" if is_ip else "Domain")

    evidence = []
    provider = match_provider(organization)
    if provider:
        evidence.append(f"Organization match: {organization}")
    else:
        for mx in mx_records:
            provider = match_provider(mx)
            if provider:
                evidence.append(f"MX record signature match: {mx}")
                break

    print()
    record("Inferred Provider", provider or "Unknown / Unclassified")
    print("\n[Fingerprint Evidence]")
    for line in evidence or ["No strong provider signatures matched."]:
        print(f"  - {line}")


# --------------------------------------------------------------------------
# Passive DNS history (Robtex)
# --------------------------------------------------------------------------

def get_history_records(resource, kind="ip"):
    direction = "reverse" if kind == "ip" else "forward"
    raw = fetch(f"{ROBTEX_API}/pdns/{direction}/{resource}")
    records = []
    # The endpoint returns one JSON object per line rather than a JSON array.
    for line in (raw or "").splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        name = str(item.get("rrname", "")).rstrip(".")
        if name:
            records.append({
                "domain": name,
                "type": str(item.get("rrtype", "")),
                "first_seen": item.get("time_first"),
                "last_seen": item.get("time_last"),
            })
    return records


def base_domain(hostname):
    # Naive last-two-labels split; multi-part suffixes such as co.uk are not
    # handled, which is acceptable for summary counts.
    return ".".join(hostname.rstrip(".").lower().split(".")[-2:])


def show_historical_dns(records):
    section("HISTORICAL DNS")
    if not records:
        record("History", "No historical DNS data found")
        return
    for item in records:
        print(
            f"{item['domain']:<35} {item['type']:<8} "
            f"{format_timestamp(item['first_seen']):<23} "
            f"{format_timestamp(item['last_seen'])}"
        )


def show_historical_statistics(records):
    section("HISTORICAL STATISTICS")
    if not records:
        record("Records", "No historical DNS data")
        return

    hosts = {r["domain"] for r in records}
    types = Counter(r["type"] for r in records)
    tlds = Counter(r["domain"].rsplit(".", 1)[-1] for r in records if "." in r["domain"])

    first_seen, last_seen = [], []
    for r in records:
        try:
            first_seen.append(int(r["first_seen"]))
            last_seen.append(int(r["last_seen"]))
        except (TypeError, ValueError):
            continue

    record("Records", len(records))
    record("Unique Hosts", len(hosts))
    record("Unique Domains", len({base_domain(h) for h in hosts}))
    if first_seen:
        record("First Seen", format_timestamp(min(first_seen)))
        record("Last Seen", format_timestamp(max(last_seen)))

    print("\n[Record Types]")
    for name, count in types.most_common():
        print(f"  {name:<8} {count}")
    print("\n[TLDs]")
    for name, count in tlds.most_common():
        print(f"  .{name:<8} {count}")


def show_historical_naming(records):
    section("HISTORICAL NAMING")
    hosts = sorted({r["domain"] for r in records})
    if not hosts:
        record("Analysis", "No historical DNS data")
        return

    labels = [host.split(".")[0] for host in hosts]
    letters = [c.lower() for label in labels for c in label if c.isalpha()]
    vowels = sum(c in "aeiou" for c in letters)

    record("Hosts Analysed", len(hosts))
    record("Average Label", f"{sum(map(len, labels)) / len(labels):.2f} chars")
    record("Vowels", vowels)
    record("Consonants", len(letters) - vowels)
    record("Numeric Labels", sum(any(c.isdigit() for c in l) for l in labels))

    print("\n[Observed Hostnames]")
    for host in hosts[:25]:
        print(f"  {host}")
    if len(hosts) > 25:
        print(f"  ... and {len(hosts) - 25} more")


# --------------------------------------------------------------------------
# RDAP
# --------------------------------------------------------------------------

@lru_cache(maxsize=2)
def rdap_bootstrap(version):
    data = fetch_json(RDAP_BOOTSTRAP[version])
    return data if isinstance(data, dict) else {}


def get_rdap_server(ip):
    address = ipaddress.ip_address(ip)
    for service in only_list(rdap_bootstrap(address.version).get("services")):
        if len(service) < 2:
            continue
        for network in service[0]:
            try:
                if address not in ipaddress.ip_network(network, strict=False):
                    continue
            except ValueError:
                continue
            for server in service[1]:
                if server.startswith("https://"):
                    return server.rstrip("/")
    return None


def vcard_value(entity, name):
    card = entity.get("vcardArray")
    if not isinstance(card, list) or len(card) < 2:
        return None
    for prop in only_list(card[1]):
        if (isinstance(prop, list) and len(prop) >= 4
                and str(prop[0]).lower() == name):
            value = prop[3]
            if isinstance(value, list):
                return ", ".join(map(str, value))
            return str(value)
    return None


def rdap_entities_of(data):
    return [e for e in only_list(data.get("entities")) if isinstance(e, dict)]


def rdap_abuse_contacts(data):
    contacts = []
    for entity in rdap_entities_of(data):
        roles = [str(r).lower() for r in as_list(entity.get("roles"))]
        email = vcard_value(entity, "email")
        if "abuse" in roles and email and email not in contacts:
            contacts.append(email)
    return contacts


def rdap_entity_names(data):
    names = []
    for entity in rdap_entities_of(data):
        name = vcard_value(entity, "fn")
        if name and name not in names:
            names.append(name)
    return names


def show_rdap(ip):
    section("RDAP REGISTRATION")
    server = get_rdap_server(ip)
    if not server:
        record("RDAP", "No authoritative RDAP server found")
        return {}

    record("Server", server)
    data = fetch_json(f"{server}/ip/{ip}", accept="application/rdap+json")
    if not isinstance(data, dict):
        record("RDAP", "Lookup failed")
        return {}

    for label, key in (("Name", "name"), ("Handle", "handle"),
                       ("Start", "startAddress"), ("End", "endAddress"),
                       ("Country", "country")):
        record(label, data.get(key, "Unknown"))

    status = data.get("status")
    if isinstance(status, list):
        record("Status", ", ".join(map(str, status)))

    events = [e for e in only_list(data.get("events")) if isinstance(e, dict)]
    if events:
        print("\n[Registration Events]")
        for event in events:
            print(f"  {event.get('eventAction', 'Unknown'):<20} "
                  f"{event.get('eventDate', 'Unknown')}")

    for name in rdap_entity_names(data):
        record("Entity", name)

    role_lines = []
    for entity in rdap_entities_of(data):
        name = vcard_value(entity, "fn")
        roles = as_list(entity.get("roles"))
        if name and roles:
            role_lines.append(f"  {name} -> {', '.join(map(str, roles))}")
    if role_lines:
        print("\n[Entity Roles]")
        print("\n".join(role_lines))

    abuse = rdap_abuse_contacts(data)
    for contact in abuse or ["No abuse email in RDAP"]:
        record("Abuse", contact)

    remarks = [r for r in only_list(data.get("remarks")) if isinstance(r, dict)]
    if remarks:
        print("\n[Remarks]")
        for remark in remarks:
            for line in only_list(remark.get("description")):
                print(f"  {line}")

    return data


# --------------------------------------------------------------------------
# IP intelligence sections
# --------------------------------------------------------------------------

def describe_address(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "Unknown", "Unknown"

    # Loopback and link-local also report is_private, so test them first.
    if address.is_loopback:
        scope = "Loopback"
    elif address.is_link_local:
        scope = "Link-Local"
    elif address.is_private:
        scope = "Private"
    elif address.is_global:
        scope = "Global"
    else:
        scope = "Special / Reserved"

    version = f"IPv{address.version}"
    record("IP Version", version)
    record("Scope", scope)
    return version, scope


def show_network_info(ip):
    data = ripestat("network-info", ip)
    prefix = data.get("prefix")
    record("Announced Prefix", prefix or "No routed prefix found")

    asns = []
    for asn in only_list(data.get("asns")):
        if isinstance(asn, dict):
            asn = asn.get("asn", asn.get("resource", ""))
        asn = normalize_asn(asn)
        if asn:
            asns.append(asn)
    record("ASN", ", ".join(asns) if asns else "No announcing ASN found")
    return prefix, asns


def show_asn_overview(asn):
    data = ripestat("as-overview", asn)
    holder = data.get("holder") or "Unknown"
    record("Organization", holder)
    if data.get("announced") is not None:
        record("ASN Announced", data["announced"])
    return holder


def show_prefix_overview(prefix):
    data = ripestat("prefix-overview", prefix)
    announced = data.get("announced")
    if announced is not None:
        record("Prefix Announced", announced)

    origins = only_list(data.get("asns"))
    if origins:
        print("\n[Prefix Origins]")
        for item in origins[:15]:
            if isinstance(item, dict):
                line = f"AS{item.get('asn', 'Unknown')}"
                if item.get("holder"):
                    line += f" -> {item['holder']}"
            else:
                line = str(item)
            print(f"  {line}")

    related = only_list(data.get("related_prefixes"))
    if related:
        print("\n[Related Prefixes]")
        for item in related[:15]:
            if isinstance(item, dict):
                item = first_value(item, "resource", "prefix") or "Unknown"
            print(f"  {item}")

    return announced, origins, related


def show_rir(prefix):
    data = ripestat("rir", prefix)
    resources = only_list(data.get("rirs") or data.get("resources"))
    name, country = "Unknown", "Unknown"
    if resources:
        print("\n[RIR]")
    for item in resources:
        if not isinstance(item, dict):
            print(f"  {item}")
            continue
        rir = item.get("rir", item.get("name", "Unknown"))
        item_country = item.get("country", "")
        if name == "Unknown":
            name = rir
        if item_country and country == "Unknown":
            country = item_country
        print(f"  {rir} / {item_country}" if item_country else f"  {rir}")
    return name, country


def show_abuse_contact(ip):
    data = ripestat("abuse-contact-finder", ip)
    contacts = only_list(data.get("abuse_contacts"))
    for contact in contacts or ["No abuse contact found"]:
        record("Abuse Contact", contact)
    authoritative = data.get("authoritative_rir")
    if authoritative:
        record("Authoritative RIR", authoritative)
    return authoritative


def show_geolocation(ip):
    data = ripestat("maxmind-geo-lite", ip)

    # Results may be nested under located_resources; fall back to flat keys.
    geo = data
    located = only_list(data.get("located_resources"))
    if located and isinstance(located[0], dict):
        locations = only_list(located[0].get("locations"))
        if locations and isinstance(locations[0], dict):
            geo = locations[0]

    country = (first_value(geo, "country_name", "countryName", "country_name_en")
               or first_value(geo, "country", "country_code", "countryCode")
               or "Unknown")
    region = first_value(geo, "region", "region_name", "regionName") or "Unknown"
    city = first_value(geo, "city", "city_name") or "Unknown"
    lat = first_value(geo, "latitude", "lat")
    lon = first_value(geo, "longitude", "lon", "lng")

    record("Country", country)
    record("Region", region)
    if city != "Unknown":
        record("City", city)
    if lat is not None and lon is not None:
        record("Coordinates", f"{lat}, {lon}")
    return {"country": country, "region": region, "city": city}


def show_reverse_dns(ip):
    print("\n[REVERSE DNS]")
    ptr_records = reverse_lookup(ip)
    for ptr in ptr_records or ["No PTR record found"]:
        print(f"  {ptr}")
    return ptr_records


def classify_ip(organization, ptr_records):
    combined = f"{organization} {' '.join(ptr_records)}".lower()
    if any(term in combined for term in HOSTING_TERMS):
        return "Hosting / Cloud"
    if any(term in combined for term in ("vps", "server", "cloud")):
        return "Likely Hosting"
    return "Unclassified"


def show_classification(organization, ptr_records):
    section("IP CLASSIFICATION")
    classification = classify_ip(organization, ptr_records)
    record("Classification", classification)
    record("Method", "Heuristic / Public Data")
    return classification


def show_public_infrastructure(ip):
    section("PUBLIC INFRASTRUCTURE")
    data = ripestat("dns-chain", ip)
    reverse_nodes = data.get("reverse_nodes") or {}
    forward_nodes = data.get("forward_nodes") or {}
    nameservers = only_list(data.get("authoritative_nameservers"))

    pairs = list(iter_pairs(reverse_nodes))
    for address, host in pairs:
        record("PTR Relationship", f"{address} -> {host}")
    if not pairs:
        record("PTR Relationship", "No DNS-chain PTR relationship found")

    pairs = list(iter_pairs(forward_nodes, 25))
    for host, target in pairs:
        record("DNS Relationship", f"{host} -> {target}")
    if not pairs:
        record("DNS Relationship", "No forward DNS relationships found")

    for item in nameservers:
        record("Authoritative NS", item)

    return reverse_nodes, forward_nodes, nameservers


def show_routing_visibility(resource):
    section("ROUTING VISIBILITY")
    data = ripestat("visibility", resource, include="peers_seeing")
    visibility = data.get("visibility")
    peers = data.get("peers_seeing")

    record("Visibility", visibility if visibility is not None else "Unknown")
    if isinstance(peers, list):
        record("Peers Seeing", len(peers))
    elif peers is not None:
        record("Peers Seeing", peers)
    return visibility


def show_routing_history(ip, prefix):
    section("ROUTING HISTORY")
    data = ripestat("routing-history", prefix, max_rows="50",
                    normalise_visibility="true")
    origins = only_list(data.get("by_origin"))
    if not origins:
        record("History", "No routing history found")
        return [], []

    try:
        target_ip = ipaddress.ip_address(ip)
    except ValueError:
        target_ip = None

    print("[Observed Origins]")
    historical_origins, routes = [], []

    for origin in origins[:15]:
        if not isinstance(origin, dict):
            continue
        asn = normalize_asn(origin.get("origin", "Unknown"))

        # Only report routes that actually cover the scanned address.
        covering = []
        for route in only_list(origin.get("prefixes"))[:5]:
            if not isinstance(route, dict):
                continue
            route_prefix = route.get("prefix", "Unknown")
            try:
                network = ipaddress.ip_network(route_prefix, strict=False)
            except ValueError:
                continue
            if target_ip and target_ip in network:
                covering.append((route, route_prefix, network.prefixlen))

        if not covering:
            continue

        if asn not in historical_origins:
            historical_origins.append(asn)
        print(f"  {asn}")

        for route, route_prefix, length in covering:
            if route_prefix not in routes:
                routes.append(route_prefix)
            tags = ["Covers Target"]
            if length < BROAD_PREFIX_LENGTH:
                tags.append("Broad Prefix")
            print(f"    {route_prefix} [{', '.join(tags)}]")

            for timeline in only_list(route.get("timelines"))[-5:]:
                if not isinstance(timeline, dict):
                    continue
                print(f"      {timeline.get('starttime', 'Unknown')} -> "
                      f"{timeline.get('endtime', 'ongoing')}")
                if timeline.get("visibility") is not None:
                    print(f"        Visibility: {timeline['visibility']}")
                if timeline.get("full_peers_seeing") is not None:
                    print(f"        Peers Seeing: {timeline['full_peers_seeing']}")

    return historical_origins, routes


def show_address_space(prefix):
    section("ADDRESS SPACE")
    usage = ripestat("address-space-usage", prefix)
    if not usage:
        record("Address Space", "No usable RIPEstat data returned")
        return 0, 0

    assignments = only_list(usage.get("assignments"))
    allocations = only_list(usage.get("allocations"))
    record("Assignments", len(assignments))
    record("Allocations", len(allocations))

    if assignments:
        print("\n[Assignments]")
        for item in assignments[:15]:
            if isinstance(item, dict):
                print(f"  {item.get('address_range', 'Unknown'):<25} "
                      f"{item.get('asn_name', 'Unknown'):<25} "
                      f"{item.get('status', 'Unknown')}")

    if allocations:
        print("\n[Allocations]")
        for item in allocations[:15]:
            if not isinstance(item, dict):
                continue
            line = (f"  {item.get('allocation', item.get('address_range', 'Unknown')):<25} "
                    f"{item.get('asn_name', 'Unknown'):<25} "
                    f"{item.get('status', 'Unknown'):<18}")
            if item.get("assignments") is not None:
                line += f" Assignments: {item['assignments']}"
            print(line.rstrip())

    return len(assignments), len(allocations)


def show_transfer_history(prefix):
    section("TRANSFER HISTORY")
    data = ripestat("transfer-history", prefix)
    fields = ("sourceHolderName", "recipientHolderName", "transferTime",
              "sourceResource", "recipientResource")
    transfers = [
        t for t in only_list(data.get("transfers"))
        if isinstance(t, dict) and any(t.get(f) for f in fields)
    ]
    if not transfers:
        record("Transfers", "No public transfer history found")
        return 0

    for item in transfers:
        source = item.get("sourceHolderName")
        recipient = item.get("recipientHolderName")
        if source or recipient:
            record("Transfer", f"{source or 'Unknown'} -> {recipient or 'Unknown'}")
        else:
            record("Transfer", "Holder information unavailable")
        record("Transfer Time", item.get("transferTime", "Unknown"))
        if item.get("sourceResource"):
            record("Source Resource", item["sourceResource"])
        if item.get("recipientResource"):
            record("Recipient Resource", item["recipientResource"])
    return len(transfers)


def sum_counts(node, names):
    """Sum numeric values stored under any of `names`, at any nesting depth."""
    total, found = 0, False
    if isinstance(node, dict):
        children = node.items()
    elif isinstance(node, list):
        children = ((None, child) for child in node)
    else:
        return total, found

    for key, value in children:
        numeric = isinstance(value, (int, float)) and not isinstance(value, bool)
        if key is not None and str(key).lower() in names and numeric:
            total += value
            found = True
        else:
            sub_total, sub_found = sum_counts(value, names)
            total += sub_total
            found = found or sub_found
    return total, found


def show_asn_prefix_stats(asn):
    section("ASN PREFIX STATISTICS")
    data = ripestat("ris-prefixes", asn, list_prefixes="false",
                    types="o,t", af="v4,v6")
    counts = data.get("counts", {})

    originating, found_o = sum_counts(
        counts, {"originating", "origin", "originated", "o"})
    transiting, found_t = sum_counts(counts, {"transiting", "transit", "t"})
    originating = originating if found_o else None
    transiting = transiting if found_t else None

    if originating is not None:
        record("Originating Prefixes (API Reported)", originating)
    if transiting is not None:
        record("Transiting Prefixes (API Reported)", transiting)

    if originating is None and transiting is None:
        record("Prefix Statistics", "Count structure not recognized")
        print("\n[RIPEstat Response]")
        print(json.dumps(data, indent=2) if data
              else "  No usable RIS prefix data returned")

    return originating, transiting


# --------------------------------------------------------------------------
# IP report sections built from the collected context
# --------------------------------------------------------------------------

def show_relationships(ctx):
    section("INFRASTRUCTURE RELATIONSHIPS")
    ip, prefix = ctx["ip"], ctx["prefix"]
    count = 0

    def rel(label, text):
        nonlocal count
        record(label, text)
        count += 1

    if prefix:
        rel("IP -> Prefix", f"{ip} -> {prefix}")
    for asn in ctx["asns"]:
        rel("IP -> ASN", f"{ip} -> {asn}")

    if prefix:
        for item in ctx["prefix_asns"][:15]:
            if not isinstance(item, dict) or item.get("asn") is None:
                continue
            line = f"{prefix} -> {normalize_asn(item['asn'])}"
            if item.get("holder"):
                line += f" ({item['holder']})"
            rel("Prefix -> ASN", line)

    if ctx["ptr_records"]:
        for ptr in ctx["ptr_records"]:
            rel("IP -> PTR", f"{ip} -> {ptr}")
    else:
        record("IP -> PTR", "No current PTR relationship")

    forward = list(iter_pairs(ctx["forward_nodes"], 15))
    for host, target in forward:
        rel("Forward DNS", f"{host} -> {target}")
    if not forward:
        record("Forward DNS", "No public forward relationship")

    for address, host in iter_pairs(ctx["reverse_nodes"], 15):
        rel("Reverse DNS", f"{address} -> {host}")
    for item in ctx["authoritative_nameservers"]:
        rel("IP -> Auth NS", f"{ip} -> {item}")
    for name in ctx["rdap_entities"]:
        rel("IP -> RDAP Entity", f"{ip} -> {name}")

    if ctx["historical_origins"]:
        print("\n[Historical Routing Origins]")
        for origin in ctx["historical_origins"]:
            print(f"  {origin}")

    record("Relationships", count)
    return count


def show_evidence(ctx):
    section("EVIDENCE & HEURISTICS")
    hist_hosts = {r["domain"] for r in ctx["historical_records"]}

    print("[Evidence]")
    lines = []
    if ctx["prefix"]:
        lines.append(f"Current routed prefix: {ctx['prefix']}")
    if ctx["asns"]:
        lines.append(f"Current announcing ASN(s): {', '.join(ctx['asns'])}")
    if ctx["organization"] != "Unknown":
        lines.append(f"ASN holder: {ctx['organization']}")
    if ctx["prefix_announced"] is not None:
        lines.append(f"Prefix announced: {ctx['prefix_announced']}")
    if ctx["ptr_records"]:
        lines.append(f"Current PTR record(s): {len(ctx['ptr_records'])}")
    else:
        lines.append("No current PTR record found")
    if ctx["historical_origins"]:
        lines.append("Historical routing origins observed: "
                     f"{', '.join(ctx['historical_origins'])}")
    if ctx["rdap_entities"]:
        lines.append(f"RDAP entity/entities: {', '.join(ctx['rdap_entities'])}")
    if hist_hosts:
        lines.append(f"Historical DNS hostnames observed: {len(hist_hosts)}")
    for line in lines:
        print(f"  [EVIDENCE] {line}")

    print("\n[Heuristics]")
    print(f"  [HEURISTIC] IP classification: {ctx['classification']}")
    print("  [HEURISTIC] Classification is based on public registration, "
          "routing and naming data.")
    print("  [HEURISTIC] Classification does not establish who operates the IP.")

    print("\n[Unknown / Unresolved]")
    geo = ctx["geo"]
    checks = (
        (not ctx["ptr_records"], "No current PTR hostname"),
        (not ctx["forward_nodes"], "No public forward DNS relationship"),
        (not ctx["rdap_entities"], "No RDAP entity name extracted"),
        (not ctx["historical_origins"], "No historical routing origin extracted"),
        (not ctx["historical_records"], "No historical DNS records found"),
        (geo["country"] == "Unknown", "Geolocation country unavailable"),
        (geo["region"] == "Unknown", "Geolocation region unavailable"),
        (ctx["visibility"] is None, "Routing visibility data unavailable"),
        (ctx["originating"] is None and ctx["transiting"] is None,
         "ASN prefix statistics unavailable"),
        (ctx["rir_name"] == "Unknown", "Authoritative RIR unverified"),
    )
    unknowns = [message for failed, message in checks if failed]
    for message in unknowns:
        print(f"  [UNKNOWN] {message}")
    record("Unknown Items", len(unknowns))


def show_intel_summary(ctx):
    section("INTELLIGENCE SUMMARY")
    geo = ctx["geo"]
    hist_hosts = {r["domain"] for r in ctx["historical_records"]}

    record("Target", ctx["ip"])
    record("IP Version", ctx["ip_version"])
    record("Scope", ctx["scope"])
    record("Prefix", ctx["prefix"] or "Unknown")
    record("Current ASN", ", ".join(ctx["asns"]) or "Unknown")
    record("ASN Holder", ctx["organization"])
    record("Prefix Announced",
           "Unknown" if ctx["prefix_announced"] is None else ctx["prefix_announced"])
    record("Classification", ctx["classification"])
    record("Country", geo["country"])
    if geo["region"] != "Unknown":
        record("Region", geo["region"])
    if geo["city"] != "Unknown":
        record("City", geo["city"])
    record("RIR", ctx["rir_name"])
    if ctx["rir_country"] != "Unknown":
        record("RIR Country", ctx["rir_country"])
    record("PTR Records", len(ctx["ptr_records"]))
    record("Historical Hosts", len(hist_hosts))
    record("Historical Origins",
           ", ".join(ctx["historical_origins"]) or "None observed")
    record("Relationships", ctx["relationship_count"])
    record("Assignments", ctx["assignments"])
    record("Allocations", ctx["allocations"])
    record("Transfers", ctx["transfers"])
    if ctx["originating"] is not None:
        record("Originating Prefixes (API Reported)", ctx["originating"])
    if ctx["transiting"] is not None:
        record("Transiting Prefixes (API Reported)", ctx["transiting"])

    print("\n[Assessment Boundaries]")
    print("  Trace reports public observations and heuristics.")
    print("  Infrastructure ownership and operational control are not "
          "inferred solely from these records.")
    print("  Historical routing origins describe observed routing data, "
          "not necessarily organizational relationships.")


def show_observations(ctx):
    section("OBSERVATIONS")
    notes = []
    hist_hosts = {r["domain"] for r in ctx["historical_records"]}

    if ctx["prefix"]:
        notes.append(f"IP is currently associated with routed prefix {ctx['prefix']}")
    if ctx["asns"]:
        notes.append(f"IP has public routing data for {', '.join(ctx['asns'])}")
    if ctx["ptr_records"]:
        notes.append(f"IP has {len(ctx['ptr_records'])} current PTR record(s)")
    else:
        notes.append("IP has no current PTR record")
    if ctx["forward_nodes"]:
        notes.append("DNS-chain data contains forward relationships")
    if ctx["reverse_nodes"]:
        notes.append("DNS-chain data contains reverse relationships")
    if hist_hosts:
        notes.append(f"Historical DNS contains {len(hist_hosts)} unique hostnames")
    if ctx["historical_origins"]:
        notes.append("Historical routing contains "
                     f"{len(ctx['historical_origins'])} observed origin ASN(s)")
    if ctx["rdap_entities"]:
        notes.append(f"RDAP identifies {len(ctx['rdap_entities'])} public entity name(s)")
    if ctx["organization"] != "Unknown":
        notes.append(f"Registered ASN holder is listed as {ctx['organization']}")
    if ctx["classification"] != "Unclassified":
        notes.append("Public-data heuristic classifies the IP as "
                     f"{ctx['classification']}")

    for note in notes:
        print(f"- {note}")


def show_ip_intelligence(ip, history=False, graph=None):
    section("IP INTELLIGENCE")
    record("IP", ip)
    ip_version, scope = describe_address(ip)

    prefix, asns = show_network_info(ip)
    organization = show_asn_overview(asns[0]) if asns else "Unknown"
    prefix_announced, prefix_asns, related_prefixes = (
        show_prefix_overview(prefix) if prefix else (None, [], [])
    )

    rir_name, rir_country = show_rir(prefix) if prefix else ("Unknown", "Unknown")
    authoritative_rir = show_abuse_contact(ip)
    if rir_name == "Unknown" and authoritative_rir:
        rir_name = authoritative_rir.lower()

    geo = show_geolocation(ip)
    rdap = show_rdap(ip)
    ptr_records = show_reverse_dns(ip)

    show_fingerprint(ip, is_ip=True, organization=organization)
    classification = show_classification(organization, ptr_records)

    reverse_nodes, forward_nodes, nameservers = show_public_infrastructure(ip)
    visibility = show_routing_visibility(prefix or ip)

    historical_origins, routing_routes = (
        show_routing_history(ip, prefix) if prefix else ([], [])
    )
    assignments, allocations = show_address_space(prefix) if prefix else (0, 0)
    transfers = show_transfer_history(prefix) if prefix else 0
    originating, transiting = (
        show_asn_prefix_stats(asns[0]) if asns else (None, None)
    )

    historical_records = get_history_records(ip)
    if history:
        show_historical_dns(historical_records)
    if historical_records:
        show_historical_statistics(historical_records)
        show_historical_naming(historical_records)

    ctx = {
        "ip": ip, "ip_version": ip_version, "scope": scope,
        "prefix": prefix, "asns": asns, "organization": organization,
        "prefix_announced": prefix_announced, "prefix_asns": prefix_asns,
        "related_prefixes": related_prefixes,
        "rir_name": rir_name, "rir_country": rir_country,
        "geo": geo, "rdap": rdap, "rdap_entities": rdap_entity_names(rdap),
        "ptr_records": ptr_records, "classification": classification,
        "reverse_nodes": reverse_nodes, "forward_nodes": forward_nodes,
        "authoritative_nameservers": nameservers, "visibility": visibility,
        "historical_origins": historical_origins,
        "routing_routes": routing_routes,
        "assignments": assignments, "allocations": allocations,
        "transfers": transfers,
        "originating": originating, "transiting": transiting,
        "historical_records": historical_records,
    }

    ctx["relationship_count"] = show_relationships(ctx)
    show_evidence(ctx)
    show_intel_summary(ctx)
    show_observations(ctx)

    if graph is not None:
        populate_ip_graph(graph, ctx)


# --------------------------------------------------------------------------
# Email header analysis
# --------------------------------------------------------------------------

def load_email(path):
    try:
        with open(path, "rb") as handle:
            return BytesParser(policy=policy.default).parse(handle)
    except OSError as error:
        print(f"EMAIL ERROR: {error}")
        return None


def show_fields(title, message, names):
    section(title)
    for name in names:
        record(name, message.get(name, "Unknown"))


def show_authentication(message):
    section("AUTHENTICATION")
    results = message.get("Authentication-Results")
    if results:
        print(results)
    else:
        record("Authentication", "No Authentication-Results header found")


def show_received(message):
    section("RECEIVED CHAIN")
    hops = message.get_all("Received", [])
    if not hops:
        record("Received", "No Received headers found")
        return
    for number, hop in enumerate(hops, 1):
        print(f"\n[{number}]")
        print(hop)


def show_headers(message):
    section("HEADERS")
    interesting = (
        "X-Mailer", "User-Agent", "X-Originating-IP", "X-Sender-IP",
        "X-Forwarded-For", "DKIM-Signature", "ARC-Authentication-Results",
        "ARC-Seal", "ARC-Message-Signature",
    )
    for header in interesting:
        for value in message.get_all(header, []):
            record(header, value)


def analyze_email(path):
    message = load_email(path)
    if not message:
        return

    show_fields("MESSAGE", message,
                ("Subject", "From", "To", "Date", "Message-ID"))
    show_authentication(message)
    show_fields("SENDER", message, ("From", "Return-Path", "Reply-To"))
    show_received(message)
    show_headers(message)
    show_fields("EMAIL SUMMARY", message,
                ("Subject", "From", "Reply-To", "Return-Path", "Date"))
    record("Received Hops", len(message.get_all("Received", [])))


# --------------------------------------------------------------------------
# Target dispatch
# --------------------------------------------------------------------------

def analyze_domain(domain):
    records = show_records(domain)
    show_spf(records["TXT"])
    show_mx_infrastructure(records["MX"])
    show_fingerprint(domain, mx_records=records["MX"])
    show_certificate_transparency(domain)
    show_ns_infrastructure(records["NS"])
    show_summary(domain, records["MX"], records["NS"])


def analyze_target(target, history, graph):
    try:
        ipaddress.ip_address(target)
    except ValueError:
        analyze_domain(target)
    else:
        show_ip_intelligence(target, history=history, graph=graph)


# --------------------------------------------------------------------------
# Case logging
# --------------------------------------------------------------------------

class CaseLog:
    """Tee stdout into CaseLogs/Case_NNN/case.txt next to this script."""

    def __init__(self):
        base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "CaseLogs")
        os.makedirs(base, exist_ok=True)
        self.number = self._next_number(base)
        self.path = os.path.join(base, f"Case_{self.number:03d}")
        os.makedirs(self.path, exist_ok=True)
        self.report = os.path.join(self.path, "case.txt")
        self._chunks = []

    @staticmethod
    def _next_number(base):
        highest = 0
        for name in os.listdir(base):
            prefix, _, suffix = name.partition("_")
            if prefix == "Case" and suffix.isdigit():
                highest = max(highest, int(suffix))
        return highest + 1

    def write(self, text):
        sys.__stdout__.write(text)
        self._chunks.append(text)

    def flush(self):
        sys.__stdout__.flush()

    def save(self):
        footer = f"\n{'=' * 60}\n END OF CASE\n{'=' * 60}\n"
        try:
            with open(self.report, "w", encoding="utf-8") as handle:
                handle.write("".join(self._chunks) + footer)
        except OSError as error:
            sys.__stdout__.write(f"CASE LOGGER ERROR: {error}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Passive intelligence on IPs, domains and email headers."
    )
    parser.add_argument("target", help="IP address, domain or .eml file")
    parser.add_argument("--history", action="store_true",
                        help="print the full passive DNS table for IP targets")
    parser.add_argument("--version", action="version", version=f"Trace {VERSION}")
    args = parser.parse_args()

    target = args.target.strip()
    is_email = target.lower().endswith(".eml")
    if not is_email:
        target = target.lower().rstrip(".")

    graph = None
    if not is_email:
        try:
            graph = TraceGraph(str(ipaddress.ip_address(target)))
        except ValueError:
            pass

    case = CaseLog()
    try:
        with redirect_stdout(case):
            banner()
            started = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
            print(f"{'File:' if is_email else 'Target:':<10}{target}")
            print(f"{'Started:':<10}{started}")
            print(f"{'Case:':<10}Case_{case.number:03d}")

            if is_email:
                analyze_email(target)
            else:
                analyze_target(target, args.history, graph)
    finally:
        case.save()
        if graph is not None:
            graph_path = os.path.join(case.path, "graph.graphml")
            try:
                graph.export(graph_path)
                print(f"\nGraphML saved: {graph_path}")
            except Exception as error:
                print(f"\nGRAPHML ERROR: {error}\n"
                      "The case.txt report was saved normally.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nInterrupted.")
        sys.exit(1)
