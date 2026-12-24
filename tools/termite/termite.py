#!/usr/bin/env python3
"""Termite: finds the dead wood in a FortiGate rule base, offline.

Reads a FortiGate configuration backup and, optionally, an export of the policy
hit counters. Reports policies that can never match, any-to-any accept policies
and policies that no traffic uses. It never connects to a firewall and never
changes anything. Python 3.9 or later, standard library only.
"""
import argparse
import csv
import html
import io
import ipaddress
import json
import re
import sys
from bisect import bisect_right
from collections import namedtuple
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path

__version__ = "0.1.0"


class TermiteError(Exception):
    """A problem the user can act on. Shown without a traceback."""


# --------------------------------------------------------------------------
# 1. FortiOS configuration parser
# --------------------------------------------------------------------------

class Node:
    """A 'config' block or an 'edit' entry."""
    __slots__ = ("attrs", "entries", "children")

    def __init__(self):
        self.attrs = {}      # set key -> list of values
        self.entries = {}    # edit name -> Node, in file order
        self.children = {}   # config path -> Node

    def table(self, path):
        node = self.children.get(path)
        return node.entries if node else {}

    def get(self, key, default=""):
        values = self.attrs.get(key)
        return values[0] if values else default

    def list(self, key):
        return self.attrs.get(key, [])

    def on(self, key):
        return self.get(key) == "enable"


_TOKEN = re.compile(r'"((?:\\.|[^"\\])*)"|([^\s"]+)|(\n)|[^\S\n]+', re.S)
_ESCAPE = re.compile(r"\\(.)", re.S)


def _statements(text):
    """Yield (line number, [tokens]). Quoted values may span several lines."""
    pos, line, start, words = 0, 1, 1, []
    size = len(text)
    while pos < size:
        if not words and text[pos] == "#":          # comment or file header
            newline = text.find("\n", pos)
            pos = size if newline < 0 else newline
            continue
        match = _TOKEN.match(text, pos)
        if not match:
            raise TermiteError(f"Line {line}: a quoted value is never closed. Is the file complete?")
        pos = match.end()
        quoted, bare, newline = match.groups()
        if newline:
            if words:
                yield start, words
                words = []
            line += 1
            continue
        if quoted is None and bare is None:
            continue
        if not words:
            start = line
        if quoted is not None:
            words.append(_ESCAPE.sub(r"\1", quoted))
            line += quoted.count("\n")
        else:
            words.append(bare)
    if words:
        yield start, words


def parse_config(text):
    """Parse a FortiOS configuration into a tree. Returns the root Node."""
    text = text.replace("\r\n", "\n")
    root = Node()
    stack = [(root, "block")]
    seen_config = False
    for line, words in _statements(text):
        verb, args = words[0], words[1:]
        node, kind = stack[-1]
        if verb == "config" and args:
            seen_config = True
            stack.append((node.children.setdefault(" ".join(args), Node()), "block"))
        elif verb == "edit" and args:
            if kind == "entry" or len(stack) == 1:
                raise TermiteError(f"Line {line}: 'edit' in an unexpected place. Is the file complete?")
            stack.append((node.entries.setdefault(args[0], Node()), "entry"))
        elif verb == "next":
            if kind != "entry":
                raise TermiteError(f"Line {line}: 'next' without a matching 'edit'.")
            stack.pop()
        elif verb == "end":
            if kind == "entry":
                stack.pop()
            if len(stack) == 1:
                raise TermiteError(f"Line {line}: 'end' without a matching 'config'.")
            stack.pop()
        elif verb == "set" and args:
            node.attrs[args[0]] = args[1:]
        elif verb == "append" and args:
            node.attrs.setdefault(args[0], []).extend(args[1:])
        elif verb == "unset" and args:
            node.attrs.pop(args[0], None)
        # Anything else (a CLI prompt, for example) is not configuration.
    if not seen_config:
        raise TermiteError("No FortiGate configuration found. Termite needs a plain-text backup; "
                           "a password-encrypted one cannot be read.")
    if len(stack) != 1:
        raise TermiteError("The configuration stops in the middle of a block. "
                           "Take a new backup: results from a truncated file would be wrong.")
    return root


# --------------------------------------------------------------------------
# 2. Sets of addresses and ports
#    Known values are sorted tuples of inclusive (low, high) ranges.
#    Values a backup cannot resolve (FQDN, geography...) are Unknown markers.
# --------------------------------------------------------------------------

# bound: ranges that surely contain the unknown value, or None if there are none.
Unknown = namedtuple("Unknown", "kind name bound")
Dim = namedtuple("Dim", "known unknown")

V4 = ((0, 2**32 - 1),)
_V6_BASE = 2**40                       # IPv6 lives above IPv4 on the same number line
V6 = ((_V6_BASE, _V6_BASE + 2**128 - 1),)
_PORTS = 65536
ALL_SERVICES = ((0, 256 * _PORTS - 1),)


def merge(ranges):
    out = []
    for low, high in sorted(ranges):
        if out and low <= out[-1][1] + 1:
            if high > out[-1][1]:
                out[-1] = (out[-1][0], high)
        else:
            out.append((low, high))
    return tuple(out)


@lru_cache(maxsize=1 << 17)
def minus(a, b):
    out = []
    for low, high in a:
        for blow, bhigh in b:
            if bhigh < low:
                continue
            if blow > high:
                break
            if blow > low:
                out.append((low, blow - 1))
            low = bhigh + 1
            if low > high:
                break
        if low <= high:
            out.append((low, high))
    return tuple(out)


@lru_cache(maxsize=1 << 17)
def common(a, b):
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        low, high = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if low <= high:
            out.append((low, high))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def _covered(item, dim):
    """True if every value the unknown item may take is inside dim."""
    if item in dim.unknown:
        return True
    if item.kind == "vip":        # DNAT traffic: only a deny with match-vip and an "all" destination
        return any(u.kind == "match-vip" and u.bound in (V4, V6) and u.name == item.name[0]
                   for u in dim.unknown)
    if item.kind == "match-vip":
        return any(u.kind == "match-vip" and u.name == item.name and not minus(item.bound, u.bound)
                   for u in dim.unknown)
    return item.bound is not None and not minus(item.bound, dim.known)


@lru_cache(maxsize=1 << 18)
def split(mine, theirs):
    """Split 'mine' into (surely inside 'theirs', the rest)."""
    inside = frozenset(u for u in mine.unknown if _covered(u, theirs))
    return (Dim(common(mine.known, theirs.known), inside),
            Dim(minus(mine.known, theirs.known), mine.unknown - inside))


def _empty(dim):
    return not dim.known and not dim.unknown


def subtract(box, other):
    """Remove from box the traffic other surely matches. None if they do not meet."""
    halves = []
    for mine, theirs in zip(box, other):
        inside, outside = split(mine, theirs)
        if _empty(inside):
            return None
        halves.append((inside, outside))
    pieces, head = [], []
    for i, (inside, outside) in enumerate(halves):
        if not _empty(outside):
            pieces.append(tuple(head) + (outside,) + tuple(box[i + 1:]))
        head.append(inside)
    return pieces


# --------------------------------------------------------------------------
# 3. Objects: addresses, services, schedules, interfaces
# --------------------------------------------------------------------------

def _service(proto, low=0, high=_PORTS - 1):
    return (proto * _PORTS + low, proto * _PORTS + high)


# Used only when the file has no service table, e.g. a pasted "show firewall policy".
_BUILTIN_SERVICES = {
    "ALL": ALL_SERVICES,
    "ALL_TCP": (_service(6, 1),), "ALL_UDP": (_service(17, 1),), "ALL_ICMP": (_service(1),),
    "HTTP": (_service(6, 80, 80),), "HTTPS": (_service(6, 443, 443),),
    "SSH": (_service(6, 22, 22),), "TELNET": (_service(6, 23, 23),),
    "RDP": (_service(6, 3389, 3389),), "SMTP": (_service(6, 25, 25),),
    "SMB": (_service(6, 445, 445),), "DNS": (_service(6, 53, 53), _service(17, 53, 53)),
}


class Objects:
    """Resolves the object names used by the policies of one VDOM."""

    def __init__(self, scope):
        self.scope = scope
        self.unresolved = set()
        self._cache = {}

    # -- addresses ----------------------------------------------------------
    def addresses(self, names, v6=False, negate=False):
        full = V6 if v6 else V4
        known, unknown = [], set()
        for name in names:
            dim = self._address(name, v6, ())
            known.extend(dim.known)
            unknown |= dim.unknown
        dim = Dim(merge(known), frozenset(unknown))
        return self._complement(dim, full) if negate else dim

    @staticmethod
    def _complement(dim, full):
        if not dim.unknown:
            return Dim(minus(full, dim.known), frozenset())
        label = repr((dim.known, sorted(map(repr, dim.unknown))))
        return Dim((), frozenset([Unknown("not", label, full)]))

    def _address(self, name, v6, path):
        key = ("a", name, v6)
        if key in self._cache:
            return self._cache[key]
        if name in path:
            raise TermiteError(f"Address group '{name}' contains itself.")
        suffix, full = ("6", V6) if v6 else ("", V4)
        entry = self.scope.table("firewall address" + suffix).get(name)
        group = self.scope.table("firewall addrgrp" + suffix).get(name)
        if entry is not None:
            dim = (self._address6 if v6 else self._address4)(name, entry)
        elif group is not None:
            members = [self._address(m, v6, path + (name,)) for m in group.list("member")]
            dim = Dim(merge(r for m in members for r in m.known),
                      frozenset(u for m in members for u in m.unknown))
            if group.on("exclude"):
                gone = [self._address(m, v6, path + (name,)) for m in group.list("exclude-member")]
                if dim.unknown or any(g.unknown for g in gone):
                    dim = Dim((), frozenset([Unknown("group", name, full)]))
                else:
                    dim = Dim(minus(dim.known, merge(r for g in gone for r in g.known)), frozenset())
        elif (name in self.scope.table("firewall vip" + suffix)
              or name in self.scope.table("firewall vipgrp" + suffix)):
            dim = Dim((), frozenset([Unknown("vip", (suffix, name), None)]))
        elif name == "all":
            dim = Dim(full, frozenset())
        elif name == "none":
            dim = Dim((), frozenset())
        else:
            self.unresolved.add(name)
            dim = Dim((), frozenset([Unknown("missing", name, full)]))
        self._cache[key] = dim
        return dim

    @staticmethod
    def _address4(name, entry):
        kind = entry.get("type", "ipmask")
        try:
            if kind in ("ipmask", "subnet", "interface-subnet"):
                value = entry.list("subnet") or ["0.0.0.0", "0.0.0.0"]
                if name == "none" and not entry.list("subnet"):
                    return Dim((), frozenset())
                net = ipaddress.IPv4Network("/".join(value), strict=False)
                if name == "none" and net.prefixlen == 32:
                    return Dim((), frozenset())
                return Dim(((int(net[0]), int(net[-1])),), frozenset())
            if kind == "iprange":
                low, high = (int(ipaddress.IPv4Address(entry.get(k))) for k in ("start-ip", "end-ip"))
                if low <= high:
                    return Dim(((low, high),), frozenset())
        except ValueError:
            pass
        # The same FQDN or country behind two object names is the same traffic.
        value = {"fqdn": entry.get("fqdn"), "geography": entry.get("country")}.get(kind)
        return Dim((), frozenset([Unknown(kind, value or name, V4)]))

    @staticmethod
    def _address6(name, entry):
        kind = entry.get("type", "ipprefix")
        try:
            if kind == "ipprefix":
                net = ipaddress.IPv6Network(entry.get("ip6", "::/0"), strict=False)
                if name == "none" and net.prefixlen == 128:
                    return Dim((), frozenset())
                return Dim(((_V6_BASE + int(net[0]), _V6_BASE + int(net[-1])),), frozenset())
            if kind == "iprange":
                low, high = (int(ipaddress.IPv6Address(entry.get(k))) for k in ("start-ip", "end-ip"))
                if low <= high:
                    return Dim(((_V6_BASE + low, _V6_BASE + high),), frozenset())
        except ValueError:
            pass
        value = {"fqdn": entry.get("fqdn"), "geography": entry.get("country")}.get(kind)
        return Dim((), frozenset([Unknown(kind + "6", value or name, V6)]))

    def vip_ranges(self, v6):
        """External and internal addresses of all virtual IPs; everything if one is not a plain address."""
        key = ("vip-ranges", v6)
        if key not in self._cache:
            family, base = (ipaddress.IPv6Address, _V6_BASE) if v6 else (ipaddress.IPv4Address, 0)
            ranges = []
            try:
                for vip in self.scope.table("firewall vip" + ("6" if v6 else "")).values():
                    values = vip.list("mappedip")
                    if not values or vip.children:
                        raise ValueError
                    for value in values + vip.list("extip"):
                        low, _, high = value.partition("-")
                        ranges.append((base + int(family(low)), base + int(family(high or low))))
            except ValueError:
                ranges = list(V6 if v6 else V4)
            self._cache[key] = merge(ranges)
        return self._cache[key]

    # -- services -----------------------------------------------------------
    def services(self, names, negate=False):
        known, unknown = [], set()
        for name in names:
            dim = self._service(name, ())
            known.extend(dim.known)
            unknown |= dim.unknown
        dim = Dim(merge(known), frozenset(unknown))
        return self._complement(dim, ALL_SERVICES) if negate else dim

    def _service(self, name, path):
        key = ("s", name)
        if key in self._cache:
            return self._cache[key]
        if name in path:
            raise TermiteError(f"Service group '{name}' contains itself.")
        entry = self.scope.table("firewall service custom").get(name)
        group = self.scope.table("firewall service group").get(name)
        if entry is not None:
            dim = self._custom_service(name, entry)
        elif group is not None:
            members = [self._service(m, path + (name,)) for m in group.list("member")]
            dim = Dim(merge(r for m in members for r in m.known),
                      frozenset(u for m in members for u in m.unknown))
        elif name in _BUILTIN_SERVICES:
            dim = Dim(merge(_BUILTIN_SERVICES[name]), frozenset())
        else:
            self.unresolved.add(name)
            dim = Dim((), frozenset([Unknown("missing-service", name, ALL_SERVICES)]))
        self._cache[key] = dim
        return dim

    @staticmethod
    def _custom_service(name, entry):
        opaque = Dim((), frozenset([Unknown("service", name, ALL_SERVICES)]))
        # These narrow the service in ways the port model does not describe.
        if (entry.get("fqdn") or entry.list("application") or entry.list("app-category")
                or entry.get("iprange", "0.0.0.0") not in ("0.0.0.0", "0.0.0.0-0.0.0.0")):
            return opaque
        protocol = entry.get("protocol", "TCP/UDP/SCTP")
        try:
            if protocol == "IP":
                number = int(entry.get("protocol-number", "0"))
                return Dim(ALL_SERVICES if number == 0 else (_service(number),), frozenset())
            if protocol in ("ICMP", "ICMP6"):
                proto = 1 if protocol == "ICMP" else 58
                if not entry.list("icmptype"):
                    return Dim((_service(proto),), frozenset())
                low = int(entry.get("icmptype")) * 256
                if entry.list("icmpcode"):
                    low += int(entry.get("icmpcode"))
                    return Dim((_service(proto, low, low),), frozenset())
                return Dim((_service(proto, low, low + 255),), frozenset())
            known, unknown = [], set()
            for key, proto in (("tcp-portrange", 6), ("udp-portrange", 17),
                               ("udplite-portrange", 136), ("sctp-portrange", 132)):
                for item in entry.list(key):
                    dst, _, src = item.partition(":")
                    low, _, high = dst.partition("-")
                    ports = _service(proto, int(low), int(high or low))
                    if src and src not in ("0-65535", "1-65535"):
                        unknown.add(Unknown("source-port", (proto, dst, src), (ports,)))
                    else:
                        known.append(ports)
            if known or unknown:
                return Dim(merge(known), frozenset(unknown))
        except ValueError:
            pass
        return opaque


# --------------------------------------------------------------------------
# 4. Policies
# --------------------------------------------------------------------------

# Extra match conditions. A policy that has one covers another only if the other has the same.
_NARROWING = (
    "tos", "tos-mask", "tos-negate", "vlan-filter", "url-category", "application", "app-category",
    "app-group", "ztna-status", "ztna-ems-tag", "ztna-ems-tag-secondary", "ztna-geo-tag",
    "ztna-ems-tag-negate", "ztna-tags-match-logic", "ztna-device-ownership", "src-vendor-mac",
    "rtp-nat", "rtp-addr", "reputation-minimum", "reputation-direction", "reputation-minimum6",
    "reputation-direction6", "network-service-dynamic", "network-service-src-dynamic", "geoip-match",
    "sgt", "sgt-check", "devices",
)
_PROFILES = (
    "av-profile", "webfilter-profile", "dnsfilter-profile", "ips-sensor", "application-list",
    "file-filter-profile", "emailfilter-profile", "dlp-profile", "dlp-sensor", "waf-profile",
    "voip-profile", "icap-profile", "videofilter-profile", "casb-profile", "virtual-patch-profile",
    "sctp-filter-profile", "profile-group",
)


class Policy:
    def __init__(self, vdom, table, pid, node, order):
        self.vdom, self.table, self.id, self.node, self.order = vdom, table, pid, node, order
        self.name = node.get("name")
        self.enabled = node.get("status", "enable") != "disable"
        self.action = "deny" if node.get("action", "deny") == "deny" else "accept"
        self.schedule = node.get("schedule", "always")
        self.identity = frozenset((k, v) for k in ("users", "groups", "fsso-groups")
                                  for v in node.list(k))
        self.narrowing = {k: tuple(node.list(k)) for k in _NARROWING
                          if node.list(k) and node.list(k) != ["disable"]}
        if node.on("policy-expiry"):       # a policy that ends covers nothing for good
            self.narrowing["policy-expiry"] = tuple(node.list("policy-expiry-date")
                                                    or node.list("policy-expiry-date-utc"))
        self.profiles = {k: node.get(k) for k in _PROFILES if node.get(k)}
        self.boxes = []
        self.skipped = ""      # why the match conditions cannot be analysed
        self.expired = ""
        self.hits = None

    @property
    def label(self):
        return ("v6:" if self.table.endswith("6") else "") + self.id

    @property
    def sort_key(self):
        return (self.vdom, self.table, self.order)


Hits = namedtuple("Hits", "count last_used")


def _version(text):
    match = re.match(r"#config-version=([\w-]+?)-(\d+)\.(\d+)\.(\d+)", text)
    return (match.group(1), tuple(int(match.group(i)) for i in (2, 3, 4))) if match else ("", ())


def _internet_service(node, prefix, full):
    """Match conditions of an Internet Service policy, or None if it is not one."""
    if not node.on(prefix):
        return None
    names = sorted((k, v) for k in node.attrs for v in node.list(k)
                   if k.startswith(prefix + "-") and k != prefix + "-negate")
    if prefix == "internet-service":
        names = [n for n in names if not n[0].startswith("internet-service-src")]
    if node.on(prefix + "-negate"):
        return Dim((), frozenset([Unknown("not-isdb", repr(names), full)]))
    return Dim((), frozenset(Unknown("isdb", n, full) for n in names))


def _boxes(policy, objects, universe, match_vip):
    node = policy.node
    if node.on("nat46") or node.on("nat64"):
        policy.skipped = "NAT46/NAT64 policy"
        return []

    def interfaces(key):
        names = node.list(key)
        used = universe if "any" in names else names
        return Dim((), frozenset(Unknown("interface", n, None) for n in used))

    in_if, out_if = interfaces("srcintf"), interfaces("dstintf")
    boxes = []
    legacy6 = policy.table == "firewall policy6"
    for v6 in (False, True):
        if legacy6 and not v6:
            continue
        full, tail = (V6, "6") if v6 else (V4, "")
        key = "" if legacy6 else tail
        src = _internet_service(node, "internet-service" + tail + "-src", full)
        dst = _internet_service(node, "internet-service" + tail, full)
        service = objects.services(node.list("service"), node.on("service-negate"))
        if src is None:
            src = objects.addresses(node.list("srcaddr" + key), v6,
                                    node.on("srcaddr" + key + "-negate"))
        if dst is None:
            names = node.list("dstaddr" + key)
            dst = objects.addresses(names, v6, bool(names) and node.on("dstaddr" + key + "-negate"))
            if match_vip and policy.action == "deny" and common(dst.known, objects.vip_ranges(v6)):
                dst = Dim(dst.known, dst.unknown | {Unknown("match-vip", tail, dst.known)})
        else:
            service = Dim((), frozenset([Unknown("isdb-service", tail, ALL_SERVICES)]))
        box = (in_if, out_if, src, dst, service)
        if not any(_empty(d) for d in box):
            boxes.append(box)
    if not boxes:
        policy.skipped = "no match conditions could be read"
    return boxes


def _expiry(policy, scope, today):
    """Text describing why the policy has expired, or an empty string."""
    node = policy.node
    if node.on("policy-expiry"):
        value = " ".join(node.list("policy-expiry-date") or node.list("policy-expiry-date-utc"))
        found = re.search(r"(\d{4})-(\d\d)-(\d\d)", value)
        if found and date(*map(int, found.groups())) < today:
            return f"The policy itself expired on {found.group(0)}."
    entry = scope.table("firewall schedule onetime").get(policy.schedule)
    if entry is not None:
        found = re.search(r"(\d{4})/(\d\d)/(\d\d)", " ".join(entry.list("end")))
        if found and date(*map(int, found.groups())) < today:
            return f"Its one-time schedule '{policy.schedule}' ended on {'-'.join(found.groups())}."
    return ""


# --------------------------------------------------------------------------
# 5. Hit counters
# --------------------------------------------------------------------------

def _to_date(value):
    text = str(value or "").strip()
    if text in ("", "0", "-", "never", "Never", "N/A"):
        return None
    if re.fullmatch(r"\d{9,11}", text):
        return datetime.fromtimestamp(int(text), timezone.utc).date()
    found = re.match(r"(\d{4})[-/](\d\d)[-/](\d\d)", text)
    if found:
        return date(*map(int, found.groups()))
    raise TermiteError(f"Hit counters: cannot read the date '{text}'. Use YYYY-MM-DD or a Unix timestamp.")


def _to_count(value, where):
    text = re.sub(r"[,.\s](?=\d{3}(\D|$))", "", str(value).strip())
    if not text.isdigit():
        raise TermiteError(f"Hit counters: '{value}' is not a number ({where}).")
    return int(text)


def load_hits(text):
    """Read hit counters. Returns {(vdom or None, policy id): Hits}."""
    stripped = text.lstrip("\ufeff \t\r\n")
    rows = {}
    if stripped[:1] in "[{":
        try:
            data = json.loads(stripped)
        except ValueError as error:
            raise TermiteError(f"Hit counters: the JSON is not valid ({error}).")
        for block in data if isinstance(data, list) else [data]:
            if not isinstance(block, dict):
                raise TermiteError("Hit counters: unexpected JSON structure.")
            results = block.get("results", [block] if "policyid" in block else [])
            for item in results if isinstance(results, list) else [results]:
                if "policyid" not in item:
                    continue
                if "hit_count" not in item:
                    raise TermiteError("Hit counters: the JSON has no 'hit_count' field.")
                vdom = item.get("vdom") or block.get("vdom")
                rows[(vdom, str(item["policyid"]))] = Hits(
                    _to_count(item["hit_count"], f"policy {item['policyid']}"),
                    _to_date(item.get("last_used")))
    elif "hit count:" in stripped:
        # diagnose firewall iprope show 100004 <id>
        pattern = re.compile(r"idx[=:](\d+)\b(.*?)(?=\bidx[=:]\d|\Z)", re.S)
        for pid, body in pattern.findall(stripped):
            count = re.search(r"hit count:\s*(\d+)", body)
            last = re.search(r"\blast:\s*(\d{4}-\d\d-\d\d)", body)
            if count:
                rows[(None, pid)] = Hits(int(count.group(1)), _to_date(last.group(1)) if last else None)
    else:
        sample = stripped.split("\n", 1)[0]
        reader = csv.DictReader(io.StringIO(stripped), delimiter=";" if sample.count(";") > sample.count(",") else ",")
        names = {re.sub(r"[^a-z]", "", (f or "").lower()): f for f in reader.fieldnames or []}

        def column(*options):
            return next((names[o] for o in options if o in names), None)

        pid, count = column("policyid", "id"), column("hitcount", "hits")
        last, vdom = column("lastused", "lasthit"), column("vdom")
        if not pid or not count:
            raise TermiteError("Hit counters: the CSV needs at least the columns 'policyid' and 'hit_count'.")
        for row in reader:
            if row[pid]:
                rows[((row[vdom] or None) if vdom else None, row[pid].strip())] = Hits(
                    _to_count(row[count], f"policy {row[pid]}"), _to_date(row[last]) if last else None)
    if not rows:
        raise TermiteError("Hit counters: no policy found in the file.")
    return rows


# --------------------------------------------------------------------------
# 6. Analysis
# --------------------------------------------------------------------------

SEVERITIES = ("critical", "high", "medium", "low", "info")
KINDS = {
    "conflict": "Never matches, and the action differs",
    "any-any": "Any to any",
    "bypassed": "Block partly bypassed",
    "redundant": "Never matches, same action",
    "no-hits": "No hits",
    "stale": "Not used recently",
    "expired": "Expired",
    "disabled": "Disabled",
}
_MAX_PIECES = 4000


class Finding:
    def __init__(self, kind, severity, policy, why, advice, by=(), safe_to_disable=False):
        self.kind, self.severity, self.policy = kind, severity, policy
        self.why, self.advice, self.by = why, advice, list(by)
        self.safe_to_disable = safe_to_disable


class Report:
    def __init__(self):
        self.hostname = self.model = self.version = ""
        self.vdoms, self.policies, self.findings, self.notes = [], [], [], []
        self.has_hits = False
        self.hits_since = None
        self.today = None


def _can_cover(earlier, later):
    """Do the conditions outside the five main fields allow 'earlier' to cover 'later'?"""
    if not earlier.boxes or not earlier.enabled or earlier.expired:
        return False
    if earlier.schedule not in ("always", later.schedule):
        return False
    if earlier.identity and not (later.identity and later.identity <= earlier.identity):
        return False
    return all(later.narrowing.get(k) == v for k, v in earlier.narrowing.items())


def _left_over(boxes, others):
    """Traffic of boxes that no policy in others takes, and the policies that took some."""
    pieces, used = list(boxes), []
    for other in others:
        touched, remaining = False, []
        for piece in pieces:
            todo = [piece]
            for box in other.boxes:
                after = []
                for part in todo:
                    result = subtract(part, box)
                    if result is None:
                        after.append(part)
                    else:
                        touched = True
                        after.extend(result)
                todo = after
            remaining.extend(todo)
        pieces = remaining
        if touched:
            used.append(other)
        if not pieces:
            break
        if len(pieces) > _MAX_PIECES:
            return None, used
    return pieces, used


class _Index:
    """Finds, without comparing every pair, the policies that may share traffic with a given one.

    Each set of policies is an integer with one bit per position in the rule base. The answer
    may include policies that turn out not to overlap, but it never leaves one out.
    """

    def __init__(self, policies):
        self.policies = policies
        self.covering = self.accepting = 0
        for i, p in enumerate(policies):
            if p.boxes and p.enabled and not p.expired:
                self.covering |= 1 << i
                if p.action == "accept":
                    self.accepting |= 1 << i
        self.dims = [self._build(d) for d in range(5)]
        self.cache = {}

    def _build(self, d):
        ranges, unknown, starts = {}, {}, {}
        for i, policy in enumerate(self.policies):
            bit = 1 << i
            for box in policy.boxes:
                for item in box[d].unknown:
                    unknown[item] = unknown.get(item, 0) | bit
                for item in box[d].known:
                    ranges[item] = ranges.get(item, 0) | bit
        # The ranges of one policy never overlap, so XOR switches its bit on and off.
        change = {}
        for (low, high), mask in ranges.items():
            starts[low] = starts.get(low, 0) | mask
            change[low] = change.get(low, 0) ^ mask
            change[high + 1] = change.get(high + 1, 0) ^ mask
        points, active, current = sorted(change), [], 0
        for point in points:
            current ^= change[point]
            active.append(current)
        begins = sorted(starts)
        size = 1
        while size < len(begins):
            size *= 2
        tree = [0] * (2 * size)                        # tree[n] = union of its two children
        for i, begin in enumerate(begins):
            tree[size + i] = starts[begin]
        for n in range(size - 1, 0, -1):
            tree[n] = tree[2 * n] | tree[2 * n + 1]
        dnat = 0
        for item, mask in unknown.items():
            if item.kind == "match-vip":
                dnat |= mask
        return points, active, begins, tree, size, unknown, dnat

    def _touching(self, d, ranges):
        """Policies with a known range that meets one of these ranges in dimension d."""
        points, active, begins, tree, size = self.dims[d][:5]
        found = 0
        for low, high in ranges:
            at = bisect_right(points, low) - 1
            if at >= 0:
                found |= active[at]                    # ranges already open at 'low'
            left, right = bisect_right(begins, low) + size, bisect_right(begins, high) + size
            while left < right:                        # ranges that start after it
                if left & 1:
                    found |= tree[left]
                    left += 1
                if right & 1:
                    right -= 1
                    found |= tree[right]
                left //= 2
                right //= 2
        return found

    def _meeting(self, d, dim):
        key = (d, dim)
        if key not in self.cache:
            unknown, dnat = self.dims[d][5:]
            found = self._touching(d, dim.known)
            for item in dim.unknown:
                found |= unknown.get(item, 0)
                if item.kind in ("vip", "match-vip"):
                    found |= dnat
                elif item.bound:
                    found |= self._touching(d, item.bound)
            self.cache[key] = found
        return self.cache[key]

    def before(self, position, accepting=False):
        """Earlier policies that may share traffic with the one at 'position', in order."""
        found = 0
        for box in self.policies[position].boxes:
            mask = (self.accepting if accepting else self.covering) & ((1 << position) - 1)
            for d in range(5):
                mask &= self._meeting(d, box[d])
            found |= mask
        out = []
        while found:
            lowest = found & -found
            out.append(self.policies[lowest.bit_length() - 1])
            found ^= lowest
        return out


def find_cover(later, earlier):
    """Policies that together take all the traffic of 'later'; [] if none; None if too complex."""
    able = [e for e in earlier if _can_cover(e, later)]
    left, used = _left_over(later.boxes, able)
    if left is None:
        return None
    if left:
        return []
    for one in used:                                   # one policy alone is the clearest proof
        if not _left_over(later.boxes, [one])[0]:
            return [one]
    for one in list(used):                             # otherwise drop those that are not needed
        fewer = [u for u in used if u is not one]
        if not _left_over(later.boxes, fewer)[0]:
            used = fewer
    return used


def find_bypass(policy, earlier):
    """Earlier accept policies that let through part of what a targeted deny should block.

    An accept that lies entirely inside the deny is a deliberate exception ("block all but
    this"), and a deny for everything is the closing rule: neither is reported.
    """
    if policy.action != "deny" or not policy.boxes or all(b[2].known in (V4, V6) and b[3].known in (V4, V6) for b in policy.boxes):
        return []
    found = []
    for other in earlier:
        if other.action != "accept" or not _can_cover(other, policy):
            continue
        meets = any(subtract(mine, box) is not None for mine in policy.boxes for box in other.boxes)
        if meets and _left_over(other.boxes, [policy])[0]:
            found.append(other)
    return found


def _wan_names(global_node, scope):
    """Interfaces with role WAN, plus the zones made only of them."""
    wan = {n for n, e in global_node.table("system interface").items() if e.get("role") == "wan"}
    zones = {n: e.list("interface") for n, e in scope.table("system zone").items()}
    sdwan = scope.children.get("system sdwan") or scope.children.get("system virtual-wan-link")
    if sdwan:
        for member in sdwan.table("members").values():
            zones.setdefault(member.get("zone", "virtual-wan-link"), []).append(member.get("interface"))
    return wan | {z for z, members in zones.items() if members and set(members) <= wan}


def _any_any(policy, wan):
    everything = [b for b in policy.boxes
                  if b[2].known in (V4, V6) and b[3].known in (V4, V6) and b[4].known == ALL_SERVICES]
    if not everything or policy.action != "accept" or policy.narrowing:
        return None
    sources, targets = set(policy.node.list("srcintf")), set(policy.node.list("dstintf"))
    why = "Accepts any source, any destination and any service"
    if policy.identity:
        return Finding("any-any", "medium", policy, why + ", for authenticated users only.",
                       "Limit the destinations and services to what these users need.")
    if "any" in sources or sources & wan:
        return Finding("any-any", "critical", policy, why + ", and its source interface includes the internet side.",
                       "Fix this first: replace it with policies for the services that must be reachable.")
    if targets and targets <= wan:
        return Finding("any-any", "medium", policy, why + " towards the internet.",
                       "Common for outbound traffic, but it also lets malware out on any port. "
                       "Allow the services users need and log the rest.")
    return Finding("any-any", "high", policy, why + " between internal networks.",
                   "Use the traffic log to list what is really used, then allow only that.")


def _describe(policies):
    names = [f"policy {p.label}" + (f" ({p.name})" if p.name else "") for p in policies]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _never_matches(policy, by):
    actions = {p.action for p in by}
    how = (f"All its traffic is already taken by {_describe(by)}." if len(by) == 1 else
           f"No single policy covers it, but together {_describe(by)} take all its traffic.")
    used = policy.hits is not None and policy.hits.count > 0
    if used:
        how += (f" Its counter shows {policy.hits.count:,} hits all the same: they may date from before "
                "the earlier policies were added or moved. Check before acting.")
    elif policy.hits is not None:
        how += " Its hit counter is at zero, which agrees."
    if len(actions) > 1:
        return Finding("conflict", "high", policy,
                       f"This policy never takes effect, and part of its traffic gets the opposite action. {how}",
                       "Decide what should happen to that traffic. Move this policy above, or remove it.", by)
    if actions != {policy.action}:
        meant = "block" if policy.action == "deny" else "allow"
        return Finding("conflict", "high", policy,
                       f"This policy is meant to {meant} traffic and never does. {how}",
                       "Decide which one is right. If it is this one, move it above; if not, remove it.", by)
    lost = sorted(k for k in policy.profiles if any(p.profiles.get(k) != policy.profiles[k] for p in by))
    if policy.action == "accept" and lost:
        return Finding("redundant", "medium", policy,
                       f"{how} Its security profiles never run, and the earlier policy does not apply the same ones: "
                       + ", ".join(lost) + ".",
                       "Check whether that inspection was meant to happen. If so, move this policy above.", by)
    return Finding("redundant", "low", policy, how,
                   "Disabling it does not change which traffic passes.", by, safe_to_disable=not used)


def analyse(text, hits=None, hits_since=None, today=None, stale_days=180):
    """Analyse a configuration. hits is the result of load_hits()."""
    today = today or date.today()
    root = parse_config(text)
    report = Report()
    report.model, version = _version(text)
    report.version = ".".join(map(str, version))
    report.today, report.hits_since, report.has_hits = today, hits_since, hits is not None
    if "vdom" in root.children:
        global_node = root.children.get("global", Node())
        scopes = [(n, s) for n, s in root.table("vdom").items() if s.children]
    else:
        global_node, scopes = root, [("root", root)]
    settings = global_node.children.get("system global")
    report.hostname = settings.get("hostname") if settings else ""

    if hits is not None:
        named = {v for v, _ in hits if v}
        if len(scopes) > 1 and any(v is None for v, _ in hits):
            raise TermiteError("The configuration has several VDOMs, but the hit counters do not say which one "
                               "they belong to. Add a 'vdom' column, or export the counters per VDOM as JSON.")
        if named and not named & {n for n, _ in scopes}:
            raise TermiteError("The hit counters belong to VDOMs that are not in this configuration: "
                               + ", ".join(sorted(named)))

    for vdom, scope in scopes:
        report.vdoms.append(vdom)
        system = scope.children.get("system settings")
        if system and system.get("ngfw-mode") == "policy-based":
            report.notes.append(f"VDOM {vdom} uses policy-based NGFW mode, which Termite does not support. Skipped.")
            continue
        if scope.table("firewall consolidated policy"):
            report.notes.append(f"VDOM {vdom} has consolidated policies (FortiOS 6.2), which Termite does not read.")
        for table in ("firewall policy", "firewall policy6"):
            _analyse_table(report, vdom, scope, global_node, table, version, hits, today, stale_days)

    if not report.policies and not report.notes:
        raise TermiteError("The file has no firewall policies.")
    skipped = [p for p in report.policies if p.enabled and p.skipped]
    if skipped:
        report.notes.append("Not checked for coverage: " + "; ".join(
            f"{p.vdom}/{p.label} ({p.skipped})" for p in skipped) + ".")
    order = {k: i for i, k in enumerate(KINDS)}
    report.findings.sort(key=lambda f: (SEVERITIES.index(f.severity), order[f.kind], f.policy.sort_key))
    return report


def _analyse_table(report, vdom, scope, global_node, table, version, hits, today, stale_days):
    entries = scope.table(table)
    if not entries:
        return
    objects = Objects(scope)
    policies = [Policy(vdom, table, pid, node, i) for i, (pid, node) in enumerate(entries.items())]
    universe = {n for p in policies for k in ("srcintf", "dstintf") for n in p.node.list(k)} - {"any"}
    universe.add("(any other interface)")
    wan = _wan_names(global_node, scope)
    missing = []
    for policy in policies:
        # match-vip is on by default for deny policies since FortiOS 7.2.4
        setting = policy.node.get("match-vip")
        match_vip = setting == "enable" or (not setting and version >= (7, 2, 4))
        policy.boxes = _boxes(policy, objects, universe, match_vip)
        policy.expired = _expiry(policy, scope, today)
        # The counters of the old, separate IPv6 table are not in the export.
        if hits is not None and table == "firewall policy":
            policy.hits = hits.get((vdom, policy.id)) or hits.get((None, policy.id))
            if policy.hits is None and policy.enabled:
                missing.append(policy.label)
    report.policies.extend(policies)
    if missing:
        report.notes.append(f"VDOM {vdom}: no hit counter supplied for policies {', '.join(missing)}.")

    index = _Index(policies)
    dead = set()
    for i, policy in enumerate(policies):
        add = report.findings.append
        if not policy.enabled:
            add(Finding("disabled", "info", policy, "The policy is disabled.",
                        "If it has been off for a full business cycle, delete it."))
            continue
        if policy.expired:
            add(Finding("expired", "low", policy, policy.expired + " It no longer matches anything.",
                        "Delete it, or renew it if it is still needed.", safe_to_disable=True))
            continue
        open_wide = _any_any(policy, wan)
        if open_wide:
            add(open_wide)
        cover = find_cover(policy, index.before(i)) if policy.boxes else []
        if cover is None:
            report.notes.append(f"Policy {vdom}/{policy.label} is too complex to check for coverage.")
        elif cover:
            add(_never_matches(policy, cover))
            dead.add(policy)
            continue
        bypass = find_bypass(policy, [p for p in index.before(i, accepting=True) if p not in dead])
        if bypass:
            add(Finding("bypassed", "medium", policy,
                        f"This policy is meant to block traffic, but {_describe(bypass)} above it "
                        f"{'accepts' if len(bypass) == 1 else 'accept'} part of it first.",
                        "If the block should have no exceptions, move this policy above.", bypass))
        if policy.hits is None:
            continue
        window = (today - report.hits_since).days if report.hits_since else None
        period = f"in {window} days of observation" if window is not None else "since the counter was last reset"
        if policy.hits.count == 0:
            advice = "Ask the service owner, then disable it and wait before deleting it."
            if window is None:
                advice = "Find out when the counters were last reset. " + advice
            elif window < 90:
                advice = "The observation period is short: wait for at least 90 days. " + advice
            add(Finding("no-hits", "low", policy, f"No traffic has matched it {period}.", advice))
        elif policy.hits.last_used and (today - policy.hits.last_used).days > stale_days:
            add(Finding("stale", "low", policy,
                        f"Last used on {policy.hits.last_used}, {(today - policy.hits.last_used).days} days ago.",
                        "Ask the service owner whether it is still needed."))
    if objects.unresolved:
        report.notes.append(f"VDOM {vdom}: objects used by policies but not defined in the file: "
                            + ", ".join(sorted(objects.unresolved)) + ".")


# --------------------------------------------------------------------------
# 7. Output
# --------------------------------------------------------------------------

def _cli_name(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def disable_commands(report):
    """FortiOS commands that disable the policies whose removal cannot change traffic."""
    lines, groups = [], {}
    for finding in report.findings:
        if finding.safe_to_disable and finding.policy.id.isdigit():
            groups.setdefault((finding.policy.vdom, finding.policy.table), []).append(finding.policy)
    several = len(report.vdoms) > 1
    for (vdom, table), policies in groups.items():
        if several:
            lines += ["config vdom", f"edit {_cli_name(vdom)}"]
        lines.append(f"config {table}")
        for policy in sorted(policies, key=lambda p: p.order):
            lines += [f"    edit {policy.id}", "        set status disable", "    next"]
        lines.append("end")
        if several:
            lines.append("end")
    return "\n".join(lines)


def to_dict(report):
    def ref(p):
        return {"vdom": p.vdom, "table": p.table, "id": p.id, "name": p.name}
    return {
        "tool": "termite", "version": __version__, "date": report.today.isoformat(),
        "device": {"hostname": report.hostname, "model": report.model, "fortios": report.version},
        "policies": len(report.policies), "hit_counters": report.has_hits,
        "findings": [dict(ref(f.policy), kind=f.kind, severity=f.severity, why=f.why, advice=f.advice,
                          covered_by=[p.label for p in f.by], safe_to_disable=f.safe_to_disable)
                     for f in report.findings],
        "notes": report.notes,
    }


def to_text(report):
    out = [headline(report), ""]
    for f in report.findings:
        where = f"{f.policy.vdom}/" if len(report.vdoms) > 1 else ""
        name = f" {f.policy.name}" if f.policy.name else ""
        out += [f"{f.severity.upper():<9}{KINDS[f.kind]}: policy {where}{f.policy.label}{name}", f"         {f.why}"]
    out += [""] + [f"Note: {n}" for n in report.notes] if report.notes else []
    return "\n".join(out)


def _count(number, word):
    return f"{number} {word if number == 1 else word[:-1] + 'ies' if word.endswith('y') else word + 's'}"


def headline(report):
    kinds = [f.kind for f in report.findings]
    dead = sum(k in ("conflict", "redundant") for k in kinds)
    parts = [f"{dead} can never match", f"{kinds.count('any-any')} any to any"]
    if report.has_hits:
        parts.append(f"{kinds.count('no-hits') + kinds.count('stale')} without recent traffic")
    return f"{_count(len(report.policies), 'policy')} read: " + ", ".join(parts) + "."


_STYLE = """
:root{--bg:#f6f7f8;--card:#fff;--ink:#1b2126;--soft:#5a656e;--line:#d9dee2;--code:#eef1f3;
--critical:#a3123a;--high:#b8430c;--medium:#8a6100;--low:#2f6690;--info:#5a656e;--ok:#c9d1d6}
@media(prefers-color-scheme:dark){:root{--bg:#14181b;--card:#1c2226;--ink:#e6eaed;--soft:#9ca8b0;--line:#323b41;
--code:#252d32;--critical:#ff7d9c;--high:#ff9a62;--medium:#e6b84a;--low:#86bde6;--info:#9ca8b0;--ok:#46525a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}h1{font-size:30px;line-height:1.2;margin:4px 0 8px;text-wrap:balance}
h2{font-size:20px;margin:40px 0 12px}p{margin:0 0 8px;max-width:75ch}.soft{color:var(--soft)}
.map{display:flex;flex-wrap:wrap;gap:4px;margin:0 0 10px;padding:0;list-style:none}
.map a{display:block;min-width:34px;padding:5px 7px;text-align:center;border-radius:4px;text-decoration:none;
font:600 13px/1.2 ui-monospace,Consolas,monospace;color:var(--soft);border:1px solid var(--ok)}
.map a.hit{color:var(--card);border-color:transparent}
.f{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin:0 0 12px;scroll-margin-top:12px}
.f h3{margin:0 0 6px;font-size:17px;overflow-wrap:anywhere}.tag{font-weight:700;font-size:14px;margin:0 0 2px}
.path{font:13px/1.5 ui-monospace,Consolas,monospace;color:var(--soft);overflow-wrap:anywhere;max-width:none}
.f .do{margin:0}.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:640px;font-size:14px;margin-top:10px}
th,td{text-align:left;padding:6px 12px 6px 0;border-top:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--soft);font-weight:600}pre{background:var(--code);border-radius:8px;padding:14px 16px;overflow-x:auto;
font:13px/1.5 ui-monospace,Consolas,monospace}li{margin:0 0 4px;max-width:75ch}a:focus-visible{outline:2px solid var(--low);outline-offset:2px}
@media print{body{background:#fff}.f{break-inside:avoid}}
"""


def to_html(report):
    e = html.escape
    several = len(report.vdoms) > 1

    def anchor(p):
        return "p-" + re.sub(r"[^A-Za-z0-9_-]", "_", f"{p.vdom}-{p.label}")

    def fields(p, *keys):
        return ", ".join(v for k in keys for v in p.node.list(k)) or "-"

    def cells(p):
        source = fields(p, "srcaddr", "srcaddr6", "internet-service-src-name", "internet-service6-src-name")
        target = fields(p, "dstaddr", "dstaddr6", "internet-service-name", "internet-service6-name")
        return [fields(p, "srcintf"), source, fields(p, "dstintf"), target, fields(p, "service"), p.action]

    worst = {}
    for f in report.findings:                      # already sorted, most severe first
        worst.setdefault(f.policy.sort_key, f)

    device = " · ".join(x for x in (report.hostname, report.model,
                                    f"FortiOS {report.version}" if report.version else "") if x)
    out = [f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
           f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
           f'<meta name="viewport" content="width=device-width,initial-scale=1">'
           f"<title>Termite: {e(report.hostname or 'FortiGate')}</title><style>{_STYLE}</style></head><body><main>",
           f'<p class="soft">Termite rule base report{" · " + e(device) if device else ""} · {report.today}</p>',
           f"<h1>{e(headline(report))}</h1>"]
    if not report.has_hits:
        out.append('<p class="soft">No hit counters were supplied, so this report cannot say which policies are unused.</p>')
    elif report.hits_since:
        out.append(f'<p class="soft">Hit counters observed since {report.hits_since}.</p>')
    else:
        out.append('<p class="soft">Hit counters supplied without a start date: check when they were last reset.</p>')

    out.append("<h2>Rule base, in evaluation order</h2>")
    for vdom in report.vdoms:
        rows = [p for p in report.policies if p.vdom == vdom]
        if not rows:
            continue
        if several:
            out.append(f'<p class="soft">VDOM {e(vdom)}</p>')
        out.append('<ol class="map">')
        for p in rows:
            f = worst.get(p.sort_key)
            title = e(f"{p.name or 'unnamed'}: {KINDS[f.kind] if f else 'nothing to report'}", quote=True)
            if f:
                out.append(f'<li><a class="hit" style="background:var(--{f.severity})" href="#{anchor(p)}" '
                           f'title="{title}">{e(p.label)}</a></li>')
            else:
                out.append(f'<li><a title="{title}">{e(p.label)}</a></li>')
        out.append("</ol>")
    out.append('<p class="soft">Filled policies have a finding; select one to jump to it.</p>')

    out.append("<h2>Findings</h2>")
    if not report.findings:
        out.append("<p>Nothing to report.</p>")
    anchored = set()
    for f in report.findings:
        p = f.policy
        mark = "" if anchor(p) in anchored else f' id="{anchor(p)}"'
        anchored.add(anchor(p))
        title = f"Policy {p.label}" + (f" · {p.name}" if p.name else "") + (f" · VDOM {p.vdom}" if several else "")
        c = cells(p)
        out.append(f'<section class="f"{mark}><p class="tag" style="color:var(--{f.severity})">'
                   f"{f.severity.capitalize()} · {KINDS[f.kind]}</p><h3>{e(title)}</h3>"
                   f'<p class="path">{e(c[0])} [{e(c[1])}] → {e(c[2])} [{e(c[3])}] · {e(c[4])} · {e(c[5])}</p>'
                   f'<p>{e(f.why)}</p><p class="do"><strong>What to do:</strong> {e(f.advice)}</p>')
        if f.by:
            out.append('<div class="scroll"><table><tr><th>Earlier policy</th><th>From</th><th>Source</th><th>To</th>'
                       "<th>Destination</th><th>Service</th><th>Action</th></tr>")
            for other in f.by:
                name = other.label + (f" {other.name}" if other.name else "")
                out.append("<tr>" + "".join(f"<td>{e(v)}</td>" for v in [name] + cells(other)) + "</tr>")
            out.append("</table></div>")
        out.append("</section>")

    commands = disable_commands(report)
    if commands:
        out.append("<h2>Commands to disable the policies that match nothing</h2>"
                   "<p>Termite has not run these. They cover only policies that have expired, or whose traffic "
                   "already gets the same action from earlier ones. Review them, take a backup, and undo with "
                   f"<code>set status enable</code>.</p><pre>{e(commands)}</pre>")
    out.append("<h2>Limits of this report</h2><ul>")
    for note in report.notes:
        out.append(f"<li>{e(note)}</li>")
    out.append("<li>FQDN, geography, dynamic and Internet Service objects have no fixed addresses in a backup. "
               "Termite treats them as unknown, so it may miss an overlap but does not invent one.</li>"
               "<li>Routing, central NAT, local-in policies and security profile contents are not examined.</li>"
               "<li>This file describes your network: share it with care.</li></ul>"
               f'<p class="soft">Termite {__version__}</p></main></body></html>')
    return "\n".join(out)


# --------------------------------------------------------------------------
# 8. Command line
# --------------------------------------------------------------------------

def _read(path):
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise TermiteError(f"Cannot read {path}: {error.strerror}")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):          # Windows PowerShell redirection
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig", errors="replace")


def _day(value):
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError("use YYYY-MM-DD")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="termite", description="Find dead wood in a FortiGate rule base, offline and read-only.")
    parser.add_argument("config", help="FortiGate configuration backup, plain text")
    parser.add_argument("--hits", metavar="FILE",
                        help="policy hit counters: REST API JSON, CSV, or 'diagnose firewall iprope show' output")
    parser.add_argument("--hits-since", metavar="DATE", type=_day, help="day the counters started, YYYY-MM-DD")
    parser.add_argument("--stale-days", metavar="N", type=int, default=180,
                        help="report policies unused for more than N days (default 180)")
    parser.add_argument("--html", metavar="FILE", help="write an HTML report")
    parser.add_argument("--json", metavar="FILE", help="write the findings as JSON")
    parser.add_argument("--today", metavar="DATE", type=_day, help=argparse.SUPPRESS)
    parser.add_argument("--version", action="version", version=f"termite {__version__}")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        if args.hits_since and not args.hits:
            raise TermiteError("--hits-since needs --hits.")
        inputs = {Path(p).resolve() for p in (args.config, args.hits) if p}
        if any(p and Path(p).resolve() in inputs for p in (args.html, args.json)):
            raise TermiteError("An output file has the same path as an input file.")
        hits = load_hits(_read(args.hits)) if args.hits else None
        report = analyse(_read(args.config), hits, args.hits_since, args.today, args.stale_days)
        for path, make in ((args.html, to_html), (args.json, lambda r: json.dumps(to_dict(r), indent=2))):
            if path:
                try:
                    Path(path).write_text(make(report), encoding="utf-8")
                except OSError as error:
                    raise TermiteError(f"Cannot write {path}: {error.strerror}")
    except TermiteError as error:
        print(f"termite: {error}", file=sys.stderr)
        return 2
    print(to_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
