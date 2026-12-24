#!/usr/bin/env python3
"""Vulture: which of your software is exposed to vulnerabilities already used in attacks.

Compares an inventory with the CISA Known Exploited Vulnerabilities catalogue, version by
version. "update" downloads the public data; "scan" works offline, so the inventory never
leaves the machine. Python 3.9 or later, standard library only.
"""
import argparse
import csv
import gzip
import html
import io
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter, namedtuple
from datetime import date, timedelta
from functools import lru_cache
from pathlib import Path

__version__ = "0.1.0"

DATA_FORMAT = 1
DEFAULT_DATA = Path(__file__).resolve().parent / "vulture-data.json"
KEV_URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&startIndex={}"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


class VultureError(Exception):
    """A problem the user can act on. Shown without a traceback."""


# --------------------------------------------------------------------------
# 1. Versions
# --------------------------------------------------------------------------

_PRE = {"alpha": -4, "beta": -3, "preview": -3, "dev": -5, "rc": -2, "pre": -3}


def _parts(text):
    text = str(text).strip().lower()
    text = re.sub(r"^(version|ver\.?|v)\s*", "", text)
    text = re.split(r"\s*\(|[\s,+]*\bbuild\b|[\s,+]*\bbuild(?=\d)|,|\+", text, maxsplit=1)[0].strip()
    if not re.match(r"\d", text) or re.search(r"\s", text):
        return None
    key = []
    for token in re.findall(r"\d+|[a-z]+", text):
        if token.isdigit():
            key.append((0, int(token)))
        elif token in _PRE:
            key.append((_PRE[token], 0))
        else:
            key.append((1, token))
    return tuple(key)


@lru_cache(maxsize=1 << 16)
def version_key(text):
    """Sortable form of a version, or None if there is no version to compare."""
    key = _parts(text)
    while key and key[-1] == (0, 0):
        key = key[:-1]
    return key


def compare(a, b):
    """-1, 0 or 1. A missing part counts as zero, so 7.4 equals 7.4.0 and 1.0.2 comes before 1.0.2k."""
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else (0, 0)
        y = b[i] if i < len(b) else (0, 0)
        if x != y:
            # Tuples hold either (group, number) or (1, letters): same group, same type.
            return -1 if (x[0], x[1]) < (y[0], y[1]) else 1
    return 0


# --------------------------------------------------------------------------
# 2. Public data: CISA KEV, NVD, EPSS
# --------------------------------------------------------------------------

_MOBILE_AND_OTHER = ("android", "iphone_os", "ipados", "macos", "mac_os_x", "linux_kernel", "chrome_os", "watchos",
                     "tvos", "visionos")


def _split_cpe(criteria):
    parts = re.split(r"(?<!\\):", criteria)
    return [re.sub(r"\\(.)", r"\1", p) for p in parts] + ["*"] * (13 - len(parts))


def _rules_of(cve):
    """{product key: [rule]} for one NVD record.

    A rule is [start, start included, end, end included], or [version, update] for one exact
    version, or [] when NVD names the product without saying which versions.
    """
    products = {}
    for configuration in cve.get("configurations", []):
        nodes = configuration.get("nodes", [])
        platforms = {_split_cpe(m["criteria"])[4] for n in nodes for m in n.get("cpeMatch", []) if not m["vulnerable"]}
        # "Vulnerable only when running on..." and none of those systems is Windows.
        off_windows = (configuration.get("operator") == "AND" and platforms
                       and platforms <= set(_MOBILE_AND_OTHER))
        for node in nodes:
            for match in node.get("cpeMatch", []):
                if not match["vulnerable"]:
                    continue
                cpe = _split_cpe(match["criteria"])
                key, version, update, edition, system = f"{cpe[3]}:{cpe[4]}", cpe[5], cpe[6], cpe[9], cpe[10]
                if edition == "esr" and not key.endswith("_esr"):
                    key += "_esr"
                start = match.get("versionStartIncluding") or match.get("versionStartExcluding")
                end = match.get("versionEndExcluding") or match.get("versionEndIncluding")
                if start or end:
                    rule = [start or "", "versionStartExcluding" not in match, end or "", "versionEndIncluding" in match]
                elif version not in ("*", "-"):
                    rule = [version, "" if update in ("*", "-") else update]
                else:
                    rule = []
                other = off_windows or system in _MOBILE_AND_OTHER
                entry = products.setdefault(key, [])
                if [rule, other] not in entry:
                    entry.append([rule, other])
    # Firefox ESR follows its own ranges; use the general ones only when there are no others.
    if "mozilla:firefox" in products and "mozilla:firefox_esr" not in products:
        products["mozilla:firefox_esr"] = products["mozilla:firefox"]
    # Edge is built on Chromium with the same major versions, but NVD rarely lists it. Below the
    # fixed major version it is exposed; within that version the build numbers cannot be compared.
    if "google:chrome" in products and "microsoft:edge_chromium" not in products:
        majors = {re.match(r"\d+", rule[2]).group() for rule, elsewhere in products["google:chrome"]
                  if len(rule) == 4 and re.match(r"\d", rule[2]) and not elsewhere}
        if majors:
            major = max(majors, key=int)
            products["microsoft:edge_chromium"] = [[["79", True, major, False], False], [[major, "chromium"], False]]
    return products


def build_data(kev, nvd_records, epss_text, today=None):
    """Combine the three sources into the compact structure used by the scan."""
    nvd = {r["id"]: r for r in nvd_records}
    scores = {}
    for line in epss_text.splitlines():
        cve, _, rest = line.partition(",")
        if cve.startswith("CVE-"):
            scores[cve] = round(float(rest.split(",")[0]), 4)
    data = {"format": DATA_FORMAT, "built": (today or date.today()).isoformat(),
            "catalogue": kev["catalogVersion"], "cves": {}, "products": {}, "unmapped": {}}
    for item in kev["vulnerabilities"]:
        cve = item["cveID"]
        record = nvd.get(cve, {})
        data["cves"][cve] = {
            "name": item["vulnerabilityName"], "added": item["dateAdded"],
            "published": record.get("published", item["dateAdded"])[:10],
            "ransomware": item.get("knownRansomwareCampaignUse") == "Known", "epss": scores.get(cve)}
        products = _rules_of(record)
        for key, rules in products.items():
            data["products"].setdefault(key, {})[cve] = rules
        if not products:                               # NVD has not analysed it yet
            data["unmapped"].setdefault(f"{item['vendorProject']}|{item['product']}", []).append(cve)
    if not data["products"]:
        raise VultureError("The downloaded data has no product versions. Try again later.")
    return data


def _download(url, limit=400 * 2**20):
    request = urllib.request.Request(url, headers={"User-Agent": f"vulture/{__version__}", "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(request, timeout=120) as response:
        raw = response.read(limit + 1)
    if raw[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as packed:
            raw = packed.read(limit + 1)
    if len(raw) > limit:
        raise VultureError(f"{url} is larger than expected. Stopped.")
    return raw.decode("utf-8")


def _fetch(urls, attempts=3):
    error = None
    for url in urls:
        for attempt in range(attempts):
            try:
                return _download(url)
            except (urllib.error.URLError, OSError) as problem:
                error = f"{url}: {problem}"
                if attempt + 1 < attempts:
                    time.sleep(6 * (attempt + 1))      # NVD asks for a pause between requests
    raise VultureError(f"Download failed. {error}")


def update(path, log=print):
    """Download the public data and write it to path. Nothing about the user is sent."""
    log("CISA catalogue of exploited vulnerabilities...")
    kev = json.loads(_fetch(KEV_URLS))
    log("NVD affected versions (the largest download)...")
    records, total = [], 1
    while len(records) < total:
        if records:
            time.sleep(6)
        page = json.loads(_fetch([NVD_URL.format(len(records))]))
        if not page.get("vulnerabilities"):
            break
        total = page["totalResults"]
        records += [v["cve"] for v in page["vulnerabilities"]]
    log("EPSS probabilities...")
    try:
        epss = _fetch([EPSS_URL])
    except VultureError as problem:
        log(f"Continuing without EPSS. {problem}")
        epss = ""
    data = build_data(kev, records, epss)
    path = Path(path)
    handle, temporary = tempfile.mkstemp(dir=path.resolve().parent, suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(data, out, separators=(",", ":"))
        os.replace(temporary, path)                    # never leaves half a file behind
    except BaseException:
        os.unlink(temporary)
        raise
    return data


def load_data(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise VultureError(f"No vulnerability data at {path}. Run 'vulture.py update' first.")
    except (OSError, ValueError) as error:
        raise VultureError(f"Cannot read {path}: {error}")
    if not isinstance(data, dict) or data.get("format") != DATA_FORMAT:
        raise VultureError(f"{path} was not written by this version of Vulture. Run 'vulture.py update'.")
    return data


# --------------------------------------------------------------------------
# 3. Inventory
# --------------------------------------------------------------------------

Item = namedtuple("Item", "host vendor product version platform")
_COLUMNS = {
    "product": ("product", "displayname", "applicationname", "software", "name"),
    "version": ("version", "displayversion", "applicationversion", "productversion"),
    "vendor": ("vendor", "publisher", "applicationpublisher", "manufacturer"),
    "host": ("host", "hostname", "computername", "devicename", "computer", "device"),
    "platform": ("platform", "os"),
}


def _read_text(path):
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise VultureError(f"Cannot read {path}: {error.strerror}")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):          # Windows PowerShell redirection
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _shown_version(product, version):
    """.NET installers register an internal number (64.136.61665); the real one, 8.0.34, is in the name."""
    named = re.match(r"Microsoft (?:\.NET|ASP\.NET Core|Windows Desktop)\b.*?\b(\d+\.\d+\.\d+)\b", product)
    return named.group(1) if named else version


def read_inventory(paths):
    """Read one or more CSV files, or folders of CSV files."""
    files = []
    for path in map(Path, paths):
        files += sorted(path.glob("*.csv")) if path.is_dir() else [path]
    if not files:
        raise VultureError("No CSV file found.")
    items = set()
    for path in files:
        text = _read_text(path)
        first = text.split("\n", 1)[0]
        reader = csv.DictReader(io.StringIO(text), delimiter=max(",;\t", key=first.count))
        found = {re.sub(r"[^a-z]", "", (f or "").lower()): f for f in reader.fieldnames or []}
        columns = {k: next((found[n] for n in names if n in found), None) for k, names in _COLUMNS.items()}
        if not columns["product"] or not columns["version"]:
            raise VultureError(f"{path}: the CSV needs at least the columns 'product' and 'version'.")
        for row in reader:
            value = {k: (row.get(c) or "").strip() if c else "" for k, c in columns.items()}
            if value["product"]:
                items.add(Item(value["host"] or path.stem, value["vendor"], value["product"],
                               _shown_version(value["product"], value["version"]), value["platform"].lower()))
    if not items:
        raise VultureError("The inventory is empty.")
    return sorted(items)


# --------------------------------------------------------------------------
# 4. From installed names to catalogue products
# --------------------------------------------------------------------------

# Names as Windows shows them. The first match wins.
_NAMES = [(re.compile(pattern), keys) for pattern, keys in (
    (r"^google chrome\b", ["google:chrome"]),
    (r"^microsoft edge\b(?!.*update)", ["microsoft:edge_chromium"]),
    (r"^mozilla firefox\b.*\besr\b", ["mozilla:firefox_esr"]),
    (r"^mozilla firefox\b", ["mozilla:firefox"]),
    (r"^mozilla thunderbird\b", ["mozilla:thunderbird"]),
    (r"^adobe (acrobat )?reader\b", ["adobe:acrobat_reader_dc"]),
    (r"^adobe acrobat\b", ["adobe:acrobat_dc"]),
    (r"^adobe flash player\b", ["adobe:flash_player"]),
    (r"^adobe coldfusion\b", ["adobe:coldfusion"]),
    (r"^7-zip\b", ["7-zip:7-zip"]),
    (r"^winrar\b", ["rarlab:winrar"]),
    (r"^notepad\+\+", ["notepad-plus-plus:notepad++"]),
    (r"^teamviewer\b", ["teamviewer:teamviewer"]),
    (r"^(connectwise )?screenconnect\b|^connectwise control\b", ["connectwise:screenconnect"]),
    (r"^vmware workstation\b", ["vmware:workstation"]),
    (r"^vmware tools\b", ["vmware:tools"]),
    (r"^vmware horizon client\b", ["vmware:horizon_client"]),
    (r"^vmware remote console\b", ["vmware:remote_console"]),
    (r"^(vmware )?(esxi?)\b", ["vmware:esxi"]),
    (r"^(vmware )?vcenter\b", ["vmware:vcenter_server"]),
    (r"^oracle (vm )?virtualbox\b", ["oracle:vm_virtualbox"]),
    (r"^java\b.*\bdevelopment kit\b|^java\b.*\bjdk\b", ["oracle:jdk"]),
    (r"^java \d+ update|^java\(tm\)", ["oracle:jre"]),
    (r"^veeam backup (&|and) replication\b(?!.*(console|catalog))", ["veeam:veeam_backup_&_replication"]),
    (r"^cisco (anyconnect|secure client)\b", ["cisco:anyconnect_secure_mobility_client"]),
    (r"^citrix workspace\b", ["citrix:workspace"]),
    (r"^(citrix )?netscaler gateway\b|^citrix gateway\b", ["citrix:netscaler_gateway", "citrix:gateway_firmware"]),
    (r"^(citrix )?(netscaler|adc)\b|^citrix application delivery", ["citrix:netscaler_application_delivery_controller",
                                                                "citrix:application_delivery_controller_firmware"]),
    (r"^forticlient.*\b(ems|enterprise management)\b", ["fortinet:forticlientems",
                                                       "fortinet:forticlient_enterprise_management_server"]),
    (r"^(trend micro )?apex one\b", ["trendmicro:apex_one"]),
    (r"^node\.?js\b", ["nodejs:node.js"]),
    (r"^apache tomcat\b", ["apache:tomcat"]),
    (r"^apache http server\b", ["apache:http_server"]),
    # Not the SDKs: they number their releases differently and install these runtimes separately.
    (r"^microsoft (\.net|windows desktop) runtime\b", ["microsoft:.net"]),
    (r"^microsoft asp\.net core (runtime|\d[\d.]* shared framework)\b", ["microsoft:asp.net_core"]),
    (r"^visual studio .*\b(2017|2019|2022|2026)\b", ["microsoft:visual_studio_{}"]),
    (r"^microsoft exchange server\b.*\bsubscription\b", ["microsoft:exchange_server_subscription_edition"]),
    (r"^microsoft exchange server\b", ["microsoft:exchange_server"]),
    (r"^microsoft sharepoint\b", ["microsoft:sharepoint_server", "microsoft:sharepoint_enterprise_server"]),
    (r"^microsoft silverlight\b", ["microsoft:silverlight"]),
    (r"^microsoft 365 apps\b|^microsoft 365 -", ["microsoft:365_apps"]),
    (r"^microsoft office (?!.*(proof|mui|shared|click-to-run|compat|viewer|components))", ["microsoft:office"]),
)]
_COMPANY = re.compile(r"\b(inc|incorporated|corp|corporation|llc|ltd|limited|gmbh|co|company|ag|srl|spa|sa|foundation|"
                      r"systems|networks|technologies|software)\b")


def _plain(text):
    return re.sub(r"[^a-z0-9+]", "", _COMPANY.sub("", text.lower().replace("_", " ")))


def _bare_name(product, version):
    """Product name without version, architecture, language and similar additions."""
    text = re.sub(r"\([^)]*\)", " ", product.lower())
    if version:
        text = text.replace(version.lower(), " ")
    text = re.sub(r"\b(x64|x86|64-bit|32-bit|version|edition)\b", " ", text)
    text = re.sub(r"[\s\-]+\d+(\.\d+){2,}\s*$", "", text)
    return re.sub(r"\s+", " ", text).strip(" -,")


class Catalogue:
    def __init__(self, data):
        self.data, self.products = data, data["products"]
        self.by_name, self.vendors = {}, Counter()
        for key in self.products:
            vendor, product = key.split(":", 1)
            self.vendors[_plain(vendor)] += 1
            for name in {product, re.sub(r"_firmware$", "", product)}:
                self.by_name.setdefault(_plain(name), set()).add(key)
        self.unmapped = {}
        for names, cves in data["unmapped"].items():
            vendor, _, product = names.partition("|")
            self.vendors[_plain(vendor)] += 1
            self.unmapped[(_plain(vendor), _plain(product))] = cves
        self._learn_windows()

    def _learn_windows(self):
        """Learn from the data which Windows release each build number belongs to."""
        seen, newest = {}, {}
        for key, cves in self.products.items():
            if not key.startswith("microsoft:windows_"):
                continue
            newest[key] = max(self.data["cves"][c]["published"] for c in cves)
            for rules in cves.values():
                for rule, _ in rules:
                    build = re.match(r"(\d+\.\d+\.\d+)\.\d+", rule[2]) if len(rule) == 4 else None
                    if build:
                        seen.setdefault((build.group(1), "server" in key), Counter())[key] += 1
        self.windows = {k: c.most_common(1)[0][0] for k, c in seen.items()}
        self.windows_newest = newest
        self.latest = max(newest.values(), default="")

    def identify(self, item):
        """Catalogue products for an inventory item, and entries known by name only."""
        name = item.product.lower()
        bare = _bare_name(item.product, item.version)
        vendor = _plain(item.vendor)
        build = re.match(r"(\d+\.\d+\.\d+)\.\d+", item.version)
        if re.match(r"(microsoft )?windows (server|\d)", name):
            key = self.windows.get((build.group(1), "server" in name)) if build else None
            if key:
                return [key], []
            release = re.search(r"windows (server )?(\d+(?:\.\d)?)(?: (r2))?", name)
            key = "microsoft:windows_" + "_".join(p.strip() for p in (release.group(1), release.group(2)) if p)
            return ([key] if key in self.products else []), []
        for pattern, keys in _NAMES:
            found = pattern.search(bare) or pattern.search(name)
            if found:
                keys = [k.format(found.group(found.lastindex or 0)) if "{}" in k else k for k in keys]
                return [k for k in keys if k in self.products], []
        plain = _plain(bare)
        short = plain[len(vendor):] if vendor and plain.startswith(vendor) else plain
        keys = set()
        for candidate in {plain, short}:
            for key in self.by_name.get(candidate, ()):
                owner = _plain(key.split(":", 1)[0])
                if vendor and (vendor.startswith(owner) or owner.startswith(vendor)):
                    keys.add(key)
        if not vendor and not keys and len(self.by_name.get(plain, ())) == 1:
            keys = set(self.by_name[plain])
        names_only = [c for (v, p), cves in self.unmapped.items()
                      if v and v == vendor and p and p in (plain, short) for c in cves]
        return sorted(keys), names_only

    def known_vendor(self, item):
        vendor = _plain(item.vendor)
        return bool(vendor) and vendor in self.vendors


# --------------------------------------------------------------------------
# 5. Is this version affected?
# --------------------------------------------------------------------------

SAFE, CHECK, EXPOSED = 0, 1, 2


def _judge_patch_level(version, base, update):
    """Rules such as 10.2.9 "h1" or 7.0 "update 3c", where NVD keeps the patch level apart from the version."""
    exact, level = _parts(base), _parts("0." + update)[1:]
    version += ((0, 0),) * (len(exact) - len(version))
    if version[:len(exact)] != exact:
        return SAFE
    extra = version[len(exact):]
    if not extra or not level:
        return CHECK
    if extra[0] == level[0] and extra[0][0] == 1:      # same notation: h1, r2.3, update381
        order = compare(extra, level)
        # An earlier level stays to be checked: NVD often lists only the last affected one.
        return EXPOSED if order == 0 else SAFE if order > 0 else CHECK
    number = re.match(r"(?:update_?)?(\d{1,3})(?!\d)", update)
    if number and extra[0][0] == 0 and extra[0][1] > int(number.group(1)):
        return SAFE                                    # 7.0.4 comes after 7.0 update 3
    return CHECK                                       # 7.0.3 is update 3, but with which patches?


def judge(rules, version, windows=True):
    """Compare a version key with the rules of one vulnerability.

    Returns (SAFE, CHECK or EXPOSED, first fixed version or "", True if the fix comes after it).
    """
    state, fix, after = SAFE, "", False
    for rule, elsewhere in rules:
        if elsewhere and windows:
            continue
        if not rule or version is None:
            state = max(state, CHECK)
            continue
        if len(rule) == 2:
            exact = version_key(rule[0])
            if exact is None:
                state = max(state, CHECK)
            elif rule[1]:
                state = max(state, _judge_patch_level(version, rule[0], rule[1]))
            elif compare(version, exact) == 0:
                state = EXPOSED
            continue
        start, start_in, end, end_in = rule
        low, high = version_key(start) if start else None, version_key(end) if end else None
        if (start and low is None) or (end and high is None):
            state = max(state, CHECK)
            continue
        if low is not None and compare(version, low) < (0 if start_in else 1):
            continue
        if high is not None and compare(version, high) > (0 if end_in else -1):
            continue
        state = EXPOSED
        if end and (not fix or compare(high, version_key(fix)) > 0):
            fix, after = end, end_in
    return state, fix, after


class Result:
    """One product in one version, on one or more hosts."""

    def __init__(self, name, version, key):
        self.name, self.version, self.key, self.hosts = name, version, key, []
        self.exposed, self.check, self.safe = [], [], 0
        self.target, self.after = "", False
        self.unsupported = False


def _safe_version(per_cve, exposed, windows):
    """The lowest version found that none of the known rules affects."""
    fixes = [(fix, after) for _, fix, after in exposed]
    if not fixes or not all(fix for fix, _ in fixes):
        return "", False
    for _ in range(50):
        best, after = fixes[0]
        for fix, later in fixes[1:]:
            order = compare(version_key(fix), version_key(best))
            if order > 0 or (order == 0 and later):
                best, after = fix, later
        candidate = version_key(best) + (((0, 0), (0, 1)) if after else ())
        fixes = [(best, after)]
        for rules in per_cve.values():
            state, fix, later = judge(rules, candidate, windows)
            if state == EXPOSED:
                if not fix:
                    return "", False
                fixes.append((fix, later))
        if len(fixes) == 1:
            return best, after
    return "", False


def _catalogue_version(key, text):
    """Rewrite a version the way NVD writes it. Java 8 Update 381 installs as 8.0.3810.9."""
    java = re.match(r"([5-8])\.0\.(\d+)0(\.\d+)?$", text)
    if key in ("oracle:jre", "oracle:jdk") and java:
        return f"1.{java.group(1)}.0update{java.group(2)}"
    return text


def _judge_product(catalogue, key, version_text, windows):
    """(exposed, check, number of safe) for one product version."""
    version_text = _catalogue_version(key, version_text)
    cves, per_cve = catalogue.data["cves"], catalogue.products[key]
    version = version_key(version_text) if version_text else None
    exposed, check, safe, patched_until = [], [], 0, ""
    is_windows = key.startswith("microsoft:windows_")
    for cve, rules in per_cve.items():
        state, fix, after = judge(rules, version, windows)
        if state == EXPOSED:
            exposed.append((cve, fix, after))
        elif state == CHECK:
            check.append(cve)
        else:
            safe += 1
            if is_windows and any(len(r) == 4 and r[2] and compare(version, version_key(r[2])) >= 0 for r, _ in rules):
                patched_until = max(patched_until, cves[cve]["published"])
    if is_windows and patched_until:
        # Windows updates are cumulative: a build that has a later fix has the earlier ones too.
        limit = (date.fromisoformat(patched_until) - timedelta(days=45)).isoformat()
        still = [c for c in check if cves[c]["published"] > limit]
        safe += len(check) - len(still)
        check = still
    return exposed, check, safe


class Report:
    def __init__(self, data, items, results, unknown, today):
        self.data, self.today = data, today
        self.hosts = sorted({i.host for i in items})
        self.items = len(items)
        self.exposed = [r for r in results if r.exposed]
        self.check = [r for r in results if not r.exposed and (r.check or r.unsupported)]
        self.safe = [r for r in results if not r.exposed and not r.check and not r.unsupported]
        self.unknown = unknown
        self.age = (today - date.fromisoformat(data["built"])).days


def scan(data, items, today=None):
    catalogue, cves = Catalogue(data), data["cves"]
    results, unknown = {}, {}
    for item in items:
        keys, names_only = catalogue.identify(item)
        if not keys and not names_only:
            if catalogue.known_vendor(item):
                unknown.setdefault((item.vendor, _bare_name(item.product, item.version)), set()).add(item.host)
            continue
        label = (tuple(keys), item.product, item.version, item.platform)
        if label not in results:
            result = results[label] = Result(item.product, item.version, ", ".join(keys))
            windows = item.platform == "windows"
            exposed, check = {}, set(names_only)
            for key in keys:
                bad, unsure, safe = _judge_product(catalogue, key, item.version, windows)
                result.safe += safe
                check |= set(unsure)
                for cve, fix, after in bad:
                    exposed[cve] = (cve, fix, after)
                newest = catalogue.windows_newest.get(key)
                if newest and (date.fromisoformat(catalogue.latest) - date.fromisoformat(newest)).days > 120:
                    result.unsupported = True
            order = lambda c: (not cves[c]["ransomware"], -(cves[c]["epss"] or 0), c)  # noqa: E731
            result.exposed = sorted(exposed, key=order)
            result.check = sorted(check - set(exposed), key=order)
            if exposed:
                per_cve = {(k, c): r for k in keys for c, r in catalogue.products[k].items()}
                result.target, result.after = _safe_version(per_cve, list(exposed.values()), windows)
        results[label].hosts.append(item.host)
    # The same product in the same version under slightly different names is one line.
    merged = {}
    for (keys, name, version, _), result in results.items():
        same = merged.setdefault((keys or name, version), result)
        if same is not result:
            same.hosts += result.hosts
            same.name = min(same.name, result.name, key=len)
    for result in merged.values():
        result.hosts = sorted(set(result.hosts))

    def rank(r):
        found = r.exposed or r.check
        return (not any(cves[c]["ransomware"] for c in r.exposed), -max((cves[c]["epss"] or 0 for c in found), default=0),
                -len(r.hosts), r.name)
    unknown = sorted((vendor, name, len(hosts)) for (vendor, name), hosts in unknown.items())
    return Report(data, items, sorted(merged.values(), key=rank), unknown, today or date.today())


# --------------------------------------------------------------------------
# 6. Output
# --------------------------------------------------------------------------

def _count(number, word):
    return f"{number:,} {word if number == 1 else word[:-1] + 'ies' if word.endswith('y') else word + 's'}"


def headline(report):
    if not report.exposed:
        return f"No exposure found on {_count(len(report.hosts), 'host')}, {_count(len(report.check), 'product')} to check."
    cves = {c for r in report.exposed for c in r.exposed}
    hosts = {h for r in report.exposed for h in r.hosts}
    return (f"{_count(len(report.exposed), 'outdated product')} on {_count(len(hosts), 'host')}, exposed to "
            f"{_count(len(cves), 'vulnerability')} already used in attacks.")


def advice(result):
    if result.exposed:
        if result.key.startswith("microsoft:windows_") and result.target:
            return f"Install the pending Windows updates: it needs build {result.target} or later."
        if result.target:
            return f"Update to {'a version after ' if result.after else ''}{result.target}{'' if result.after else ' or later'}."
        return "The data does not name one fixed version. Move to the vendor's latest release and check its advisory."
    if result.unsupported:
        return ("New advisories no longer mention this Windows release, which usually means it is out of support. "
                "Plan the upgrade.")
    return "The public data does not say which build is fixed. Confirm that it is receiving updates."


def title(result):
    """Name and version, without repeating a version that is already in the name."""
    short = re.sub(r"(\.0)+$", "", result.version)
    named = short and re.search(rf"(?<![\d.]){re.escape(short)}(?![\d])", result.name)
    return result.name if named or not result.version else f"{result.name} {result.version}"


def warnings(report):
    out = []
    if report.age > 7:
        out.append(f"The vulnerability data is {report.age} days old. Run 'vulture.py update'.")
    if not any(c["epss"] is not None for c in report.data["cves"].values()):
        out.append("EPSS probabilities are missing from the data.")
    return out


def to_dict(report):
    def one(r):
        return {"product": r.name, "version": r.version, "catalogue_product": r.key, "hosts": r.hosts,
                "exposed": r.exposed, "check": r.check, "already_fixed": r.safe, "advice": advice(r) if
                r.exposed or r.check or r.unsupported else ""}
    return {"tool": "vulture", "version": __version__, "date": report.today.isoformat(),
            "catalogue": report.data["catalogue"], "data_built": report.data["built"], "hosts": len(report.hosts),
            "exposed": [one(r) for r in report.exposed], "to_check": [one(r) for r in report.check],
            "up_to_date": [one(r) for r in report.safe],
            "not_recognised": [{"vendor": v, "product": p, "hosts": n} for v, p, n in report.unknown],
            "warnings": warnings(report)}


def to_text(report):
    out = [headline(report), ""]
    for r in report.exposed:
        ransomware = sum(report.data["cves"][c]["ransomware"] for c in r.exposed)
        out += [f"EXPOSED  {title(r)} on {_count(len(r.hosts), 'host')}: "
                f"{_count(len(r.exposed), 'vulnerability')}" + (f", {ransomware} used by ransomware" if ransomware else ""),
                f"         {advice(r)}"]
    for r in report.check:
        out.append(f"CHECK    {title(r)} on {_count(len(r.hosts), 'host')}. {advice(r)}")
    if report.safe:
        out.append(f"OK       {_count(len(report.safe), 'product')} in the catalogue, already in a fixed version.")
    if report.unknown:
        out.append(f"Not compared: {_count(len(report.unknown), 'other name')} from vendors in the catalogue, mostly "
                   "components. The HTML report lists them.")
    return "\n".join(out + [f"Warning: {w}" for w in warnings(report)])


_STYLE = """
:root{--bg:#f6f7f8;--card:#fff;--ink:#1b2126;--soft:#5a656e;--line:#d9dee2;--bad:#a3123a;--check:#8a6100;--ok:#1f6b45}
@media(prefers-color-scheme:dark){:root{--bg:#14181b;--card:#1c2226;--ink:#e6eaed;--soft:#9ca8b0;--line:#323b41;
--bad:#ff7d9c;--check:#e6b84a;--ok:#74c79b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}h1{font-size:30px;line-height:1.2;margin:4px 0 8px;text-wrap:balance}
h2{font-size:20px;margin:40px 0 12px}p{margin:0 0 8px;max-width:75ch}.soft{color:var(--soft)}
.f{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin:0 0 12px}
.f h3{margin:0 0 4px;font-size:18px;overflow-wrap:anywhere}.do{font-weight:600}.bad{color:var(--bad)}.check{color:var(--check)}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:560px;font-size:14px;margin-top:8px}
th,td{text-align:left;padding:6px 12px 6px 0;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--soft);font-weight:600}td:first-child{white-space:nowrap}.num{text-align:right;font-variant-numeric:tabular-nums}
summary{cursor:pointer;color:var(--soft)}li{margin:0 0 4px;max-width:75ch}.hosts{overflow-wrap:anywhere}
summary:focus-visible{outline:2px solid var(--check);outline-offset:2px}@media print{body{background:#fff}.f{break-inside:avoid}}
"""


def _hosts(result):
    shown = ", ".join(result.hosts[:12])
    return shown + (f" and {len(result.hosts) - 12} more" if len(result.hosts) > 12 else "")


def to_html(report):
    e, cves = html.escape, report.data["cves"]

    def rows(ids):
        out = ['<div class="scroll"><table><tr><th>CVE</th><th>What it is</th><th>Ransomware</th>'
               '<th class="num">EPSS</th><th>In the catalogue since</th></tr>']
        for c in ids:
            info = cves[c]
            score = info["epss"]
            epss = "-" if score is None else "&lt;1%" if score < .01 else "&gt;99%" if score > .99 else f"{score:.0%}"
            out.append(f"<tr><td>{e(c)}</td><td>{e(info['name'])}</td><td>{'Known' if info['ransomware'] else '-'}</td>"
                       f'<td class="num">{epss}</td><td>{e(info["added"])}</td></tr>')
        return "".join(out) + "</table></div>"

    out = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
           "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
           '<meta name="viewport" content="width=device-width,initial-scale=1">'
           f"<title>Vulture report</title><style>{_STYLE}</style></head><body><main>",
           f'<p class="soft">Vulture report · {report.today} · CISA catalogue {e(report.data["catalogue"])}</p>',
           f"<h1>{e(headline(report))}</h1>",
           f'<p class="soft">{_count(report.items, "installed product")} read on {_count(len(report.hosts), "host")}. '
           f"{_count(len(report.safe), 'product')} in the catalogue already in a fixed version.</p>"]
    out += [f'<p class="check"><strong>{e(w)}</strong></p>' for w in warnings(report)]
    if report.exposed:
        out.append("<h2>Update these first</h2>")
        for r in report.exposed:
            ransomware = sum(cves[c]["ransomware"] for c in r.exposed)
            facts = _count(len(r.exposed), "exploited vulnerability") + (
                f", {ransomware} used by ransomware" if ransomware else "")
            out.append(f'<section class="f"><h3>{e(title(r))}</h3><p class="bad">{e(facts)}</p>'
                       f'<p class="do">{e(advice(r))}</p><p class="hosts soft">On {e(_hosts(r))}</p>{rows(r.exposed[:5])}')
            if len(r.exposed) > 5:
                out.append(f"<details><summary>{len(r.exposed) - 5} more</summary>{rows(r.exposed[5:])}</details>")
            out.append("</section>")
    if report.check:
        out.append("<h2>Check by hand</h2><p>These products are in the catalogue, but the public data cannot settle it "
                   "for the installed version.</p>")
        for r in report.check:
            out.append(f'<section class="f"><h3>{e(title(r))}</h3><p class="do">{e(advice(r))}</p>'
                       f'<p class="hosts soft">On {e(_hosts(r))}</p>')
            if r.check:
                newest = max(cves[c]["added"] for c in r.check)
                out.append(f"<details><summary>{_count(len(r.check), 'vulnerability')} to rule out, the latest added "
                           f"on {newest}</summary>{rows(r.check)}</details>")
            out.append("</section>")
    if report.safe:
        out.append('<h2>Already in a fixed version</h2><div class="scroll"><table><tr><th>Product</th><th>Version</th>'
                   '<th class="num">Hosts</th></tr>')
        out += [f'<tr><td>{e(r.name)}</td><td>{e(r.version)}</td><td class="num">{len(r.hosts)}</td></tr>'
                for r in report.safe]
        out.append("</table></div>")
    if report.unknown:
        out.append(f"<h2>Not compared</h2><details><summary>{_count(len(report.unknown), 'name')} from vendors in "
                   "the catalogue that Vulture does not recognise. Mostly components.</summary><ul>")
        out += [f"<li>{e(name)} ({e(vendor)}), {_count(hosts, 'host')}</li>" for vendor, name, hosts in report.unknown]
        out.append("</ul></details>")
    out.append("<h2>Limits of this report</h2><ul>"
               "<li>It covers only vulnerabilities known to be exploited. Software without findings can still have others.</li>"
               "<li>It compares versions. It does not test whether a vulnerability can be reached, or whether a workaround "
               "is in place.</li>"
               "<li>EPSS is the estimated probability of exploitation in the next 30 days.</li>"
               "<li>This file lists your software and hosts: share it with care.</li></ul>"
               f'<p class="soft">Vulture {__version__}. Data: CISA KEV, NVD, EPSS (FIRST.org). '
               "This product uses the NVD API but is not endorsed or certified by the NVD.</p></main></body></html>")
    return "\n".join(out)


# --------------------------------------------------------------------------
# 7. Command line
# --------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="vulture", description="Find the software exposed to vulnerabilities already used in attacks.")
    parser.add_argument("--version", action="version", version=f"vulture {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("update", help="download the public vulnerability data")
    two = commands.add_parser("scan", help="compare an inventory with the data, offline")
    two.add_argument("inventory", nargs="+", help="CSV files, or folders of CSV files")
    two.add_argument("--html", metavar="FILE", help="write an HTML report")
    two.add_argument("--json", metavar="FILE", help="write the results as JSON")
    two.add_argument("--today", type=date.fromisoformat, help=argparse.SUPPRESS)
    for command in (one, two):
        command.add_argument("--data", metavar="FILE", default=DEFAULT_DATA,
                             help="vulnerability data file (default: next to this script)")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        if args.command == "update":
            data = update(args.data)
            print(f"{_count(len(data['cves']), 'exploited vulnerability')}, "
                  f"{_count(len(data['products']), 'product')}. Saved to {args.data}")
            return 0
        inputs = {Path(p).resolve() for p in list(args.inventory) + [args.data]}
        if any(p and Path(p).resolve() in inputs for p in (args.html, args.json)):
            raise VultureError("An output file has the same path as an input file.")
        report = scan(load_data(args.data), read_inventory(args.inventory), args.today)
        for path, make in ((args.html, to_html), (args.json, lambda r: json.dumps(to_dict(r), indent=2))):
            if path:
                try:
                    Path(path).write_text(make(report), encoding="utf-8")
                except OSError as error:
                    raise VultureError(f"Cannot write {path}: {error.strerror}")
    except VultureError as error:
        print(f"vulture: {error}", file=sys.stderr)
        return 2
    print(to_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
