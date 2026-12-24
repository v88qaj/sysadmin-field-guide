"""Tests for Vulture. Run from the tool folder: python -m unittest discover tests"""
import contextlib
import gzip
import io
import json
import random
import re
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import vulture  # noqa: E402
from vulture import CHECK, EXPOSED, SAFE, Item  # noqa: E402

SAMPLES = HERE.parent / "samples"
TODAY = date(2026, 12, 24)


def match(cpe, vulnerable=True, **limits):
    return dict({"vulnerable": vulnerable, "criteria": f"cpe:2.3:a:{cpe}" + ":*" * (11 - cpe.count(":") - 1)}, **limits)


def record(cve, *matches, published="2026-05-01T00:00:00", **configuration):
    return {"id": cve, "published": published,
            "configurations": [dict({"nodes": [{"cpeMatch": list(matches)}]}, **configuration)]}


def kev(*cves, **extra):
    return {"catalogVersion": "test", "vulnerabilities": [
        dict({"cveID": c, "vulnerabilityName": f"Name of {c}", "dateAdded": "2026-05-02", "vendorProject": "Acme",
              "product": "Anvil", "knownRansomwareCampaignUse": "Unknown"}, **extra) for c in cves]}


def data(*records, epss=""):
    return vulture.build_data(kev(*(r["id"] for r in records)), records, epss, TODAY)


def scan(content, *rows):
    items = [Item(*(list(r) + ["", ""])[:5]) for r in rows]
    return vulture.scan(content, items, TODAY)


def judged(rule, version):
    return vulture.judge([[rule, False]], vulture.version_key(version))[0]


class Versions(unittest.TestCase):
    def test_order(self):
        ordered = ["1.0.0-rc1", "1.0", "1.0.2", "1.0.2k", "1.0.10", "1.2", "7.0.1-5035", "7.0.1-5036", "10.0.19045.5011",
                   "10.0.19045.5131", "13.1-49.15", "13.1-51.15", "22.7R2.3", "22.7R2.5"]
        keys = [vulture.version_key(v) for v in ordered]
        for i, a in enumerate(keys):
            for j, b in enumerate(keys):
                self.assertEqual(vulture.compare(a, b), (i > j) - (i < j), (ordered[i], ordered[j]))

    def test_equal_versions(self):
        for a, b in (("7.4", "7.4.0"), ("v7.4.3 build2573", "7.4.3"), ("23.003.20201", "23.3.20201"),
                     ("6.2.11 (52631)", "6.2.11"), ("8.0.11+abc", "8.0.11")):
            self.assertEqual(vulture.compare(vulture.version_key(a), vulture.version_key(b)), 0, (a, b))

    def test_what_cannot_be_compared(self):
        for text in ("", "unknown", "7.0 Update 3", "n/a"):
            self.assertIsNone(vulture.version_key(text), text)


class Rules(unittest.TestCase):
    def test_against_plain_tuples(self):
        rng = random.Random(3)
        for _ in range(3000):
            low, high, installed = ([rng.randint(0, 3) for _ in range(3)] for _ in range(3))
            low_in, high_in = rng.random() < .5, rng.random() < .5
            inside = (low < installed or (low_in and low == installed)) and (
                installed < high or (high_in and high == installed))
            rule = [".".join(map(str, low)), low_in, ".".join(map(str, high)), high_in]
            self.assertEqual(judged(rule, ".".join(map(str, installed))), EXPOSED if inside else SAFE)

    def test_exact_versions_and_patch_levels(self):
        for rule, version, expected in (
                (["9.0", ""], "9.0", EXPOSED), (["9.0", ""], "9.0.1", SAFE),
                (["10.2.9", "h1"], "10.2.9-h1", EXPOSED), (["10.2.9", "h1"], "10.2.9-h5", SAFE),
                (["10.2.9", "h1"], "10.2.9", CHECK), (["10.2.9", "h1"], "10.2.10", SAFE),
                (["22.7", "r2.3"], "22.7R2.3", EXPOSED), (["22.7", "r2.3"], "22.7R2.5", SAFE),
                (["7.0", "update_3c"], "7.0.3", CHECK), (["7.0", "update3"], "7.0.3", CHECK), (["7.0", "update3"], "7.0.4", SAFE), (["7.0", "update3"], "7.0.2", CHECK),
                (["9.0", "r1.0"], "9.1R1", SAFE), ([], "1.0", CHECK)):
            self.assertEqual(judged(rule, version), expected, (rule, version))

    def test_unknown_installed_version_is_never_called_safe(self):
        self.assertEqual(vulture.judge([[["", True, "2.0", False], False]], None)[0], CHECK)


class Data(unittest.TestCase):
    def test_products_and_bounds(self):
        content = data(record("CVE-2026-0001", match("acme:anvil:*", versionStartExcluding="1.0", versionEndIncluding="1.9"),
                              match("acme:tongs:-", vulnerable=False)))
        self.assertEqual(content["products"], {"acme:anvil": {"CVE-2026-0001": [[["1.0", False, "1.9", True], False]]}})

    def test_escaped_names(self):
        content = data(record("CVE-2026-0001", match(r"notepad-plus-plus:notepad\+\+:*", versionEndExcluding="8.9")))
        self.assertIn("notepad-plus-plus:notepad++", content["products"])

    def test_flaws_of_other_systems_do_not_touch_windows(self):
        phone = record("CVE-2026-0001", match("google:chrome:*", versionEndExcluding="200.0"),
                       match("google:android:-", vulnerable=False), operator="AND")
        row = ("pc", "Google LLC", "Google Chrome", "150.0.1.1")
        self.assertFalse(scan(data(phone), row + ("windows",)).exposed)
        self.assertTrue(scan(data(phone), row).exposed)

    def test_edge_follows_chromium(self):
        content = data(record("CVE-2026-0001", match("google:chrome:*", versionEndExcluding="143.0.7499.40")))
        edge = lambda v: scan(content, ("pc", "Microsoft Corporation", "Microsoft Edge", v, "windows"))  # noqa: E731
        self.assertEqual(vulture.advice(edge("142.0.3595.90").exposed[0]), "Update to 143 or later.")
        self.assertEqual((len(edge("143.0.3650.1").check), len(edge("144.0.3700.1").safe)), (1, 1))

    def test_firefox_and_esr_are_kept_apart(self):
        content = data(record("CVE-2026-0001", match("mozilla:firefox:*:*:*:*:-", versionEndExcluding="131.0.2"),
                              match("mozilla:firefox:*:*:*:*:esr", versionEndExcluding="128.3.1")))
        esr = scan(content, ("pc", "Mozilla", "Mozilla Firefox ESR (x64 en-US)", "128.4.0"))
        normal = scan(content, ("pc", "Mozilla", "Mozilla Firefox (x64 it)", "130.0"))
        self.assertEqual((len(esr.safe), len(normal.exposed)), (1, 1))

    def test_not_yet_analysed_by_nvd(self):
        content = vulture.build_data(kev("CVE-2026-0001", "CVE-2026-0002"),
                                     [record("CVE-2026-0002", match("other:thing:*", versionEndExcluding="2"))], "", TODAY)
        report = scan(content, ("srv", "Acme Inc.", "Anvil", "3.1"))
        self.assertEqual([r.check for r in report.check], [["CVE-2026-0001"]])

    def test_epss(self):
        text = "#model_version:v5\ncve,epss,percentile\nCVE-2026-0001,0.94321,0.999\n"
        content = data(record("CVE-2026-0001", match("acme:anvil:*", versionEndExcluding="2")), epss=text)
        self.assertEqual(content["cves"]["CVE-2026-0001"]["epss"], 0.9432)


class Windows(unittest.TestCase):
    @staticmethod
    def windows(cve, end, published, release="windows_10_22h2"):
        limits = {"versionEndExcluding": end} if end else {}
        return record(cve, match(f"microsoft:{release}:{'*' if end else '-'}", **limits), published=published)

    def test_build_decides(self):
        content = data(self.windows("CVE-2026-0001", "10.0.19045.6456", "2026-05-01"),
                       self.windows("CVE-2026-0002", "10.0.20348.4000", "2026-05-01", "windows_server_2022"))
        old = scan(content, ("pc", "Microsoft", "Windows 10 Pro 22H2", "10.0.19045.6000", "windows"))
        self.assertEqual(vulture.advice(old.exposed[0]), "Install the pending Windows updates: it needs build 10.0.19045.6456 or later.")
        self.assertTrue(scan(content, ("pc", "Microsoft", "Windows 10 Pro 22H2", "10.0.19045.6456")).safe)
        self.assertTrue(scan(content, ("s", "Microsoft", "Windows Server 2022 Standard 21H2", "10.0.20348.1")).exposed)

    def test_later_cumulative_update_includes_earlier_fixes(self):
        content = data(self.windows("CVE-2022-0001", "", "2022-01-10"),
                       self.windows("CVE-2026-0001", "10.0.19045.6456", "2026-05-01"))
        fixed = scan(content, ("pc", "Microsoft", "Windows 10 Pro 22H2", "10.0.19045.6456"))
        behind = scan(content, ("pc", "Microsoft", "Windows 10 Pro 22H2", "10.0.19045.2000"))
        self.assertEqual((len(fixed.safe), behind.exposed[0].check), (1, ["CVE-2022-0001"]))

    def test_release_out_of_support_is_not_called_safe(self):
        content = data(self.windows("CVE-2023-0001", "10.0.22000.2000", "2023-05-01", "windows_11_21h2"),
                       self.windows("CVE-2026-0001", "10.0.19045.6456", "2026-05-01"))
        report = scan(content, ("pc", "Microsoft", "Windows 11 Pro 21H2", "10.0.22000.3260"))
        self.assertEqual(len(report.check), 1)
        self.assertIn("out of support", vulture.advice(report.check[0]))


class Names(unittest.TestCase):
    CONTENT = data(*(record(f"CVE-2026-{i:04}", match(f"{cpe}:*", versionEndExcluding="999")) for i, cpe in enumerate((
        "google:chrome", "microsoft:edge_chromium", "adobe:acrobat_reader_dc", "adobe:acrobat_dc", "7-zip:7-zip",
        "rarlab:winrar", "fortinet:fortios", "paloaltonetworks:pan-os", "vmware:esxi", "oracle:jre", "microsoft:.net",
        "microsoft:visual_studio_2022", "microsoft:365_apps", "microsoft:office", "cisco:rv340_firmware",
        "microsoft:teams", "veeam:veeam_backup_\\&_replication"))))

    def key(self, vendor, product, version="1.0"):
        return vulture.Catalogue(self.CONTENT).identify(Item("h", vendor, product, version, "windows"))[0]

    def test_recognised(self):
        for vendor, product, expected in (
                ("Google LLC", "Google Chrome", "google:chrome"), ("Adobe", "Adobe Acrobat (64-bit)", "adobe:acrobat_dc"),
                ("Adobe Systems Incorporated", "Adobe Acrobat Reader DC - Italiano", "adobe:acrobat_reader_dc"),
                ("Igor Pavlov", "7-Zip 23.01 (x64)", "7-zip:7-zip"), ("win.rar GmbH", "WinRAR 6.11 (64-bit)", "rarlab:winrar"),
                ("Fortinet", "FortiOS", "fortinet:fortios"), ("Palo Alto Networks", "PAN-OS", "paloaltonetworks:pan-os"),
                ("", "PAN-OS", "paloaltonetworks:pan-os"), ("VMware, Inc.", "VMware ESXi", "vmware:esxi"),
                ("Oracle Corporation", "Java 8 Update 381 (64-bit)", "oracle:jre"), ("Cisco", "RV340", "cisco:rv340_firmware"),
                ("Microsoft Corporation", "Microsoft .NET Runtime - 8.0.4 (x64)", "microsoft:.net"),
                ("Microsoft Corporation", "Microsoft Edge WebView2 Runtime", "microsoft:edge_chromium"),
                ("Microsoft Corporation", "Visual Studio Professional 2022", "microsoft:visual_studio_2022"),
                ("Microsoft Corporation", "Microsoft 365 Apps for enterprise - it-it", "microsoft:365_apps"),
                ("Microsoft Corporation", "Microsoft Teams", "microsoft:teams"),
                ("Veeam Software Group GmbH", "Veeam Backup & Replication", "veeam:veeam_backup_&_replication")):
            self.assertEqual(self.key(vendor, product), [expected], product)

    def test_similar_names_are_not_confused(self):
        for vendor, product in (("Google LLC", "Google Drive"), ("Microsoft Corporation", "Microsoft Edge Update"),
                                ("Someone Else", "Teams"), ("Acme", "FortiOS"), ("Microsoft Corporation", "Microsoft .NET SDK 11.0.101 (x64)"),
                                ("Microsoft Corporation", "Microsoft ASP.NET Core 8.0.34 Targeting Pack (x64)"), ("Microsoft Corporation", "Office 16 "
                                 "Click-to-Run Extensibility Component"), ("", "Some Chrome Extension")):
            self.assertEqual(self.key(vendor, product), [], product)

    def test_java_installer_version(self):
        content = data(record("CVE-2026-0001", match("oracle:jre:1.8.0:update77")))
        java = lambda n, v: scan(content, ("pc", "Oracle", f"Java 8 Update {n}", v))  # noqa: E731
        self.assertEqual((len(java(77, "8.0.770.3").exposed), len(java(381, "8.0.3810.9").safe)), (1, 1))
        self.assertEqual(len(java(40, "8.0.400.26").check), 1)      # older than the level NVD lists


class Advice(unittest.TestCase):
    def test_target_is_free_of_every_known_flaw(self):
        content = data(record("CVE-2026-0001", match("acme:anvil:*", versionStartIncluding="7.0", versionEndExcluding="7.4")),
                       record("CVE-2026-0002", match("acme:anvil:*", versionStartIncluding="7.4", versionEndIncluding="7.6")))
        report = scan(content, ("h", "Acme", "Anvil", "7.1"))
        self.assertEqual((report.exposed[0].exposed, vulture.advice(report.exposed[0])),
                         (["CVE-2026-0001"], "Update to a version after 7.6."))

    def test_random_targets(self):
        rng, targets = random.Random(11), 0
        for _ in range(300):
            records = []
            for i in range(rng.randint(1, 6)):
                low = rng.randint(0, 18)
                end = rng.choice(["versionEndExcluding", "versionEndIncluding"])
                records.append(record(f"CVE-2026-{i:04}", match("acme:anvil:*", versionStartIncluding=f"1.{low}",
                                                                **{end: f"1.{rng.randint(low, 20)}"})))
            content = data(*records)
            for r in scan(content, ("h", "Acme", "Anvil", f"1.{rng.randint(0, 20)}")).exposed:
                targets += 1
                again = scan(content, ("h", "Acme", "Anvil", r.target + (".1" if r.after else "")))
                self.assertFalse(again.exposed)
        self.assertGreater(targets, 100)

    def test_no_fixed_version(self):
        report = scan(data(record("CVE-2026-0001", match("acme:anvil:7.1"))), ("h", "Acme", "Anvil", "7.1"))
        self.assertIn("does not name one fixed version", vulture.advice(report.exposed[0]))

    def test_title_does_not_repeat_the_version(self):
        for name, version, expected in (("WinRAR 6.11 (64-bit)", "6.11.0", "WinRAR 6.11 (64-bit)"),
                                        ("FortiOS", "7.2.4", "FortiOS 7.2.4"), ("Tool 15", "1.5", "Tool 15 1.5")):
            self.assertEqual(vulture.title(vulture.Result(name, version, "")), expected)

    def test_ransomware_first(self):
        records = [record("CVE-2026-0001", match("acme:anvil:*", versionEndExcluding="9")),
                   record("CVE-2026-0002", match("acme:tongs:*", versionEndExcluding="9"))]
        catalogue = kev("CVE-2026-0001", "CVE-2026-0002")
        catalogue["vulnerabilities"][1]["knownRansomwareCampaignUse"] = "Known"
        content = vulture.build_data(catalogue, records, "CVE-2026-0001,0.99,1\nCVE-2026-0002,0.01,0\n", TODAY)
        report = scan(content, ("h", "Acme", "Anvil", "1"), ("h", "Acme", "Tongs", "1"))
        self.assertEqual([r.name for r in report.exposed], ["Tongs", "Anvil"])


class Inventory(unittest.TestCase):
    def read(self, raw, name="pc1.csv"):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, name).write_bytes(raw)
            return vulture.read_inventory([folder])

    def test_formats(self):
        expected = Item("pc1", "Mozilla", "Firefox", "1.0", "")
        text = "DisplayName;DisplayVersion;Publisher\r\nFirefox;1.0;Mozilla\r\n"
        for raw in (text.encode("utf-8-sig"), text.encode("utf-16"), text.replace(";", ",").encode()):
            self.assertEqual(self.read(raw), [expected])

    def test_other_column_names(self):
        raw = b"ApplicationName,ApplicationPublisher,ApplicationVersion,DeviceName\nFirefox,Mozilla,1.0,PC9\n"
        self.assertEqual(self.read(raw), [Item("PC9", "Mozilla", "Firefox", "1.0", "")])

    def test_dotnet_version_comes_from_the_name(self):
        raw = b"product,version\nMicrosoft .NET Runtime - 8.0.34 (x64),64.136.61665\nGoogle Chrome,1.2.3.4\n"
        self.assertEqual([i.version for i in self.read(raw)], ["1.2.3.4", "8.0.34"])

    def test_unusable_files(self):
        for raw in (b"a,b\n1,2\n", b"product,version\n"):
            with self.assertRaises(vulture.VultureError):
                self.read(raw)


class Update(unittest.TestCase):
    NVD = {"totalResults": 2, "vulnerabilities": [
        {"cve": record("CVE-2026-0001", match("acme:anvil:*", versionEndExcluding="2"))},
        {"cve": record("CVE-2026-0002", match("acme:tongs:*", versionEndExcluding="2"))}]}

    def run_update(self, answers, folder):
        asked = []

        def fake(request, timeout):
            asked.append(request.full_url)
            self.assertIsNone(request.data)            # only plain downloads, nothing is posted
            answer = next((a for prefix, a in answers.items() if request.full_url.startswith(prefix)), None)
            if answer is None:
                raise OSError("blocked")
            return io.BytesIO(answer)
        path = Path(folder, "data.json")
        with mock.patch.object(vulture.urllib.request, "urlopen", fake), mock.patch.object(vulture.time, "sleep"):
            vulture.update(path, log=lambda text: None)
        return path, asked

    def test_falls_back_and_continues_without_epss(self):
        answers = {vulture.KEV_URLS[1]: json.dumps(kev("CVE-2026-0001", "CVE-2026-0002")).encode(),
                   "https://services.nvd.nist.gov/": gzip.compress(json.dumps(self.NVD).encode())}
        with tempfile.TemporaryDirectory() as folder:
            path, asked = self.run_update(answers, folder)
            self.assertEqual(set(vulture.load_data(path)["products"]), {"acme:anvil", "acme:tongs"})
            self.assertEqual([p.name for p in Path(folder).iterdir()], ["data.json"])
            self.assertTrue(all(u.startswith("https://") for u in asked))

    def test_failure_keeps_the_old_data(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "data.json").write_text("old", encoding="utf-8")
            with self.assertRaises(vulture.VultureError):
                self.run_update({}, folder)
            self.assertEqual(Path(folder, "data.json").read_text(encoding="utf-8"), "old")


class CommandLine(unittest.TestCase):
    def command(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = vulture.main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def test_demo_works_offline(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(vulture.urllib.request, "urlopen", None):
            page, result = Path(folder, "r.html"), Path(folder, "r.json")
            code, out, _ = self.command("scan", SAMPLES / "demo-inventory.csv", "--data", SAMPLES / "demo-data.json",
                                        "--today", "2026-12-24", "--html", page, "--json", result)
            self.assertEqual(code, 0)
            found = json.loads(result.read_text(encoding="utf-8"))
            self.assertEqual({r["product"] for r in found["exposed"]}, {
                "Windows 10 Pro 22H2", "Windows Server 2022 Standard 21H2", "Google Chrome", "7-Zip 23.01 (x64)",
                "WinRAR 6.11 (64-bit)", "Mozilla Firefox ESR (x64 en-US)", "Adobe Acrobat (64-bit)",
                "Veeam Backup & Replication", "FortiOS"})
            self.assertEqual([r["product"] for r in found["to_check"]], ["Microsoft 365 Apps for enterprise - en-us"])
            self.assertEqual([(r["product"], r["version"]) for r in found["up_to_date"]], [("Google Chrome", "199.0.7000.10")])
            text = page.read_text(encoding="utf-8")
            self.assertNotIn("://", text)
            self.assertIn("default-src 'none'", text)

    def test_old_data_is_flagged(self):
        _, out, _ = self.command("scan", SAMPLES / "demo-inventory.csv", "--data", SAMPLES / "demo-data.json",
                                 "--today", "2027-02-01")
        self.assertIn("days old", out)

    def test_clear_errors(self):
        for args in (("scan", "missing.csv", "--data", SAMPLES / "demo-data.json"),
                     ("scan", SAMPLES / "demo-inventory.csv", "--data", "missing.json"),
                     ("scan", SAMPLES / "demo-inventory.csv", "--data", SAMPLES / "demo-data.json", "--json",
                      SAMPLES / "demo-data.json")):
            code, _, err = self.command(*args)
            self.assertEqual(code, 2)
            self.assertNotIn("Traceback", err)

    def test_names_are_escaped(self):
        content = data(record("CVE-2026-0001", match("acme:anvil:*", versionEndExcluding="9")))
        page = vulture.to_html(scan(content, ("<script>1</script>", "Acme", "Anvil", "1")))
        self.assertNotIn("<script>", page)

    def test_only_the_standard_library(self):
        source = (HERE.parent / "vulture.py").read_text(encoding="utf-8")
        used = set(re.findall(r"^(?:import|from) (\w+)", source, re.M))
        self.assertLessEqual(used, {"argparse", "collections", "csv", "datetime", "functools", "gzip", "html", "io", "json",
                                    "os", "pathlib", "re", "sys", "tempfile", "time", "urllib"})


if __name__ == "__main__":
    unittest.main()
