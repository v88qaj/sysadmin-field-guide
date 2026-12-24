"""Tests for Termite. Run from the tool folder: python -m unittest discover tests"""
import contextlib
import io
import itertools
import json
import random
import re
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import termite  # noqa: E402

SAMPLES = HERE.parent / "samples"
TODAY = date(2026, 12, 24)

OBJECTS = """
config firewall address
    edit "all"
    next
    edit "a"
        set subnet 10.0.0.0 255.255.255.0
    next
    edit "a-low"
        set subnet 10.0.0.0 255.255.255.128
    next
    edit "a-high"
        set type iprange
        set start-ip 10.0.0.128
        set end-ip 10.0.0.255
    next
    edit "site1"
        set type fqdn
        set fqdn "x.example.com"
    next
    edit "site2"
        set type fqdn
        set fqdn "x.example.com"
    next
    edit "it"
        set type geography
        set country "IT"
    next
end
config firewall addrgrp
    edit "a-but-low"
        set member "a"
        set exclude enable
        set exclude-member "a-low"
    next
end
config firewall address6
    edit "all"
    next
    edit "doc6"
        set ip6 2001:db8::/32
    next
end
config firewall service custom
    edit "ALL"
        set protocol IP
    next
    edit "HTTPS"
        set tcp-portrange 443
    next
    edit "HTTPS-src"
        set tcp-portrange 443:1024-65535
    next
    edit "PING"
        set protocol ICMP
        set icmptype 8
        unset icmpcode
    next
end
config firewall schedule onetime
    edit "past"
        set start 08:00 2025/01/01
        set end 18:00 2025/01/31
    next
end
config firewall vip
    edit "web"
        set extip 203.0.113.9
        set mappedip "10.0.0.9"
    next
end
"""


def policy(pid, **sets):
    """One policy as FortiOS text. Keyword a__b becomes 'set a-b'."""
    values = {"srcintf": "in", "dstintf": "out", "srcaddr": "all", "dstaddr": "all",
              "service": "ALL", "schedule": "always", "action": "accept"}
    values.update({k.replace("__", "-"): v for k, v in sets.items()})
    lines = [f"    edit {pid}"]
    for key, value in values.items():
        if value is not None:
            names = value if isinstance(value, list) else [value]
            lines.append(f"        set {key} " + " ".join(f'"{n}"' for n in names))
    return "\n".join(lines + ["    next"])


def config(*policies, objects=OBJECTS, header=""):
    return header + objects + "config firewall policy\n" + "\n".join(policies) + "\nend\n"


def run(*policies, **options):
    header = options.pop("header", "")
    return termite.analyse(config(*policies, header=header), today=TODAY, **options)


def found(report, *kinds):
    return {(f.policy.id, f.kind): [p.id for p in f.by] for f in report.findings
            if not kinds or f.kind in kinds}


def cover(report):
    return found(report, "conflict", "redundant")


class Parser(unittest.TestCase):
    def test_quotes_escapes_and_multiline_values(self):
        root = termite.parse_config('config a\nedit "x y"\nset c "say \\"hi\\"\nend\nnext" two\nnext\nend\n')
        self.assertEqual(root.table("a")["x y"].list("c"), ['say "hi"\nend\nnext', "two"])

    def test_nested_blocks(self):
        root = termite.parse_config("config a\nedit 1\nconfig b\nedit 2\nset k v\nnext\nend\nset z 1\nnext\nend\n")
        entry = root.table("a")["1"]
        self.assertEqual((entry.table("b")["2"].get("k"), entry.get("z")), ("v", "1"))

    def test_windows_line_endings(self):
        text = config(policy(1), policy(2)).replace("\n", "\r\n")
        self.assertIn(("2", "redundant"), found(termite.analyse(text, today=TODAY)))

    def test_bad_files_are_refused(self):
        whole = config(policy(1))
        for text in ("", "#FGBK|4|FGT60F|binary", whole[:-6], whole[:-6] + '\nset x "open', "end\n" + whole):
            with self.subTest(text=text[-20:]), self.assertRaises(termite.TermiteError):
                termite.analyse(text)


class Coverage(unittest.TestCase):
    def test_single_policy_same_action(self):
        self.assertEqual(cover(run(policy(1, srcaddr="a"), policy(2, srcaddr="a-low"))), {("2", "redundant"): ["1"]})

    def test_single_policy_other_action(self):
        self.assertEqual(cover(run(policy(1, srcaddr="a"), policy(2, srcaddr="a-low", action=None))),
                         {("2", "conflict"): ["1"]})

    def test_file_order_counts_not_the_id(self):
        self.assertEqual(cover(run(policy(9, srcaddr="a"), policy(2, srcaddr="a-low"))), {("2", "redundant"): ["9"]})

    def test_several_policies_together(self):
        report = run(policy(1, srcaddr="a-low"), policy(2, dstaddr="a"), policy(3, srcaddr="a-high"),
                     policy(4, srcaddr="a"))
        self.assertEqual(cover(report), {("4", "redundant"): ["1", "3"]})

    def test_mixed_actions_are_a_conflict(self):
        report = run(policy(1, srcaddr="a-low", action=None), policy(2, srcaddr="a-high"), policy(3, srcaddr="a"))
        self.assertEqual(cover(report), {("3", "conflict"): ["1", "2"]})

    def test_partial_cover_is_not_reported(self):
        self.assertEqual(cover(run(policy(1, srcaddr="a-low"), policy(2, srcaddr="a"))), {})

    def test_disabled_policy_covers_nothing(self):
        self.assertEqual(cover(run(policy(1, status="disable"), policy(2))), {})

    def test_conditions_that_prevent_cover(self):
        for extra in ({"schedule": "past"}, {"schedule": "office"}, {"groups": "staff"}, {"tos__mask": "0xff"},
                      {"service": "HTTPS-src"}, {"srcaddr__negate": "enable"}, {"nat64": "enable"},
                      {"policy__expiry": "enable", "policy__expiry-date": "2030-01-01 00:00:00"}):
            with self.subTest(extra=extra):
                self.assertEqual(cover(run(policy(1, **extra), policy(2, service="HTTPS"))), {})

    def test_same_extra_conditions_do_cover(self):
        same = {"groups": "staff", "schedule": "office", "tos__mask": "0xff"}
        self.assertIn(("2", "redundant"), cover(run(policy(1, **same), policy(2, service="HTTPS", **same))))

    def test_any_interface(self):
        self.assertIn(("2", "redundant"), cover(run(policy(1, srcintf="any"), policy(2))))
        self.assertEqual(cover(run(policy(1), policy(2, srcintf="any"))), {})

    def test_negate(self):
        first = policy(1, srcaddr="a-low", srcaddr__negate="enable")
        self.assertIn(("2", "redundant"), cover(run(first, policy(2, srcaddr="a-high"))))
        self.assertEqual(cover(run(first, policy(2, srcaddr="a"))), {})

    def test_group_exclusion(self):
        self.assertIn(("2", "redundant"), cover(run(policy(1, srcaddr="a-but-low"), policy(2, srcaddr="a-high"))))
        self.assertEqual(cover(run(policy(1, srcaddr="a-but-low"), policy(2, srcaddr="a"))), {})

    def test_unknown_addresses(self):
        self.assertIn(("2", "redundant"), cover(run(policy(1), policy(2, dstaddr="site1"))))
        self.assertIn(("2", "redundant"), cover(run(policy(1, dstaddr="site1"), policy(2, dstaddr="site2"))))
        self.assertEqual(cover(run(policy(1, dstaddr="site1"), policy(2, dstaddr="a"))), {})
        self.assertEqual(cover(run(policy(1, srcaddr="a"), policy(2, srcaddr="it"))), {})

    def test_ipv6_part_is_not_forgotten(self):
        both = {"srcaddr6": "all", "dstaddr6": "all"}
        self.assertEqual(cover(run(policy(1), policy(2, srcaddr="a", **both))), {})
        self.assertIn(("3", "redundant"), cover(run(policy(1), policy(2, srcaddr=None, dstaddr=None, **both),
                                                    policy(3, srcaddr="a", srcaddr6="doc6", dstaddr6="all"))))

    def test_internet_service(self):
        isdb = {"dstaddr": None, "service": None, "internet__service": "enable"}
        one, two = dict(isdb, **{"internet__service__name": "A"}), dict(isdb, **{"internet__service__name": "B"})
        self.assertIn(("2", "redundant"), cover(run(policy(1), policy(2, **one))))
        self.assertIn(("2", "redundant"), cover(run(policy(1, **one), policy(2, **one))))
        self.assertEqual(cover(run(policy(1, **one), policy(2, **two))), {})

    def test_vip_traffic(self):
        vip = policy(2, dstaddr="web")
        self.assertEqual(cover(run(policy(1), vip)), {})
        self.assertEqual(cover(run(policy(1, action=None), vip)), {})
        self.assertIn(("2", "conflict"), cover(run(policy(1, action=None, match__vip="enable"), vip)))
        self.assertEqual(cover(run(policy(1, action=None, dstaddr="a", match__vip="enable"), vip)), {})

    def test_match_vip_default_changed_in_7_2_4(self):
        rules = policy(1, action=None), policy(2, dstaddr="web")
        self.assertEqual(cover(run(*rules, header="#config-version=FGT60F-7.2.3-FW-build1:x\n")), {})
        new = "#config-version=FGT60F-7.2.4-FW-build1:x\n"
        self.assertIn(("2", "conflict"), cover(run(*rules, header=new)))
        off = policy(1, action=None, match__vip="disable"), rules[1]
        self.assertEqual(cover(run(*off, header=new)), {})
        # A deny that no virtual IP concerns is compared as usual.
        block = policy(1, dstaddr="a"), policy(2, dstaddr="a-high", action=None)
        self.assertIn(("2", "conflict"), cover(run(*block, header=new)))
        self.assertEqual(cover(run(policy(1, dstaddr="a"), policy(2, dstaddr="a-low", action=None), header=new)), {})
        # A closing deny that also stops VIP traffic is still useful after an accept for everything else.
        self.assertEqual(cover(run(policy(1), policy(2, action=None), header=new)), {})

    def test_profiles_that_never_run(self):
        report = run(policy(1), policy(2, srcaddr="a", ips__sensor="strict"))
        finding = next(f for f in report.findings if f.kind == "redundant")
        self.assertEqual((finding.severity, finding.safe_to_disable), ("medium", False))
        self.assertIn("ips-sensor", finding.why)

    def test_group_loop_is_an_error(self):
        loop = OBJECTS + 'config firewall addrgrp\nedit "g"\nset member "h"\nnext\nedit "h"\nset member "g"\nnext\nend\n'
        with self.assertRaises(termite.TermiteError):
            termite.analyse(config(policy(1, srcaddr="g"), objects=loop))


class AgainstSimulation(unittest.TestCase):
    """Compare Termite with a separate, packet-by-packet simulation of first match."""

    INTERFACES, HOSTS, PORTS = ("p1", "p2"), range(6), range(1, 5)

    def random_rules(self, rng):
        rules = []
        for _ in range(rng.randint(4, 14)):
            def pick(values, wide):
                return set(values) if rng.random() < wide else set(rng.sample(list(values), rng.randint(1, 2)))
            rules.append({"in": pick(self.INTERFACES, .4), "src": pick(self.HOSTS, .4), "dst": pick(self.HOSTS, .4),
                          "port": pick(self.PORTS, .5), "accept": rng.random() < .6, "on": rng.random() < .9})
        return rules

    def to_config(self, rules):
        out = ["config firewall address"]
        out += [f'edit "h{h}"\nset subnet 10.0.0.{h} 255.255.255.255\nnext' for h in self.HOSTS]
        out += ["end", "config firewall service custom"]
        out += [f'edit "t{p}"\nset tcp-portrange {p}\nnext' for p in self.PORTS]
        out += ["end", "config firewall policy"]
        for i, r in enumerate(rules):
            out.append(policy(i, srcintf=sorted(r["in"]), srcaddr=[f"h{h}" for h in r["src"]],
                              dstaddr=[f"h{h}" for h in r["dst"]], service=[f"t{p}" for p in r["port"]],
                              action="accept" if r["accept"] else None, status="enable" if r["on"] else "disable"))
        return "\n".join(out + ["end", ""])

    def first_match(self, rules):
        result = {}
        for packet in itertools.product(self.INTERFACES, self.HOSTS, self.HOSTS, self.PORTS):
            result[packet] = next((i for i, r in enumerate(rules) if r["on"] and packet[0] in r["in"]
                                   and packet[1] in r["src"] and packet[2] in r["dst"] and packet[3] in r["port"]), None)
        return result

    def test_random_rule_bases(self):
        rng, dead_total, joint = random.Random(2026), 0, 0
        for round_number in range(600):
            rules = self.random_rules(rng)
            matches = self.first_match(rules)
            alive = set(matches.values())
            dead = {str(i) for i, r in enumerate(rules) if r["on"] and i not in alive}
            report = termite.analyse(self.to_config(rules), today=TODAY)
            covers = cover(report)
            self.assertEqual({pid for pid, _ in covers}, dead, f"round {round_number}")
            dead_total += len(dead)
            joint += sum(len(by) > 1 for by in covers.values())
            # Applying the suggested commands must not change the fate of any packet.
            for f in report.findings:
                if f.safe_to_disable:
                    rules[int(f.policy.id)]["on"] = False
            after = self.first_match(rules)
            fate = lambda i: i is not None and rules[i]["accept"]  # noqa: E731
            self.assertEqual({k: fate(v) for k, v in matches.items()}, {k: fate(v) for k, v in after.items()})
        self.assertGreater(dead_total, 100)
        self.assertGreater(joint, 20)


class Index(unittest.TestCase):
    """The index only saves time: it must never hide a policy that shares traffic."""

    def test_nothing_is_left_out(self):
        rng = random.Random(7)
        places = ["all", "a", "a-low", "a-high", "a-but-low", "site1", "site2", "it", "web"]
        services = ["ALL", "HTTPS", "HTTPS-src", "PING"]
        for _ in range(60):
            rules = [policy(i, srcintf=rng.choice(["in", "dmz", "any"]), srcaddr=rng.choice(places[:-1]),
                            dstaddr=rng.choice(places), service=rng.choice(services),
                            action=rng.choice(["accept", None]), match__vip=rng.choice(["enable", None]),
                            srcaddr__negate=rng.choice(["enable", None, None]),
                            **({"srcaddr6": "all", "dstaddr6": "doc6"} if rng.random() < .3 else {}))
                     for i in range(12)]
            policies = run(*rules).policies
            index = termite._Index(policies)
            for i, later in enumerate(policies):
                near = index.before(i)
                for other in policies[:i]:
                    if any(termite.subtract(a, b) is not None for a in later.boxes for b in other.boxes):
                        self.assertIn(other, near)


class Safety(unittest.TestCase):
    def test_no_network_and_no_other_programs(self):
        source = (HERE.parent / "termite.py").read_text(encoding="utf-8")
        used = set(re.findall(r"^(?:import|from) (\w+)", source, re.M))
        self.assertEqual(used, {"argparse", "bisect", "collections", "csv", "datetime", "functools", "html", "io",
                                "ipaddress", "json", "pathlib", "re", "sys"})


class OtherFindings(unittest.TestCase):
    INTERFACES = 'config system interface\nedit "wan"\nset role wan\nnext\nedit "in"\nnext\nend\n'

    def severity(self, **sets):
        text = self.INTERFACES + config(policy(1, **sets))
        return [f.severity for f in termite.analyse(text, today=TODAY).findings if f.kind == "any-any"]

    def test_any_any_severity(self):
        self.assertEqual(self.severity(), ["high"])
        self.assertEqual(self.severity(srcintf="wan"), ["critical"])
        self.assertEqual(self.severity(srcintf="any"), ["critical"])
        self.assertEqual(self.severity(dstintf="wan"), ["medium"])
        self.assertEqual(self.severity(srcintf="wan", groups="staff"), ["medium"])
        for narrower in ({"service": "HTTPS"}, {"srcaddr": "a"}, {"action": None}, {"dstaddr": "site1"}):
            self.assertEqual(self.severity(**narrower), [])

    def test_sdwan_zone_counts_as_internet(self):
        zone = 'config system sdwan\nconfig members\nedit 1\nset interface "wan"\nnext\nend\nend\n'
        text = self.INTERFACES + zone + config(policy(1, srcintf="virtual-wan-link"))
        self.assertEqual(termite.analyse(text, today=TODAY).findings[0].severity, "critical")

    def test_expired(self):
        report = run(policy(1, schedule="past"), policy(2, policy__expiry="enable",
                                                        **{"policy__expiry__date": "2026-01-31 00:00:00"}))
        self.assertEqual(set(found(report, "expired")), {("1", "expired"), ("2", "expired")})

    def test_bypassed_block(self):
        report = run(policy(1, service="HTTPS"), policy(2, dstaddr="a", action=None))
        self.assertEqual(found(report, "bypassed"), {("2", "bypassed"): ["1"]})

    def test_an_earlier_block_is_not_a_bypass(self):
        report = run(policy(1, service="HTTPS", action=None), policy(2, dstaddr="a", action=None))
        self.assertEqual(found(report, "bypassed"), {})

    def test_exceptions_and_closing_deny_are_not_bypasses(self):
        exception = run(policy(1, dstaddr="a-low", service="HTTPS"), policy(2, dstaddr="a", action=None))
        closing = run(policy(1, service="HTTPS"), policy(2, action=None))
        self.assertEqual((found(exception, "bypassed"), found(closing, "bypassed")), ({}, {}))


class Counters(unittest.TestCase):
    RULES = policy(1, srcaddr="a"), policy(2, srcaddr="site1"), policy(3, srcaddr="it")

    def kinds(self, text, **options):
        return found(run(*self.RULES, hits=termite.load_hits(text), **options), "no-hits", "stale")

    def test_csv(self):
        result = self.kinds("Policy ID;Hit Count;Last Used\n1;1,204;2026-12-20\n2;0;\n3;9;2026-01-02 10:00:00\n")
        self.assertEqual(set(result), {("2", "no-hits"), ("3", "stale")})

    def test_rest_json(self):
        data = {"vdom": "root", "results": [
            {"policyid": 1, "hit_count": 5, "last_used": 1798000000}, {"policyid": 2, "hit_count": 0},
            {"policyid": 3, "hit_count": 9, "last_used": 1767350000}]}
        self.assertEqual(set(self.kinds(json.dumps(data))), {("2", "no-hits"), ("3", "stale")})

    def test_diagnose_output(self):
        text = ("FGT # diagnose firewall iprope show 100004 1\nidx=1 pkts/bytes=15/12 flag=0x0 hit count:412 (4 0)\n"
                " first:2026-10-11 09:02:17 last:2026-12-11 16:41:03\n"
                "FGT # diagnose firewall iprope show 100004 2\nidx=2 pkts/bytes=0/0 flag=0x0 hit count:0 (0 0)\n")
        report = run(*self.RULES, hits=termite.load_hits(text))
        self.assertEqual(set(found(report, "no-hits", "stale")), {("2", "no-hits")})
        self.assertTrue(any("no hit counter supplied for policies 3" in n for n in report.notes))

    def test_short_observation_is_flagged(self):
        report = run(*self.RULES, hits=termite.load_hits("policyid,hit_count\n1,0\n"), hits_since=date(2026, 12, 1))
        self.assertIn("short", report.findings[-1].advice)

    def test_hits_on_a_covered_policy_need_a_check(self):
        report = run(policy(1), policy(2, srcaddr="a"), hits=termite.load_hits("policyid,hit_count\n1,9\n2,7\n"))
        finding = next(f for f in report.findings if f.kind == "redundant")
        self.assertFalse(finding.safe_to_disable)
        self.assertEqual(termite.disable_commands(report), "")

    def test_bad_counters_are_refused(self):
        for text in ("", "name,hits\nx,1\n", "policyid,hit_count\n1,many\n", '{"results": [{"policyid": 1}]}',
                     "{broken", "policyid,hit_count,last_used\n1,2,yesterday\n"):
            with self.subTest(text=text), self.assertRaises(termite.TermiteError):
                termite.load_hits(text)


class Vdoms(unittest.TestCase):
    TEXT = ("config vdom\nedit root\nnext\nedit dmz\nnext\nend\nconfig global\nconfig system global\n"
            'set hostname "fw"\nend\nend\n'
            "config vdom\nedit root\n" + config(policy(1), policy(2, srcaddr="a")) + "end\n"
            "config vdom\nedit dmz\n" + config(policy(1, srcaddr="a"), policy(2)) + "end\n")

    def test_each_vdom_has_its_own_rules(self):
        report = termite.analyse(self.TEXT, today=TODAY)
        self.assertEqual((report.hostname, report.vdoms), ("fw", ["root", "dmz"]))
        self.assertEqual([(f.policy.vdom, f.policy.id) for f in report.findings if f.kind == "redundant"], [("root", "2")])
        self.assertEqual(termite.disable_commands(report), 'config vdom\nedit "root"\nconfig firewall policy\n'
                         "    edit 2\n        set status disable\n    next\nend\nend")

    def test_counters_must_name_the_vdom(self):
        with self.assertRaises(termite.TermiteError):
            termite.analyse(self.TEXT, termite.load_hits("policyid,hit_count\n1,0\n"))
        report = termite.analyse(self.TEXT, termite.load_hits("vdom,policyid,hit_count\nroot,1,0\ndmz,1,5\n"))
        self.assertEqual([f.policy.vdom for f in report.findings if f.kind == "no-hits"], ["root"])

    def test_policy_based_mode_is_skipped(self):
        report = termite.analyse("config system settings\nset ngfw-mode policy-based\nend\n" + config(policy(1)))
        self.assertEqual((report.policies, len(report.notes)), ([], 1))


class Demo(unittest.TestCase):
    EXPECTED = {("31", "any-any"), ("30", "any-any"), ("14", "conflict"), ("11", "redundant"), ("22", "redundant"),
                ("24", "bypassed"), ("41", "no-hits"), ("31", "stale"), ("50", "expired"), ("51", "disabled")}

    def command(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = termite.main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as folder:
            page, data = Path(folder, "r.html"), Path(folder, "r.json")
            code, out, _ = self.command(SAMPLES / "demo-fortigate.conf", "--hits", SAMPLES / "demo-hits.csv",
                                        "--hits-since", "2026-01-15", "--today", "2026-12-24",
                                        "--html", page, "--json", data)
            self.assertEqual(code, 0)
            result = json.loads(data.read_text(encoding="utf-8"))
            self.assertEqual({(f["id"], f["kind"]) for f in result["findings"]}, self.EXPECTED)
            text = page.read_text(encoding="utf-8")
            for output in (out, text, data.read_text(encoding="utf-8")):
                self.assertNotIn("FAKE-SECRET", output)
            self.assertNotIn("://", text)           # self-contained: nothing is loaded from outside
            self.assertIn("default-src 'none'", text)

    def test_never_overwrites_its_input(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder, "fw.conf")
            source.write_text(config(policy(1)), encoding="utf-8")
            code, _, err = self.command(source, "--html", source)
            self.assertEqual((code, source.read_text(encoding="utf-8")), (2, config(policy(1))))
            self.assertIn("same path", err)

    def test_missing_file_is_a_clear_error(self):
        code, _, err = self.command("does-not-exist.conf")
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

    def test_names_are_escaped_in_the_report(self):
        page = termite.to_html(run(policy(1, name="<script>alert(1)</script>")))
        self.assertNotIn("<script>", page)


if __name__ == "__main__":
    unittest.main()
