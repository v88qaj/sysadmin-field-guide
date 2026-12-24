# Termite

**Which FortiGate policies are dead wood?** Termite reads a configuration backup offline and lists the policies that can never match, those open from any to any, and, if you give it the hit counters, those that no traffic uses.

![Termite report on the demo configuration](docs/report.png)

- **Read-only.** It never connects to a firewall. It works on a file and writes a report.
- **Thorough.** It finds policies covered by several earlier ones *together*, not only by a single one.
- **Fast.** 5,000 policies in 0.5 to 2.5 seconds, depending on how much they overlap.
- **Safe to run.** One file, Python 3.9 or later, no third-party packages, no network access. The report loads nothing from outside.
- **Permissions needed:** none, apart from reading the backup.

## Try it on the demo data

```
python termite.py samples/demo-fortigate.conf --hits samples/demo-hits.csv --hits-since 2026-01-15 --html report.html
```

Then open `report.html`. On Windows, use `py` if `python` is not found.

## Use it on your firewall

1. Download a backup from the FortiGate, **without** password encryption.
2. Run `python termite.py my-firewall.conf --html report.html`.
3. To find unused policies too, add the hit counters with `--hits`.

| Option | Purpose |
|---|---|
| `--hits FILE` | Hit counters, in one of the formats below |
| `--hits-since DATE` | Day the counters started (`YYYY-MM-DD`). Under 90 days, the report warns that the period is short |
| `--stale-days N` | Report policies unused for more than N days (default 180) |
| `--html FILE`, `--json FILE` | Where to write the reports |

The exit code is 0 when the analysis completes, whatever it finds, and 2 when a file cannot be used.

### Hit counter formats

A backup does not contain the counters, so they come separately:

- **REST API:** the JSON returned by `GET /api/v2/monitor/firewall/policy?vdom=<name>`. Send the API token in a header, not in the URL.
- **CLI:** the saved output of `diagnose firewall iprope show 100004 <policy-id>`, one or more policies.
- **CSV:** columns `policyid` and `hit_count`, plus `last_used` and `vdom` if you have them.

With several VDOMs, the counters must say which VDOM they belong to.

## What it reports

| Finding | Severity | Meaning |
|---|---|---|
| Never matches, and the action differs | High | A block that never blocks, or an accept that never accepts |
| Any to any | Critical to medium | Critical if the source interface is `any` or has the WAN role; medium if traffic only goes out to the internet, or users must authenticate |
| Block partly bypassed | Medium | A targeted deny sits below a broader accept that lets part of the traffic through |
| Never matches, same action | Medium or low | Redundant. Medium if its security profiles are lost as a result |
| No hits, not used recently | Low | Needs `--hits` |
| Expired, disabled | Low, info | One-time schedule or policy expiry in the past; policy switched off |

A policy counts as covered also when **several earlier policies together** take all its traffic, not only when a single one does.

For redundant and expired policies, the report includes the commands to *disable* them. Termite does not run them. It leaves out any policy whose counter shows hits, or whose security profiles would be lost.

## How far to trust it

- If Termite cannot be sure, it stays silent. FQDN, geography, dynamic and Internet Service objects have no fixed addresses in a backup, so some overlaps are missed.
- It takes into account schedules, users and groups, negated fields, group exclusions, IPv6, virtual IPs and `match-vip`, including its new default for deny policies from FortiOS 7.2.4.
- It does not examine routing, central NAT, local-in policies or the contents of security profiles.
- VDOMs in policy-based NGFW mode, and the consolidated policies of FortiOS 6.2, are not supported. The report says so when it finds them.

The report contains no passwords or keys, but it does describe your network. The backup contains both: keep it on a machine you trust.

## Tests

```
python -m unittest discover tests
```

One test generates 600 random rule bases and compares Termite with a separate simulation that follows every possible packet. The two must agree on which policies never match, and applying the suggested commands must not change what happens to any packet. The tests run on Windows and Linux at every change.
