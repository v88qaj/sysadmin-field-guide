# Cleaning up FortiGate policies

**The question:** which firewall policies can I safely remove?

A config backup answers only half of it. The other half is in the hit counters, which are not in the backup.

## What each source can tell you

| Finding | Config backup | Hit counters |
|---|---|---|
| Any-to-any accept policies | Yes | No |
| Policy fully covered by one earlier policy | Yes | A zero counter supports it |
| Policy covered only by several earlier policies *together* | Yes, but not every analyser checks it | A zero counter supports it |
| Disabled policies, unused objects | Yes | No |
| Policy that no longer matches any traffic | **No** | Yes, within the period observed |

If a tool reports "unused policies" from a config file alone, check what it means. It can find policies that *cannot* match, not policies that *do not*.

## Reading the counters

On the FortiGate, per policy:

```
diagnose firewall iprope show 100004 <policy-id>
```

`100004` is the table of forward policies. The GUI shows the same data in the Hit Count, First Used and Last Used columns.

Zero hits does not mean "safe to delete". Rule these out first:

- the counters were reset recently, or the observation period is short;
- the policy serves something rare: disaster recovery, year-end jobs, a supplier's yearly maintenance;
- an earlier policy is catching the traffic by mistake, and *that* is the one to fix.

## Offline analysers

**[Termite](../tools/termite/)** is the one in this repository. It covers everything in the table above except unused objects, and it checks policies covered by several earlier ones together.

The others are **Listed**: chosen from their documentation in December 2026, not run here yet.

| Tool | Why look at it | Licence |
|---|---|---|
| [fgaudit](https://github.com/MoserMartinChristian/fgaudit) | Shadowed and redundant policies per VDOM, unused objects. Compares two backups to show the risk of a change. | MIT |
| [FortiGate UTM Security Analyzer](https://github.com/jdthevance/fortigate-utm-analyzer) | The widest scope: policies plus UTM, VPN and system settings. Check whether its [policy analysis engine](https://github.com/jdthevance/fortigate-utm-analyzer/pull/2), which imports hit counts, has been merged. | Check the repo |
| [FortiGate_Analyzer_Static](https://github.com/surs51/FortiGate_Analyzer_Static) | Accepts hit counters. States that it checks shadowing by a single earlier policy only. | Check the repo |
| [fortiposture](https://github.com/cloud-cyber-guard/fortiposture) | Self-contained HTML report, VDOM-aware. | AGPL-3.0 |
| [FortiCheck](https://github.com/cumakurt/forticheck) | Models the network as a graph to look for attack paths. | GPL-3.0 |
| [fwaudit](https://github.com/DanaIsmail19/fwaudit) | Reads iptables as well as FortiGate. | MIT |

A config backup contains secrets and your network layout. Run analysers on a machine you trust, and never upload a real backup to a website.

## A removal sequence that can be undone

1. Take a backup.
2. List the candidates from the analyser and cross-check each one with its hit counter.
3. Ask the owner of the service. The policy comment or change ticket should name one.
4. **Disable** the policy; do not delete it. Note the date and the reason in its comment.
5. Wait through at least one full business cycle, month-end included.
6. Delete it, and then remove the objects that nothing else uses.
