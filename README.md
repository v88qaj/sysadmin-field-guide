# sysadmin-field-guide

A field guide to tools for IT administrators, organised by the question you need answered. It covers my own scripts and the best work of others, and says plainly what has been tested and what has not.

## How to read an entry

| Status | Meaning |
|---|---|
| **Tested** | Run in a lab tenant or on lab machines. The date is given. |
| **Listed** | Selected from its documentation. Not run here yet, so treat it as a lead and not as an endorsement. |

Always read a tool's code and permissions before you run it, and start in a test environment.

## Identity: Microsoft Entra ID

| Question | Tool | Good to know | Status |
|---|---|---|---|
| How do I create a break-glass account properly? | [emergency-access](https://github.com/v88qaj/entra-identity-labs/tree/main/labs/emergency-access) (mine) | Changes the tenant: creates the account and excludes its group from every Conditional Access policy. Supports `-WhatIf`. | **Tested** 2026-12-11 |
| Which Entra objects and assignments are risky? | [EntraFalcon](https://github.com/CompassSecurity/EntraFalcon) | PowerShell. Needs at least Global Reader. | Listed |
| Where is this Entra group used? | [Microsoft Cloud Group Analyzer](https://github.com/jasperbaes/Microsoft-Cloud-Group-Analyzer) | Needs Node.js and an app registration. | Listed |
| Which sign-ins slip past my Conditional Access policies? | [CAPSlock](https://github.com/rbnroot/CAPSlock) | Works offline on data collected with ROADrecon. | Listed |
| | [CA Optics](https://github.com/jsa2/caOptics) | Tests combinations of policy conditions to find gaps. | Listed |
| How do I notice when a Conditional Access policy drifts? | [Conditional Access Validator](https://github.com/jasperbaes/Conditional-Access-Validator) | Generates Maester tests from your current policies. | Listed |

## Security posture: Microsoft 365 and Azure

| Question | Tool | Good to know | Status |
|---|---|---|---|
| Is my tenant configured securely, and is it still so today? | [Maester](https://github.com/maester365/maester) | Built to run repeatedly, with read-only permissions. | Listed |
| Do I meet the CISA baselines? | [ScubaGear](https://github.com/cisagov/ScubaGear) | Published by CISA. Checks against the SCuBA baselines. | Listed |
| Can one tool review Microsoft 365, Entra ID and Azure? | [Monkey365](https://github.com/silverhack/monkey365) | PowerShell. | Listed |

## Networking

| Question | Guide |
|---|---|
| Which FortiGate policies can I safely remove? | [Cleaning up FortiGate policies](guides/fortigate-policy-cleanup.md): what a config backup can and cannot tell you, and which offline analysers to try |

## What gets in

1. **It answers a real admin question**, stated in one line.
2. **No reinvention.** If a good tool already exists, it is listed here instead of being rewritten.
3. **My own tools appear only after they pass their tests.** Nothing is announced in advance.
4. **Side effects are stated.** An entry says so when a tool changes something.
5. **No tenant data** in examples, reports or screenshots.

Something wrong, outdated or missing? Open an issue.

## Disclaimer

Third-party tools belong to their authors and have their own licences. Product names are trademarks of their respective owners; this project is not affiliated with them. Everything here is provided as-is, under the [MIT License](LICENSE).
