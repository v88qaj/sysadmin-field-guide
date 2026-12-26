# sysadmin-field-guide

My toolbox for IT administration: tools I build to monitor, clean up and secure infrastructure, each named after an animal that does the same job in nature. Next to them, the best work of others, organised by the question you need answered.

## My tools

| Tool | Question it answers | Runs on | Tests |
|---|---|---|---|
| [**Termite**](tools/termite/) | Which FortiGate policies are dead wood? Finds policies that never match, any-to-any rules and unused ones, offline from a backup. | Python 3.9+, nothing to install | [![Termite tests](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/termite.yml/badge.svg?branch=main)](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/termite.yml) |
| [**Vulture**](tools/vulture/) | Which of my software is exposed to vulnerabilities already used in attacks? Compares versions, Windows builds included, and says what to update first. The inventory never leaves your machine. | Python 3.9+ and PowerShell 5.1+, nothing to install | [![Vulture tests](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/vulture.yml/badge.svg?branch=main)](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/vulture.yml) |
| [**Bat**](tools/bat/) | Is it the network? Follows the path to each service (DNS, proxy, TCP, TLS, packet size) and says where it breaks and who can fix it, in seconds. | PowerShell 5.1 or 7, nothing to install | [![Bat tests](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/bat.yml/badge.svg?branch=main)](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/bat.yml) |
| [**Groundhog**](tools/groundhog/) | What is about to expire, and who has to renew it? One calendar for certificates, domains, app secrets, SAML, Apple tokens, subscriptions and your own contracts. | PowerShell 5.1 or 7 | [![Groundhog tests](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/groundhog.yml/badge.svg?branch=main)](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/groundhog.yml) |
| [**Hermit Crab**](tools/hermit-crab/) | What breaks if I disable this user? Finds what depends on an account in Entra ID: programs, ownership, roles, approvals, and signs that it must not be touched. | PowerShell 5.1 or 7, Microsoft Graph | [![Hermit Crab tests](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/hermit-crab.yml/badge.svg?branch=main)](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/hermit-crab.yml) |
| [**Barnacle**](tools/barnacle/) | Which exceptions did we forget? Finds who and what skips your security rules in Entra ID, whether anybody still uses it, and compares it with a register of reasons, owners and expiry dates. | PowerShell 5.1 or 7, Microsoft Graph | [![Barnacle tests](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/barnacle.yml/badge.svg?branch=main)](https://github.com/v88qaj/sysadmin-field-guide/actions/workflows/barnacle.yml) |
| [**emergency-access**](https://github.com/v88qaj/entra-identity-labs/tree/main/labs/emergency-access) | How do I create an Entra break-glass account properly? Changes the tenant: creates the account and excludes its group from every Conditional Access policy. Supports `-WhatIf`. | PowerShell 7.4+, Microsoft Graph | Lab tenant, 2026-12-11 |

[![Termite report on the demo configuration](tools/termite/docs/report.png)](tools/termite/)

The tools under `tools/` follow the same rules: one question, read-only unless stated otherwise, the fewest permissions possible, demo data to try them on, and automated tests. When something similar already exists, the aim is to do it better: faster, leaner and safer.

## Tools by others

Selected from their documentation and marked **Listed** until I have run them here.

Always read a tool's code and permissions before you run it, and start in a test environment.

### Identity: Microsoft Entra ID

| Question | Tool | Good to know | Status |
|---|---|---|---|
| Which Entra objects and assignments are risky? | [EntraFalcon](https://github.com/CompassSecurity/EntraFalcon) | PowerShell. Needs at least Global Reader. | Listed |
| Where is this Entra group used? | [Microsoft Cloud Group Analyzer](https://github.com/jasperbaes/Microsoft-Cloud-Group-Analyzer) | Needs Node.js and an app registration. | Listed |
| Which sign-ins slip past my Conditional Access policies? | [CAPSlock](https://github.com/rbnroot/CAPSlock) | Works offline on data collected with ROADrecon. | Listed |
| | [CA Optics](https://github.com/jsa2/caOptics) | Tests combinations of policy conditions to find gaps. | Listed |
| How do I notice when a Conditional Access policy drifts? | [Conditional Access Validator](https://github.com/jasperbaes/Conditional-Access-Validator) | Generates Maester tests from your current policies. | Listed |

### Security posture: Microsoft 365 and Azure

| Question | Tool | Good to know | Status |
|---|---|---|---|
| Is my tenant configured securely, and is it still so today? | [Maester](https://github.com/maester365/maester) | Built to run repeatedly, with read-only permissions. | Listed |
| Do I meet the CISA baselines? | [ScubaGear](https://github.com/cisagov/ScubaGear) | Published by CISA. Checks against the SCuBA baselines. | Listed |
| Can one tool review Microsoft 365, Entra ID and Azure? | [Monkey365](https://github.com/silverhack/monkey365) | PowerShell. | Listed |

### Networking

| Question | Where to look |
|---|---|
| Is it the network, or the service? | [Bat](tools/bat/). For the quality of the connection to Microsoft 365 (latency, front doors, Teams audio), the [Microsoft 365 connectivity test](https://connectivity.m365.cloud.microsoft) |
| Which FortiGate policies can I safely remove? | [Termite](tools/termite/), and the guide [Cleaning up FortiGate policies](guides/fortigate-policy-cleanup.md): what a backup can and cannot tell you, other analysers, and a removal sequence that can be undone |

## What gets in

1. **It answers a real admin question**, stated in one line.
2. **My own tools appear only after they pass their tests.** Nothing is announced in advance.
3. **Good alternatives are listed too**, even when I have my own tool for the same job.
4. **Side effects are stated.** An entry says so when a tool changes something.
5. **No tenant data** in examples, reports or screenshots.

Something wrong, outdated or missing? Open an issue.

## Disclaimer

Third-party tools belong to their authors and have their own licences. Product names are trademarks of their respective owners; this project is not affiliated with them. Everything here is provided as-is, under the [MIT License](LICENSE).
