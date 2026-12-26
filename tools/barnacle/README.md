# Barnacle

**Which exceptions did we forget?** Every security rule collects them: a user left out of MFA for a week, a role given for a migration, a trusted network that no longer exists. Barnacle finds the ones in Microsoft Entra ID, and keeps track of who answers for each.

![Barnacle report on the demo data](docs/report.png)

- **Knows whether an exception is still used.** It reads the sign-ins of the people left out of Conditional Access, and says how many got in with one factor only, or that nobody used it.
- **Follows a register that you keep.** A CSV file with reason, owner and expiry date. Barnacle reports what is not in it, what has expired, and what has changed since it was approved: a group with three new members is not the exception somebody signed.
- **Recognises what is normal.** Emergency accounts should be left out. "Block every country except ours" is a rule, not a rule with exceptions. The permissions Microsoft gives to its own applications are not yours to review.
- **Honest about its limits.** Empty and unreadable are different things. What it could not read, and what Microsoft Graph does not show, is always listed.
- **Only reads the tenant.** The one file it changes is your register, and only with `-UpdateRegister`.

## Try it

```powershell
.\Barnacle.ps1 -GraphFile samples\demo-graph.json -Register samples\register.csv -Today 2027-01-04 -Html C:\Scripts\barnacle\demo.html
```

## Use it

Works with Windows PowerShell 5.1 and PowerShell 7. It needs the module `Microsoft.Graph.Authentication`.

```powershell
# 1. Look
.\Barnacle.ps1 -Html C:\Scripts\barnacle\report.html

# 2. Write down what you found, then fill in reason, owner and expires
.\Barnacle.ps1 -Register C:\Scripts\barnacle\register.csv -UpdateRegister

# 3. From then on: what is new, expired or changed
.\Barnacle.ps1 -Register C:\Scripts\barnacle\register.csv -Html C:\Scripts\barnacle\report.html
```

| Option | Use |
|---|---|
| `-Register FILE` | Compare with the exceptions you know about |
| `-UpdateRegister` | Add the missing ones to the register. Your text stays; the previous file is kept as `.bak` |
| `-Days 14` | How many days of sign-ins to read, up to 30 |
| `-Html FILE`, `-Json FILE`, `-PassThru` | Save a report, or return an object |
| `-GroundhogList FILE` | Write the expiry dates as a list for [Groundhog](../groundhog/), which reminds you |
| `-SaveGraph FILE`, `-GraphFile FILE` | Read the tenant on one computer, analyse it on another |
| `-Today DATE` | See what will have expired on that day |

The exit code is 0 when the check completes and 2 when it cannot run.

## The register

| Column | Content |
|---|---|
| `id` | The identifier in the report. It stays the same when names change |
| `exception` | A description, for people |
| `reason`, `owner`, `expires` | Yours. All three are needed. Write dates as 2027-03-31 |
| `approved` | A mark of what the exception contained when it was added: members, policies, addresses, permissions. To approve it as it is now, empty the cell and run `-UpdateRegister` |

You can add columns of your own, a ticket number for example. An owner written as an address of your tenant is checked too: when the account is disabled or deleted, the exception needs a new owner.

## What it looks for

| Area | What |
|---|---|
| Conditional Access | Users, groups, roles, guests, applications, networks, platforms and devices left out of active policies. Names that no longer exist. Policies switched off or in report-only for 90 days |
| Admin roles | Roles that are always active instead of eligible, roles given to guests or disabled accounts, privileged roles that can be activated without MFA or for more than 8 hours |
| Authentication methods | Text messages and phone calls, groups left out of stronger methods |
| Partner organisations | Those whose MFA or devices you accept |
| Accounts | Weak passwords allowed, passwords that never expire where the others do, accounts at least 90 days old that nobody ever used |
| Applications | Consent for everybody and permissions without a user, when they reach data or administration. Secrets made to last more than two years |

An exclusion from a policy that asks for MFA, or that blocks, is **high risk** when it covers an administrator, 20 people or more, guests without another MFA policy, or sign-ins that needed one factor only. A network is high risk from 65,536 addresses, or when it is a country. The rest is in the code, in plain words.

## Permissions

If you are already connected with `Connect-MgGraph`, it uses that session. Otherwise it asks for these delegated permissions, all read-only: `User.Read.All`, `GroupMember.Read.All`, `Domain.Read.All`, `Policy.Read.All`, `RoleManagement.Read.Directory`, `Application.Read.All`, `DelegatedPermissionGrant.Read.All`, `AuditLog.Read.All`.

The role Security Reader is enough for the policies, PIM and the logs. What is missing is listed under "Could not be read"; the rest still works. Privileged roles and the use of exceptions come from beta interfaces of Microsoft Graph, which can change.

## Limits

- It looks at one exclusion at a time. Another policy may protect the same people; only for guests does Barnacle check.
- "Nobody used it" covers the days you asked for. Something that runs once a quarter does not appear.
- Who added an exception comes from the audit log, which Microsoft keeps for 30 days, or 7 without a P1 or P2 licence. For older ones Barnacle gives the last date on which the policy changed.
- Sign-ins are read for the first 200 people. The report says when there are more.
- Without PIM a permanent role is the only kind there is, so only guests and disabled accounts are reported.
- The per-user MFA state is not read: with Conditional Access, disabled is the normal state.
- Exchange, antivirus and firewall exceptions are not read. Every report reminds you where to look.

The report shows where your tenant is weak: share it with care.

## Similar tools

[CAPSlock](https://github.com/rbnroot/CAPSlock) and [CA Optics](https://github.com/jsa2/caOptics) look for gaps in the logic of Conditional Access, [Maester](https://github.com/maester365/maester) checks a tenant against tests, and [EntraFalcon](https://github.com/CompassSecurity/EntraFalcon) looks for risky objects. Barnacle asks something else: who answers for this exception, and until when.

## Tests

```powershell
Invoke-Pester tests
```

They need Pester 5 and run in Windows PowerShell 5.1 and PowerShell 7 at every change, against a simulated Microsoft Graph. A random check compares the people reported on 60 generated tenants with an independent definition.
