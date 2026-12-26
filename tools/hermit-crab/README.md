# Hermit Crab

**What breaks if I disable this user?** Someone leaves, or an account looks unused. Hermit Crab finds what depends on it in Microsoft Entra ID before you find out from the help desk.

![Hermit Crab report on the demo data](docs/report.png)

- **Stops you in time.** It recognises the last Global Administrator, emergency access accounts and the account that synchronises Active Directory.
- **Finds the hidden machines.** Printers that send mail, scripts that sign in with the password, automations and scheduled command lines show up in the sign-ins.
- **Counts owners properly.** A team whose other owner is a disabled account has no owner: Hermit Crab says so.
- **Honest about its limits.** It never says that an account is safe to disable. What it could not read, and what Microsoft Graph does not show, is always listed.
- **Only reads.** It disables nothing. With `-Successor` it writes the commands to hand over ownership, and leaves them to you.

## Try it

```powershell
.\HermitCrab.ps1 -FactFile samples\demo-facts.json -Html C:\Scripts\hermit-crab\demo.html
```

## Use it

Works with Windows PowerShell 5.1 and PowerShell 7. It needs the module `Microsoft.Graph.Authentication`.

```powershell
.\HermitCrab.ps1 megan@contoso.com

.\HermitCrab.ps1 megan@contoso.com -Successor alex@contoso.com -Html C:\Scripts\hermit-crab\megan.html
```

| Option | Use |
|---|---|
| `-Days 14` | How many days of sign-ins to read, up to 30 |
| `-Successor USER` | Add the commands that make this person an owner too |
| `-Html FILE`, `-Json FILE`, `-PassThru` | Save a report, or return objects |
| `-SaveFacts FILE`, `-FactFile FILE` | Read the tenant on one computer, analyse it on another |

The exit code is 0 when the check completes and 2 when it cannot run.

## What it looks for

| Section | What |
|---|---|
| Stop | Last active Global Administrator, emergency access account, Active Directory synchronisation account |
| What stops working | Sign-ins with a password from programs, old mail protocols, Power Automate and similar, command line tools used every day, accounts used only by programs |
| What remains without anyone in charge | Teams, groups and applications with no other active owner, admin roles nobody else holds, people without a manager, approvals of admin roles and access packages, access reviews |
| Good to know | User synchronised from Active Directory, groups that drop disabled users, Conditional Access policies that name the user, applications with lasting consent, admin roles, devices |

Sign-ins are summed up by application. The report does not contain the history of a person.

## Permissions

If you are already connected with `Connect-MgGraph`, it uses that session. Otherwise it asks for these delegated permissions, all read-only: `User.Read.All`, `GroupMember.Read.All`, `Application.Read.All`, `Device.Read.All`, `RoleManagement.Read.Directory`, `RoleEligibilitySchedule.Read.Directory`, `RoleManagementPolicy.Read.Directory`, `Policy.Read.All`, `DelegatedPermissionGrant.Read.All`, `AccessReview.Read.All`, `EntitlementManagement.Read.All`, `AuditLog.Read.All`.

What you do not grant is listed under "Could not be read"; the rest still works. The sign-ins made by programs and the roles given through groups come from beta interfaces of Microsoft Graph, which can change.

## Limits

- It does not see Power Automate flows, mailbox settings, Azure resources, or services and tasks on servers. Every report reminds you where to look.
- Something that runs once a quarter does not appear in two weeks of sign-ins.
- An application active around the clock can be a phone. Hermit Crab mentions it without drawing conclusions.
- The emergency account check looks at Conditional Access exclusions, at the name, and at Global Administrators without sign-ins. An account that shows none of these signs goes unnoticed.

The report describes a person and your tenant: share it with care, and follow your rules on employee data.

## Tests

```powershell
Invoke-Pester tests
```

They need Pester 5 and run in Windows PowerShell 5.1 and PowerShell 7 at every change, against a simulated Microsoft Graph. A random check compares the objects reported without an owner with an independent count on 300 generated tenants.

It was also run on a Microsoft 365 E5 trial tenant on 2026-12-26, with every request answered. That tenant had no Conditional Access policies, access reviews or access packages, so what they lead to is covered by the simulated answers only.
