# Groundhog

**What is about to expire, and who has to renew it?** Groundhog puts every expiry date in one calendar: certificates on web and mail servers, domain registrations, Microsoft 365, and the contracts you track by hand.

![Groundhog report on the demo data](docs/report.png)

- **One place.** App secrets, SAML certificates, Apple tokens, trials and domains expire in different portals. Groundhog reads them all, and exports them to Outlook.
- **Less noise.** A secret already replaced by a newer one is set aside, and so are credentials that Azure renews by itself. Certificates that renew automatically show up only when the renewal is late.
- **Knows what is still in use.** It can read when each app credential was last used, and warns when a program still uses the old secret although a new one exists.
- **Says what it could not read.** A missing permission or a server that does not answer is listed under "Not checked", never left out in silence.
- **Safe to run.** It changes nothing and asks Microsoft Graph for read-only permissions.

## Try it

```powershell
.\Groundhog.ps1 -GraphFile samples\demo-graph.json -List samples\list.csv -Today 2027-01-04 -Html C:\Scripts\groundhog\demo.html
```

## Use it

Works with Windows PowerShell 5.1 and PowerShell 7. Combine the sources you need:

```powershell
.\Groundhog.ps1 -Site www.contoso.com, mail.contoso.com:25 -Domain contoso.com

.\Groundhog.ps1 -Microsoft365 -LastUse -List C:\Scripts\groundhog\list.csv -Html C:\Scripts\groundhog\report.html -Calendar C:\Scripts\groundhog\expiry.ics
```

| Option | What it reads |
|---|---|
| `-Site` | The certificate of web servers and of anything that speaks TLS. On ports 25 and 587 it uses STARTTLS |
| `-Domain` | The registration of a domain, from its registry: RDAP, or whois where RDAP is missing, as for `.it` |
| `-LocalCertificates` | The certificates in the computer store of this Windows machine |
| `-Microsoft365` | App secrets and certificates, SAML certificates, subscriptions and trials, Apple certificates and tokens in Intune, time-limited admin roles, federated domains, registration of your verified domains |
| `-LastUse` | With `-Microsoft365`: when each app credential was last used |
| `-List FILE` | Your own CSV: contracts, warranties, licences, and sites and domains with an owner. See [samples/list.csv](samples/list.csv) |

| Option | Use |
|---|---|
| `-Html`, `-Calendar`, `-Json` | Save a report, an `.ics` file for Outlook, or data for other programs |
| `-Days 365` | How far ahead to look |
| `-Today 2027-08-01` | See the situation on another day, for example before a long leave |
| `-SaveGraph FILE`, `-GraphFile FILE` | Read Microsoft 365 on one computer, analyse it on another |
| `-PassThru` | Return an object |

The calendar holds two entries for each item: the day to start and the day it expires. Entries keep the same identifier at every run, so a calendar program can update them instead of adding copies.

The exit code is 0 when the check completes and 2 when it cannot run.

### Your list

```csv
Type,Name,Date,Owner,NoticeDays
date,FortiGate support contract,2027-01-31,Network team,60
site,www.contoso.com,,Web team,
domain,contoso.com,,IT,60
```

`NoticeDays` says how early you want to know. Commas and semicolons both work, so you can edit the file in Excel.

### Microsoft 365 permissions

Groundhog needs the module `Microsoft.Graph.Authentication`. If you are already connected with `Connect-MgGraph`, it uses that session, including one of an application with a certificate for scheduled runs. Otherwise it asks for these delegated permissions:

| Permission | For |
|---|---|
| `Application.Read.All`, `User.ReadBasic.All` | Apps, enterprise applications and their owners |
| `Organization.Read.All` | Subscriptions |
| `Domain.Read.All`, `Domain-InternalFederation.Read.All` | Domains |
| `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.Read.Directory` | Admin roles in Privileged Identity Management |
| `DeviceManagementServiceConfig.Read.All`, `DeviceManagementApps.Read.All` | Apple certificates and tokens |
| `AuditLog.Read.All` | Only with `-LastUse` |

What you do not grant is listed as not checked; the rest still works. Apple enrolment tokens and the last use of credentials come from beta interfaces of Microsoft Graph, which can change.

## Limits

- Some registries, such as `.eu` and `.de`, do not publish expiry dates. Groundhog says so: add those domains to your list as dates.
- It connects to servers directly, not through a proxy.
- It cannot tell whether a subscription renews by itself: it shows the date and asks you to check.
- Behind a firewall that inspects TLS, it reads the certificate of the firewall. The issuer in the report shows it.

The report and the calendar describe your systems: share them with care.

## Tests

```powershell
Invoke-Pester tests
```

They need Pester 5 and run in Windows PowerShell 5.1 and PowerShell 7 at every change, with local servers and simulated answers from Microsoft Graph. A random check verifies that no application reaches the end of its last credential without a warning. A separate live check reads real domain registries, web servers and mail servers.

The Microsoft 365 part was run on a Microsoft 365 E5 trial tenant on 2026-12-26. That tenant had no SAML application, no Apple tokens and no time-limited roles, so those are covered by the simulated answers only.
