# Bat

**Is it the network?** Bat follows the path to each service (DNS, proxy, TCP, TLS, packet size) and gives one answer: where the path breaks, who can fix it and what to do next.

![Bat report on a VPN that loses large packets](docs/report.png)

- **An answer, not a list of tests.** YES, NO or NOT SURE. When two causes look the same from your computer, Bat says so instead of guessing.
- **Tells apart what is often confused:** a closed port and a filtered one, a DNS server that is down and a name it blocks, an expired certificate and a wrong clock, a slow service and a VPN that loses large packets.
- **Fast.** It checks everything in parallel. On a Windows Server test machine, four services took about 1 second, against about 4 with `Test-NetConnection`; one address that never answers took 4 seconds, against 26.
- **Works when the network does not.** One file, Windows PowerShell 5.1 or PowerShell 7, nothing to install or download.
- **Safe to run.** It changes nothing, needs no administrator rights and never sends credentials.

## Use it

Copy `Bat.ps1` to the computer that has the problem. Without arguments, it checks Microsoft 365:

```powershell
powershell -ExecutionPolicy Bypass -File .\Bat.ps1
```

Check your own services, and save a report:

```powershell
.\Bat.ps1 erp.contoso.com sql01:1433 https://intranet -Html C:\Scripts\bat\report.html
```

| Target | What is checked |
|---|---|
| `erp.contoso.com`, `https://erp.contoso.com` | Port 443 with TLS, through the proxy if one is configured |
| `sql01:1433`, `tcp://sql01:1433` | The port only |
| `tls://dc01:636` | The port and TLS, never through the proxy |

| Option | Use |
|---|---|
| `-TargetFile FILE` | One target per line, with an optional label. See [samples/targets.txt](samples/targets.txt) |
| `-Preset Microsoft365` | Add Microsoft 365 to your targets |
| `-Tenant contoso` | Add `contoso.sharepoint.com` to Microsoft 365 |
| `-Proxy URL`, `-NoProxy` | Use another proxy, or none |
| `-PublicDns 1.1.1.1` | Compare your own names with a public DNS server too |
| `-TimeoutMs 4000` | Wait at each step. Below 3000, a closed port can look like a filtered one, because Windows retries for 2 seconds |
| `-Html FILE`, `-Json FILE`, `-PassThru` | Save a report, or return an object |

The exit code is 0 when the check completes, whatever the answer, and 2 when it cannot run.

## What it recognises

| Step | Causes |
|---|---|
| This computer | No network, no address from DHCP, wrong clock, hosts file, local firewall |
| DNS | Servers that do not answer, one dead server out of several, names that are blocked or do not exist |
| Proxy | Off, unknown, refusing the target, asking for a sign-in, unable to reach the target. Configuration scripts (PAC) are followed |
| TCP | Closed port, filtered port, no route, some addresses of a service not answering |
| TLS | Inspection by a firewall or proxy, connections cut by name, certificates that are expired, untrusted or for another name |
| Packet size | Large packets lost without a message, typical of VPNs and tunnels |
| Guest networks | A sign-in page in the way |

## What it contacts

- The targets, and the DNS servers and proxy configured on the computer.
- `www.msftconnecttest.com`, the address Windows itself uses to detect Internet access. It also gives the time to check the clock.
- `1.1.1.1`, only when your DNS cannot find one of the built-in Microsoft 365 names. Your own names are never sent there unless you use `-PublicDns`.

To examine certificates, Bat completes the TLS handshake even with an invalid one, then closes the connection without sending anything.

## Limits

- It sees the network from one computer, at one moment. For a problem that comes and goes, run it while it happens.
- With a proxy that asks for a sign-in, it stops there: it does not send credentials.
- It tests TCP, not UDP: Teams calls use both.
- It does not open pages. A web filter that shows a block page looks like a working site, although TLS inspection is reported.
- Packet size is measured with ping. Where ping is blocked, Bat cannot confirm that cause.
- It cannot run where a security policy restricts PowerShell to Constrained Language Mode, and says so.
- Recognising an added certificate authority works on Windows only.

The report describes your network: keep it private.

## Tests

```powershell
Invoke-Pester tests
```

They need Pester 5 and run in Windows PowerShell 5.1 and PowerShell 7 at every change. Local servers fail on purpose, and a model with 1,500 random faults checks that Bat never blames the wrong side.

A separate live check breaks real machines on purpose: DNS servers that do not answer, a proxy that inspects TLS, a local firewall rule, a wrong clock, and a network that loses large packets. It also compares the built-in names with the list Microsoft publishes.
