# Vulture

**Which of my software is exposed to vulnerabilities already used in attacks?** Vulture compares what is installed with the [CISA catalogue of exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), version by version, and tells you what to update first and to which version.

![Vulture report on the demo inventory](docs/report.png)

- **Compares versions, not only names.** Software that is already fixed does not show up as a problem. For Windows it uses the full build number, so it knows which updates are installed.
- **One line per product, not per CVE.** "Update to 24.09 or later" closes all its findings at once.
- **Your inventory stays with you.** `update` downloads the full public lists; `scan` works offline. No product name or version is ever sent out.
- **Fast.** 1,000 computers with 200,000 installed programs in about 4 seconds.
- **Safe to run.** Read-only, Python 3.9 or later, no third-party packages, no administrator rights, no API key.

## Try it on the demo data

```
python vulture.py scan samples/demo-inventory.csv --data samples/demo-data.json --html report.html
```

On Windows, use `py` if `python` is not found.

## Use it on your computers

1. Collect the inventory. On each Windows computer:

   ```powershell
   .\Get-VultureInventory.ps1 -OutputFolder C:\Scripts\vulture
   ```

   The script reads the registry and writes one CSV named after the computer. Point it to a shared folder to collect many. It runs in Windows PowerShell 5.1 and PowerShell 7.

2. Download the public data. Repeat it before each check, because the catalogue changes several times a week:

   ```
   python vulture.py update
   ```

3. Compare, giving a file or a whole folder:

   ```
   python vulture.py scan C:\Scripts\vulture --html report.html
   ```

`--json FILE` writes the same results for other programs. The exit code is 0 when the check completes, whatever it finds, and 2 when a file cannot be used.

### Firewalls, hypervisors and other systems

Add them to a CSV by hand. Only `product` and `version` are required:

```
host,vendor,product,version
fw-hq,Fortinet,FortiOS,7.4.3
vpn,Ivanti,Connect Secure,22.7R2.3
vcenter,VMware,vCenter Server,8.0.3
```

Inventories exported from other tools work too, if they have a header row. Vulture also accepts column names such as `DisplayName`, `ApplicationName`, `Publisher`, `DisplayVersion` and `DeviceName`.

## How to read the result

| Result | Meaning |
|---|---|
| **Exposed** | The installed version is in the affected range of at least one exploited vulnerability. Products with flaws used by ransomware come first, then the highest EPSS |
| **Check** | The product is in the catalogue, but the public data does not settle it: Microsoft Office and VMware ESXi, for example, are listed without the fixed build. Windows releases that new advisories no longer mention are here too |
| **OK** | The product is in the catalogue and the installed version is already fixed |
| **Not compared** | Names from vendors in the catalogue that Vulture does not recognise, mostly components. The HTML report lists them |

## Limits

- It covers only vulnerabilities known to be exploited. No finding does not mean no vulnerability.
- It trusts the version ranges published by NVD, which are sometimes late or wrong. When a product has separate release branches, check the vendor's advisory for the right one.
- NVD rarely lists Microsoft Edge for Chromium flaws. Vulture derives them from Chrome, by major version.
- **Not for packages of Linux distributions.** They fix flaws without changing the upstream version, so comparing versions would give wrong results.
- Windows hotpatching uses its own build numbers, which NVD may not list.

The inventory and the report describe your systems: keep them private.

## Data sources

[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [NVD](https://nvd.nist.gov/) for the affected versions, and [EPSS](https://www.first.org/epss/) by FIRST.org for the probability of exploitation. This product uses the NVD API but is not endorsed or certified by the NVD.

## Tests

```
python -m unittest discover tests
```

They run on Windows and Linux at every change. A separate live check collects the inventory of a real Windows Server machine and compares it with freshly downloaded data, in both PowerShell versions.
