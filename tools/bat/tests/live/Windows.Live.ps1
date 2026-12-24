# Breaks a disposable Windows machine on purpose, one fault at a time, and checks what Bat says.
# It changes the DNS servers, the firewall, the proxy, the trusted certificates and the clock:
# it refuses to run anywhere but on a GitHub Actions runner.
if (-not $env:GITHUB_ACTIONS) { throw 'This test changes system settings. It runs only on a GitHub Actions runner.' }

BeforeAll {
    $script:Folder = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $Folder 'tests/FakeServers.ps1')
    $script:Shell = (Get-Process -Id $PID).Path
    $script:Internet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'

    # Run Bat as a user would, in a new process, and return its JSON
    function Invoke-BatProcess([string[]]$Arguments) {
        $json = Join-Path $TestDrive "$([guid]::NewGuid()).json"
        $text = & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Folder 'Bat.ps1') @Arguments -Json $json 2>&1
        $LASTEXITCODE | Should -Be 0 -Because "$text"
        Write-Host ($text -join "`n")
        Get-Content -Raw $json | ConvertFrom-Json
    }
    function Set-SystemProxy([string]$Server, [string]$Script) {
        Set-ItemProperty $Internet ProxyEnable ([int][bool]$Server) -Type DWord
        if ($Server) { Set-ItemProperty $Internet ProxyServer $Server } else { Remove-ItemProperty $Internet ProxyServer -ErrorAction SilentlyContinue }
        if ($Script) { Set-ItemProperty $Internet AutoConfigURL $Script } else { Remove-ItemProperty $Internet AutoConfigURL -ErrorAction SilentlyContinue }
    }
}

Describe 'A Windows computer' {
    It 'reaches Microsoft 365, and Bat says it is not the network' {
        $r = Invoke-BatProcess @('-Html', (Join-Path $Folder 'live-report.html'))
        $r.answer | Should -Be 'no'
        $r.targets.Count | Should -Be 9
        $r.environment.internet | Should -Be 'ok'
        [Math]::Abs($r.environment.clockOffsetSeconds) | Should -BeLessThan 60
        Write-Host "Trust list: $(@([Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate', 'EncodedCtl', $null)).Count) bytes"
        foreach ($t in $r.targets) { Write-Host "$($t.target) issuer=[$($t.issuer)] root=$($t.rootCertificate) $($t.tlsVersion) packet=$($t.largestPacket)"; $t.rootCertificate | Should -Be 'public' }
        $r.notes -join ' ' | Should -Not -BeLike '*inspected*'
    }
    It 'checks only names in the list Microsoft publishes' {
        $sets = Invoke-RestMethod "https://endpoints.office.com/endpoints/worldwide?clientrequestid=$([guid]::NewGuid())"
        $published = @($sets | Where-Object { $_.PSObject.Properties['urls'] } | ForEach-Object { $_.urls } | Select-Object -Unique)
        . (Join-Path $Folder 'Bat.ps1')
        foreach ($entry in $BatPresets.Microsoft365) {
            $name = $entry[1]
            @($published | Where-Object { $name -like $_ }).Count | Should -BeGreaterThan 0 -Because "$name should be in the list"
        }
    }
    It 'is faster than Test-NetConnection' {
        $names = 'login.microsoftonline.com', 'graph.microsoft.com', 'outlook.office365.com', 'teams.microsoft.com'
        $tnc = Measure-Command { foreach ($n in $names) { Test-NetConnection $n -Port 443 -WarningAction SilentlyContinue | Out-Null } }
        $r = Invoke-BatProcess $names
        $tncSilent = Measure-Command { Test-NetConnection 192.0.2.1 -Port 443 -WarningAction SilentlyContinue | Out-Null }
        $silent = Invoke-BatProcess @('192.0.2.1')
        Write-Host "TIMES 4 good targets: Test-NetConnection $([Math]::Round($tnc.TotalSeconds, 1)) s, Bat $($r.seconds) s"
        Write-Host "TIMES 1 silent target: Test-NetConnection $([Math]::Round($tncSilent.TotalSeconds, 1)) s, Bat $($silent.seconds) s"
        $silent.cause | Should -BeIn 'tcp-silent', 'tcp-filtered'
        $r.seconds | Should -BeLessThan $tnc.TotalSeconds
        $silent.seconds | Should -BeLessThan $tncSilent.TotalSeconds
    }
    It 'notices the real certificate problems of badssl.com' {
        $r = Invoke-BatProcess @('expired.badssl.com', 'wrong.host.badssl.com', 'self-signed.badssl.com', 'incomplete-chain.badssl.com', 'badssl.com')
        $by = @{}; foreach ($t in $r.targets) { $by[$t.target] = $t.cause }
        Write-Host ($by | Out-String)
        $by['expired.badssl.com:443'] | Should -Be 'tls-expired'
        $by['wrong.host.badssl.com:443'] | Should -Be 'tls-wrongname'
        $by['self-signed.badssl.com:443'] | Should -Be 'tls-untrusted'
        $by['badssl.com:443'] | Should -Be 'ok'
    }
}

Describe 'A proxy that inspects TLS' {
    BeforeAll {
        $script:Authority = New-TestCertificate 'Contoso Inspection CA' -Authority
        $script:Leaf = New-TestCertificate 'login.microsoftonline.com' $Authority
        $script:Inspector = [FakeServer]::new('proxy', "HTTP/1.1 200 Connection established`r`n`r`n", $Leaf)
    }
    AfterAll { Set-SystemProxy '' ''; $Inspector.Dispose() }

    It 'is found in the Windows settings and named, when its certificate is missing' {
        Set-SystemProxy "127.0.0.1:$($Inspector.Port)" ''
        $r = Invoke-BatProcess @('-TimeoutMs', '3000')
        $t = $r.targets | Where-Object { $_.target -like 'login.microsoftonline.com*' }
        $t.proxy | Should -Be "http://127.0.0.1:$($Inspector.Port)"
        $t.cause | Should -Be 'tls-intercepted'
        $t.answer | Should -Be 'yes'
        $t.issuer | Should -Be 'Contoso Inspection CA'
    }
    It 'is found through an automatic configuration script' {
        $pac = "function FindProxyForURL(url, host) { return host == 'intranet.contoso.com' ? 'DIRECT' : 'PROXY 127.0.0.1:$($Inspector.Port)'; }"
        $web = [FakeServer]::new('http', "HTTP/1.1 200 OK`r`nContent-Type: application/x-ns-proxy-autoconfig`r`nContent-Length: $($pac.Length)`r`nConnection: close`r`n`r`n$pac", $null)
        try {
            Set-SystemProxy '' "http://127.0.0.1:$($web.Port)/proxy.pac"
            $r = Invoke-BatProcess @('https://login.microsoftonline.com', 'https://intranet.contoso.com', '-TimeoutMs', '3000')
            ($r.targets | Where-Object { $_.target -like 'login*' }).proxy | Should -Be "http://127.0.0.1:$($Inspector.Port)"
            ($r.targets | Where-Object { $_.target -like 'intranet*' }).proxy | Should -Be ''
        } finally { $web.Dispose() }
    }
    It 'is a note, not a fault, when its certificate is installed' {
        Set-SystemProxy "127.0.0.1:$($Inspector.Port)" ''
        $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
        $public = [Security.Cryptography.X509Certificates.X509Certificate2]::new($Authority.Export('Cert'))
        $store.Open('ReadWrite'); $store.Add($public)
        try {
            $r = Invoke-BatProcess @('-Preset', 'Microsoft365', '-TimeoutMs', '3000')
            $t = $r.targets | Where-Object { $_.target -like 'login.microsoftonline.com*' }
            $t.cause | Should -Be 'ok'
            $t.rootCertificate | Should -Be 'private'
            $r.notes -join ' ' | Should -BeLike '*TLS is inspected*Contoso Inspection CA*'
        } finally { $store.Remove($public); $store.Close() }
    }
    It 'is reported when it is off, together with the fact that the target works without it' {
        Set-SystemProxy '127.0.0.1:1' ''
        $r = Invoke-BatProcess @('https://github.com')
        $r.cause | Should -Be 'proxy-down'
        $r.next | Should -BeLike 'Without the proxy the target answers*'
    }
}

Describe 'Faults of the computer and of the local network' {
    It 'firewall rule on this computer' {
        $rule = New-NetFirewallRule -DisplayName 'bat-test' -Direction Outbound -Protocol TCP -RemotePort 8443 -Action Block
        try { (Invoke-BatProcess @('tcp://github.com:8443')).cause | Should -Be 'tcp-denied' } finally { $rule | Remove-NetFirewallRule }
    }
    It 'name blocked in the hosts file' {
        $hosts = Join-Path ([Environment]::SystemDirectory) 'drivers\etc\hosts'
        $before = [IO.File]::ReadAllText($hosts)
        try {
            [IO.File]::WriteAllText($hosts, "$before`r`n0.0.0.0 teams.microsoft.com`r`n")
            Clear-DnsClientCache
            $r = Invoke-BatProcess @('teams.microsoft.com')
            $r.cause | Should -Be 'hosts-file'
            $r.answer | Should -Be 'no'
        } finally { [IO.File]::WriteAllText($hosts, $before); Clear-DnsClientCache }
    }
    It 'name that does not exist, in the real DNS' {
        $r = Invoke-BatProcess @('nosuchname.github.com', '-PublicDns', '1.1.1.1')
        $r.cause | Should -Be 'dns-noname'
        $r.answer | Should -Be 'unsure'
        . (Join-Path $Folder 'Bat.ps1')
        foreach ($server in '1.1.1.1', '8.8.8.8') { Write-Host "public DNS $server says: $((Invoke-BatDnsQuery $server 'nosuchname.github.com' 2000).status)" }
    }
    It 'DNS servers that do not answer' {
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
        $before = @((Get-DnsClientServerAddress -InterfaceIndex $route.ifIndex -AddressFamily IPv4).ServerAddresses)
        try {
            Set-DnsClientServerAddress -InterfaceIndex $route.ifIndex -ServerAddresses '192.0.2.53', '192.0.2.54'
            Clear-DnsClientCache
            $r = Invoke-BatProcess @('www.contoso.com')
            $r.cause | Should -Be 'dns-down'
            $r.answer | Should -Be 'yes'

            Set-DnsClientServerAddress -InterfaceIndex $route.ifIndex -ServerAddresses (@('192.0.2.53') + $before)
            Clear-DnsClientCache
            $r = Invoke-BatProcess @('www.contoso.com')
            ($r.notes -join ' ') + $r.headline | Should -BeLike '*192.0.2.53*'
        } finally { Set-DnsClientServerAddress -InterfaceIndex $route.ifIndex -ServerAddresses $before; Clear-DnsClientCache }
    }
    It 'clock that is wrong' {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $before = Get-Date
        try {
            Set-Date $before.AddDays(900) | Out-Null
            $r = Invoke-BatProcess @('https://github.com')
        } finally { Set-Date $before.Add($watch.Elapsed) | Out-Null }
        $r.cause | Should -Be 'clock'
        $r.answer | Should -Be 'no'
        $r.headline | Should -BeLike '*900 days ahead*'
    }
}
