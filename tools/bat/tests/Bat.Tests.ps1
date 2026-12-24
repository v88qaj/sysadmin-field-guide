#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Run with: Invoke-Pester tests
# Everything here stays on this computer: the servers that fail are local ones.

BeforeAll {
    $script:BatFile = Join-Path (Split-Path -Parent $PSScriptRoot) 'Bat.ps1'
    . $BatFile
    . (Join-Path $PSScriptRoot 'FakeServers.ps1')
    $script:Shell = (Get-Process -Id $PID).Path
    $script:OnWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'
    $script:DeadUrl = 'http://127.0.0.1:1/'

    function New-State([hashtable]$With = @{}) {
        $state = @{
            adapters = @(); connected = $true; gateway = $true; noDhcp = $false; dnsServers = @('10.0.0.1'); dnsResults = @()
            proxy = ''; internet = 'ok'; portal = ''; clockKnown = $true; clockOffset = 0
        }
        foreach ($key in $With.Keys) { $state[$key] = $With[$key] }
        $state
    }
    # A target that works, with some facts changed
    function New-Fact([hashtable]$With = @{}, [string]$Name = 'app.example.com', [bool]$Known = $false) {
        $fact = New-BatFact -HostName $Name -Port 443 -Tls $true -Web $true -Known $Known -Label ''
        $good = @{ dns = 'ok'; addresses = @('10.1.1.1'); tcp = 'ok'; tls = 'ok'; ping = 'yes'; mtu = 1500; issuer = 'Some CA'; subject = $Name; root = 'public' }
        foreach ($key in $good.Keys) { $fact[$key] = $good[$key] }
        foreach ($key in $With.Keys) { $fact[$key] = $With[$key] }
        $fact
    }
    # Check one target for real, with a short timeout
    function Invoke-One([string]$Text, [string]$Proxy = '', [int]$TimeoutMs = 3000, [string]$Url = $DeadUrl, [bool]$Known = $false) {
        Invoke-Bat @(ConvertTo-BatTarget $Text '' $Known) $Proxy (-not $Proxy) '' $TimeoutMs $Url
    }
}

Describe 'Targets' {
    It 'reads <Text>' -TestCases @(
        @{ Text = 'erp.contoso.com'; Name = 'erp.contoso.com:443'; Tls = $true; Web = $true }
        @{ Text = 'https://ERP.contoso.com/app?x=1'; Name = 'erp.contoso.com:443'; Tls = $true; Web = $true }
        @{ Text = 'http://intranet'; Name = 'intranet:80'; Tls = $false; Web = $true }
        @{ Text = 'https://erp:8443'; Name = 'erp:8443'; Tls = $true; Web = $true }
        @{ Text = 'sql01:1433'; Name = 'sql01:1433'; Tls = $false; Web = $false }
        @{ Text = 'dc01:636'; Name = 'dc01:636'; Tls = $true; Web = $false }
        @{ Text = 'tcp://10.0.0.5:443'; Name = '10.0.0.5:443'; Tls = $false; Web = $false }
        @{ Text = 'tls://broker:9000'; Name = 'broker:9000'; Tls = $true; Web = $false }
        @{ Text = '[2001:db8::1]:8443'; Name = '[2001:db8::1]:8443'; Tls = $true; Web = $true }
    ) {
        $fact = ConvertTo-BatTarget $Text '' $false
        $fact.name | Should -Be $Name
        $fact.useTls | Should -Be $Tls
        $fact.web | Should -Be $Web
    }
    It 'recognises the built-in names when you type them' {
        (ConvertTo-BatTarget 'https://teams.microsoft.com' '' $false).known | Should -BeTrue
        (ConvertTo-BatTarget 'teams.contoso.com' '' $false).known | Should -Be $false
    }
    It 'converts international names' {
        (ConvertTo-BatTarget "b$([char]0xFC)cher.example" '' $false).host | Should -Be 'xn--bcher-kva.example'
    }
    It 'refuses <Text>' -TestCases @(
        @{ Text = 'a b' }, @{ Text = 'host:0' }, @{ Text = 'host:70000' }, @{ Text = 'ftp://host' }, @{ Text = 'tcp://host' }, @{ Text = '' }, @{ Text = "host`r`nX: y" }
    ) {
        { ConvertTo-BatTarget $Text '' $false } | Should -Throw
    }
    It 'reads a file with labels and comments' {
        $facts = @(Read-BatTargetFile (Join-Path (Split-Path -Parent $BatFile) 'samples/targets.txt'))
        $facts.Count | Should -BeGreaterThan 2
        $facts[0].label | Should -Not -BeNullOrEmpty
    }
}

Describe 'DNS queries' {
    It 'understands a server that answers <Mode>' -TestCases @(
        @{ Mode = '192.0.2.7'; Status = 'found' }, @{ Mode = '3'; Status = 'nxdomain' }, @{ Mode = '2'; Status = 'servfail' }
        @{ Mode = '5'; Status = 'refused' }, @{ Mode = '0'; Status = 'nodata' }, @{ Mode = 'garbage'; Status = 'invalid' }, @{ Mode = 'silent'; Status = 'silent' }
    ) {
        $dns = [FakeDns]::new($Mode)
        try {
            $answer = Invoke-BatDnsQuery '127.0.0.1' 'www.example.com' 1000 $dns.Port
            $answer.status | Should -Be $Status
            if ($Status -eq 'found') { $answer.addresses | Should -Be $Mode }
            if ($Status -eq 'silent') { $dns.Queries | Should -Be 2 }              # it asks again once
        } finally { $dns.Dispose() }
    }
    It 'survives random responses' {
        $random = [Random]::new(7)
        foreach ($i in 1..500) {
            $data = [byte[]]::new(4096)
            $random.NextBytes($data)
            try { $null = Read-BatDnsAnswer $data ($random.Next(12, 600)) } catch { "$_" | Should -Be 'Malformed DNS response' }
        }
    }
}

Describe 'Real connections that fail' {
    BeforeAll {
        $script:Self = New-TestCertificate '127.0.0.1'
        $script:Servers = [Collections.Generic.List[object]]::new()
        function Start-Fake([string]$Mode, [string]$Reply = '', $Certificate = $null) {
            $server = [FakeServer]::new($Mode, $Reply, $Certificate)
            $Servers.Add($server)
            $server
        }
    }
    AfterAll { foreach ($server in $Servers) { $server.Dispose() } }

    It 'closed port' {
        $r = Invoke-One 'tcp://127.0.0.1:1' -TimeoutMs 4000                         # the default: Windows takes 2 s to report it
        $r.cause | Should -Be 'tcp-refused'
        $r.answer | Should -Be 'unsure'
    }
    It 'name that does not exist' { (Invoke-One 'nosuch.invalid').cause | Should -BeLike 'dns-*' }
    It 'server that says nothing' { (Invoke-One "tls://127.0.0.1:$((Start-Fake 'silent').Port)" -TimeoutMs 600).cause | Should -Be 'tls-stall' }
    It 'connection closed during the handshake' {
        (Invoke-One "tls://127.0.0.1:$((Start-Fake 'close').Port)").cause | Should -Be 'tls-cut'
        (Invoke-One "tls://127.0.0.1:$((Start-Fake 'close').Port)" -Known $true).answer | Should -Be 'yes'
    }
    It 'self-signed certificate' {
        $r = Invoke-One "tls://127.0.0.1:$((Start-Fake 'tls' '' $Self).Port)"
        $r.cause | Should -Be 'tls-untrusted'
        $r.answer | Should -Be 'no'
        $r.headline | Should -BeLike '*self-signed*'
    }
    It 'proxy: <Reply>' -TestCases @(
        @{ Reply = '407 Proxy Authentication Required'; Cause = 'proxy-auth'; Answer = 'unsure' }
        @{ Reply = '403 Forbidden'; Cause = 'proxy-block'; Answer = 'yes' }
        @{ Reply = '502 Bad Gateway'; Cause = 'proxy-gateway'; Answer = 'unsure' }
        @{ Reply = '200 Connection established'; Cause = 'tls-untrusted'; Answer = 'unsure' }
    ) {
        $proxy = Start-Fake 'proxy' "HTTP/1.1 $Reply`r`nVia: test`r`n`r`n" $Self
        $r = Invoke-One 'https://nosuch.invalid' "http://127.0.0.1:$($proxy.Port)"
        $r.cause | Should -Be $Cause
        $r.answer | Should -Be $Answer
        $proxy.Requests | Should -BeLike "*CONNECT nosuch.invalid:443 HTTP/1.1`r`n*"
        $proxy.Requests | Should -Not -BeLike '*Authorization*'
    }
    It 'proxy that is off, while the target works without it' {
        $web = Start-Fake 'http' "HTTP/1.1 200 OK`r`n`r`n"
        $r = Invoke-One "http://127.0.0.1:$($web.Port)" 'http://127.0.0.1:1' -TimeoutMs 4000
        $r.cause | Should -Be 'proxy-down'
        $r.next | Should -BeLike 'Without the proxy the target answers*'
    }
    It 'proxy that accepts and then says nothing' {
        (Invoke-One 'https://nosuch.invalid' "http://127.0.0.1:$((Start-Fake 'silent').Port)" -TimeoutMs 600).cause | Should -Be 'proxy-gateway'
    }
    It 'plain web site through a proxy' {
        $proxy = Start-Fake 'http' "HTTP/1.1 302 Found`r`nLocation: /`r`n`r`n"
        (Invoke-One 'http://nosuch.invalid' "http://127.0.0.1:$($proxy.Port)").cause | Should -Be 'ok'
    }
    It 'sign-in page of a guest network' {
        $portal = Start-Fake 'http' "HTTP/1.1 302 Found`r`nLocation: http://login.hotel.example/`r`n`r`n"
        $r = Invoke-One "tls://127.0.0.1:$((Start-Fake 'close').Port)" -Url "http://127.0.0.1:$($portal.Port)/connecttest.txt"
        $r.cause | Should -Be 'portal'
        $r.next | Should -BeLike '*login.hotel.example*'
    }
    It 'clock that is wrong' {
        $date = [datetime]::UtcNow.AddMinutes(-90).ToString('r', [cultureinfo]::InvariantCulture)
        $web = Start-Fake 'http' "HTTP/1.1 200 OK`r`nDate: $date`r`n`r`nMicrosoft Connect Test"
        $state = New-State @{ clockKnown = $false }
        Test-BatInternet $state "http://127.0.0.1:$($web.Port)/connecttest.txt" 3000
        $state.internet | Should -Be 'ok'
        $state.clockOffset | Should -BeGreaterThan 5380
        $state.clockOffset | Should -BeLessThan 5420
    }
    It 'many targets take the time of the slowest one, not the sum' {
        $silent = Start-Fake 'silent'
        $facts = @(1..20 | ForEach-Object { ConvertTo-BatTarget "tls://127.0.0.1:$($silent.Port)" '' $false })
        (Invoke-Bat $facts '' $true '' 1000 $DeadUrl).seconds | Should -BeLessThan 12     # one by one: more than 40 s
    }
}

Describe 'Verdict' {
    It '<Case>' -TestCases @(
        @{ Case = 'all DNS servers down'; Fact = @{ dns = 'failed'; dnsServers = @(@{ server = '10.0.0.1'; status = 'silent' }) }; Cause = 'dns-down'; Answer = 'yes' }
        @{ Case = 'one DNS server down'; Fact = @{ dns = 'timeout'; dnsServers = @(@{ server = '10.0.0.1'; status = 'silent' }, @{ server = '10.0.0.2'; status = 'found' }) }; Cause = 'dns-slow'; Answer = 'yes' }
        @{ Case = 'name hidden by the local DNS'; Fact = @{ dns = 'failed'; dnsServers = @(@{ server = '10.0.0.1'; status = 'nxdomain' }); publicDns = 'found' }; Cause = 'dns-filter'; Answer = 'yes' }
        @{ Case = 'name that nobody knows'; Fact = @{ dns = 'failed'; dnsServers = @(@{ server = '10.0.0.1'; status = 'nxdomain' }); publicDns = 'nxdomain' }; Cause = 'dns-noname'; Answer = 'unsure' }
        @{ Case = 'name sent to 0.0.0.0'; Fact = @{ addresses = @('0.0.0.0'); tcp = 'unreachable'; tls = 'notrun' }; Cause = 'dns-filter'; Answer = 'yes' }
        @{ Case = 'name in the hosts file'; Fact = @{ addresses = @('127.0.0.1'); tcp = 'refused'; tls = 'notrun'; hostsFile = $true }; Cause = 'hosts-file'; Answer = 'no' }
        @{ Case = 'name in the hosts file, sent to 0.0.0.0'; Fact = @{ dns = 'failed'; hostsFile = $true; dnsServers = @(@{ server = '10.0.0.1'; status = 'found' }) }; Cause = 'hosts-file'; Answer = 'no' }
        @{ Case = 'DNS filter that answers 0.0.0.0'; Fact = @{ dns = 'failed'; dnsServers = @(@{ server = '10.0.0.1'; status = 'blocked' }) }; Cause = 'dns-filter'; Answer = 'yes' }
        @{ Case = 'server on, port silent'; Fact = @{ tcp = 'timeout'; tls = 'notrun' }; Cause = 'tcp-filtered'; Answer = 'yes' }
        @{ Case = 'no sign of the server'; Fact = @{ tcp = 'timeout'; tls = 'notrun'; ping = 'no' }; Cause = 'tcp-silent'; Answer = 'unsure' }
        @{ Case = 'blocked by local software'; Fact = @{ tcp = 'denied'; tls = 'notrun' }; Cause = 'tcp-denied'; Answer = 'yes' }
        @{ Case = 'large packets lost'; Fact = @{ tls = 'timeout'; mtu = 1400; mtuSilent = $true }; Cause = 'mtu'; Answer = 'yes' }
        @{ Case = 'handshake that stalls, packets fine'; Fact = @{ tls = 'timeout' }; Cause = 'tls-stall'; Answer = 'unsure' }
        @{ Case = 'expired certificate'; Fact = @{ tls = 'expired'; badDate = $true; validFrom = [datetime]'2020-01-01'; validTo = [datetime]'2021-01-01' }; Cause = 'tls-expired'; Answer = 'no' }
        @{ Case = 'no common TLS version'; Fact = @{ tls = 'handshake' }; Cause = 'tls-version'; Answer = 'no' }
        @{ Case = 'certificate for another name'; Fact = @{ tls = 'wrongname' }; Cause = 'tls-wrongname'; Answer = 'unsure' }
        @{ Case = 'probe that hung'; Fact = @{ stuck = $true; running = 'tls' }; Cause = 'stuck'; Answer = 'unsure' }
    ) {
        $v = Get-BatVerdict (New-Fact $Fact) (New-State)
        $v.code | Should -Be $Cause
        $v.answer | Should -Be $Answer
        $v.next | Should -Not -BeNullOrEmpty
    }
    It 'blames the clock, not the certificate, when the clock is wrong' {
        $fact = New-Fact @{ tls = 'expired'; badDate = $true; validFrom = [datetime]'2026-01-01'; validTo = [datetime]'2027-01-01' }
        (Get-BatVerdict $fact (New-State @{ clockOffset = 86400 * 400 })).code | Should -Be 'clock'
        (Get-BatVerdict $fact (New-State @{ clockKnown = $false })).answer | Should -Be 'unsure'
    }
    It 'says that nothing gets out when every target is silent' {
        $facts = @(1..3 | ForEach-Object { New-Fact @{ tcp = 'timeout'; tls = 'notrun'; ping = 'no' } "s$_.example.com" })
        (New-BatReport $facts (New-State @{ internet = 'none' }) 1).cause | Should -Be 'no-way-out'
        (New-BatReport $facts (New-State) 1).answer | Should -Be 'unsure'
    }
    It 'puts the certain cause first and keeps the others' {
        $facts = @((New-Fact @{ tcp = 'timeout'; tls = 'notrun'; ping = 'no' } 'a.example.com'), (New-Fact @{ tcp = 'denied'; tls = 'notrun' } 'b.example.com'), (New-Fact))
        $r = New-BatReport $facts (New-State) 1
        $r.cause | Should -Be 'tcp-denied'
        $r.count | Should -Be '1 of 3 targets affected.'
        $r.others.Count | Should -Be 1
    }
    It 'reports TLS inspection that works as a note, not as a fault' {
        $fact = New-Fact @{ root = 'private'; issuer = 'Contoso Proxy CA' } 'login.microsoftonline.com' $true
        $r = New-BatReport @($fact) (New-State) 1
        $r.answer | Should -Be 'no'
        $r.notes -join ' ' | Should -BeLike 'TLS is inspected*Contoso Proxy CA*'
    }
    It 'does not call an internal server inspected' {
        (New-BatReport @(New-Fact @{ root = 'private' }) (New-State) 1).notes | Should -BeNullOrEmpty
    }
}

Describe 'Packet size' {
    BeforeAll {
        # Replace the real pings with a path that behaves in a given way
        function Start-BatPing($Address, [int[]]$Mtu, $TimeoutMs) { $Mtu }
        function Read-BatPing($Pings, $TimeoutMs) {
            foreach ($size in $Pings) { @{ mtu = $size; state = if ($size -le $Path) { 'ok' } elseif ($size -gt $Local -or $Reported) { 'toobig' } else { 'silent' } } }
        }
    }
    It 'path <Path>, adapter <Local>, reported <Reported>' -TestCases @(
        @{ Path = 1500; Local = 1500; Reported = $true; Mtu = 1500; Silent = $false }
        @{ Path = 1400; Local = 1500; Reported = $true; Mtu = 1400; Silent = $false }
        @{ Path = 1400; Local = 1500; Reported = $false; Mtu = 1400; Silent = $true }
        @{ Path = 1360; Local = 1400; Reported = $false; Mtu = 1360; Silent = $true }
        @{ Path = 1400; Local = 1400; Reported = $false; Mtu = 1400; Silent = $false }
        @{ Path = 100; Local = 1500; Reported = $false; Mtu = 0; Silent = $false }
    ) {
        $fact = New-Fact @{ mtu = 0 }
        Measure-BatMtu @(60, 60, 1500) '10.0.0.1' $fact 100
        $fact.mtu | Should -Be $Mtu
        $fact.mtuSilent | Should -Be $Silent
    }
}

# A small model of a network, written without looking at the verdict. It breaks one thing at random, works out
# what the probes would see, and checks who gets the blame.
Describe 'Random faults' {
    It 'never blames the wrong side' {
        $random = [Random]::new(20261224)
        $flip = { $random.Next(2) -eq 1 }
        $faults = @{
            none = 'nobody'
            dnsServersOff = 'network'; oneDnsServerOff = 'network'; dnsFilter = 'network'; dnsSinkhole = 'network'
            proxyOff = 'network'; proxyRule = 'network'; firewallDrop = 'network'; firewallReject = 'network'; noRoute = 'network'
            blackHole = 'network'; inspectorUnknown = 'network'; webFilterReset = 'network'
            serverOff = 'service'; serviceStopped = 'service'; certificateExpired = 'service'; privateCertificate = 'service'; oldTls = 'service'; serviceHangs = 'service'
            clockWrong = 'computer'; hostsFile = 'computer'
        }
        $seen = @{}
        foreach ($i in 1..1500) {
            $fault = @($faults.Keys | Sort-Object)[$random.Next($faults.Count)]
            $known = & $flip
            if ($known -and $faults[$fault] -eq 'service') { $known = $false }      # Microsoft does not let certificates expire
            $internal = -not $known -and (& $flip)
            $viaProxy = $fault -like 'proxy*' -or ($fault -in 'none', 'inspectorUnknown', 'certificateExpired', 'clockWrong' -and -not $internal -and (& $flip))
            $pingAllowed = & $flip
            $serverUp = $fault -ne 'serverOff'

            $f = New-Fact @{} 'x.example.com' $known
            $f.addresses = @($(if ($internal) { '10.9.9.9' } else { '203.0.113.9' }))
            $f.ping = if ($serverUp -and $pingAllowed -and $fault -ne 'noRoute') { 'yes' } else { 'no' }
            $f.mtu = if ($f.ping -eq 'yes') { 1500 } else { 0 }
            $clock = if ($fault -eq 'clockWrong') { @(-1, 1)[$random.Next(2)] * 86400 * 900 } else { $random.Next(-200, 200) }
            $state = New-State @{ clockOffset = $clock; clockKnown = & $flip }
            if ($viaProxy) { $f.proxy = 'http://proxy.example.com:8080'; $f.proxyState = 'ok'; $f.dns = 'notrun'; $f.tcp = 'notrun'; $f.addresses = @() }

            $noDns = { param($Status) $f.dns = 'failed'; $f.addresses = @(); $f.tcp = 'notrun'; $f.tls = 'notrun'; $f.dnsServers = @($Status | ForEach-Object { @{ server = '10.0.0.1'; status = $_ } }) }
            switch ($fault) {
                'dnsServersOff' { & $noDns @('silent', 'silent') }
                'oneDnsServerOff' { & $noDns @('silent', 'found') }
                'dnsFilter' { & $noDns @('nxdomain'); $f.publicDns = if ($known) { 'found' } else { 'notasked' } }
                'dnsSinkhole' { $f.addresses = @('0.0.0.0'); $f.tcp = 'unreachable'; $f.tls = 'notrun' }
                'proxyOff' { $f.proxyState = @('timeout', 'refused', 'dns')[$random.Next(3)]; $f.tls = 'notrun' }
                'proxyRule' { $f.proxyState = 'blocked'; $f.proxyDetail = '403'; $f.tls = 'notrun' }
                { $_ -in 'firewallDrop', 'serverOff' } { $f.tcp = 'timeout'; $f.tls = 'notrun' }
                { $_ -in 'firewallReject', 'serviceStopped' } { $f.tcp = 'refused'; $f.tls = 'notrun' }
                'noRoute' { $f.tcp = 'unreachable'; $f.tls = 'notrun' }
                'blackHole' { $f.tls = 'timeout'; if ($f.ping -eq 'yes') { $f.mtu = 1400; $f.mtuSilent = $true } }
                'serviceHangs' { $f.tls = 'timeout' }
                'webFilterReset' { $f.tls = 'cut' }
                'inspectorUnknown' { $f.tls = 'untrusted'; $f.issuer = 'Inspector CA'; $f.addresses = @($f.addresses | ForEach-Object { '203.0.113.9' }) }
                'privateCertificate' { $f.tls = 'untrusted'; $f.issuer = 'Private CA' }
                'oldTls' { $f.tls = 'handshake' }
                'certificateExpired' { $f.tls = 'expired'; $f.badDate = $true; $f.validFrom = [datetime]::UtcNow.AddDays(-400); $f.validTo = [datetime]::UtcNow.AddDays(-3) }
                'clockWrong' { $f.tls = 'expired'; $f.badDate = $true; $f.validFrom = [datetime]::UtcNow.AddDays(-30 - $clock / 86400); $f.validTo = [datetime]::UtcNow.AddDays(30 - $clock / 86400) }
                'hostsFile' { $f.hostsFile = $true; $f.addresses = @('127.0.0.1'); $f.tcp = 'refused'; $f.tls = 'notrun' }
            }
            $r = New-BatReport @($f) $state 0
            $case = "$fault known=$known internal=$internal proxy=$viaProxy ping=$($f.ping) -> $($r.answer) $($r.cause)"
            switch ($faults[$fault]) {
                'nobody' { $r.cause | Should -Be 'ok' -Because $case }
                'network' { $r.answer | Should -Not -Be 'no' -Because $case }
                default { $r.answer | Should -Not -Be 'yes' -Because $case; $r.cause | Should -Not -Be 'ok' -Because $case }
            }
            if ($fault -ne 'none') { $r.next | Should -Not -BeNullOrEmpty -Because $case }
            $seen["$fault/$($r.answer)"] = $true
        }
        # Where the evidence is there, it must commit to an answer
        foreach ($sure in 'dnsServersOff/yes', 'proxyOff/yes', 'firewallDrop/yes', 'blackHole/yes', 'inspectorUnknown/yes', 'clockWrong/no', 'certificateExpired/no', 'hostsFile/no') {
            $seen.ContainsKey($sure) | Should -BeTrue -Because $sure
        }
    }
}

Describe 'Output' {
    BeforeAll {
        $script:Nasty = '<script>alert(1)</script>"&'
        $facts = @((New-Fact @{ tls = 'untrusted'; issuer = $Nasty; subject = 'x' }), (New-Fact @{} 'ok.example.com'))
        $script:Report = New-BatReport $facts (New-State @{ adapters = @(@{ name = $Nasty; addresses = @('10.0.0.2'); mtu = 1400; vpn = $true }) }) 1.2
    }
    It 'escapes everything in the HTML report and allows no scripts' {
        $html = ConvertTo-BatHtml $Report
        $html | Should -Not -Match '<script'
        $html | Should -Match "default-src 'none'"
        $html | Should -Match '&lt;script&gt;'
    }
    It 'writes JSON that can be read back' {
        $copy = ConvertTo-Json $Report -Depth 6 | ConvertFrom-Json
        $copy.targets.Count | Should -Be 2
        $copy.targets[0].cause | Should -Be 'tls-untrusted'
    }
    It 'runs from the command line, creates the output folder and returns 0' {
        $folder = Join-Path $TestDrive 'new folder'
        $text = & $Shell -NoProfile -ExecutionPolicy Bypass -File $BatFile 'tcp://127.0.0.1:1' 'tcp://127.0.0.1:2' -NoProxy -Html (Join-Path $folder 'r.html') -Json (Join-Path $folder 'r.json')
        $LASTEXITCODE | Should -Be 0
        $text -join "`n" | Should -Match 'Is it the network\?'
        (Get-Content -Raw (Join-Path $folder 'r.json') | ConvertFrom-Json).targets.Count | Should -Be 2
        Join-Path $folder 'r.html' | Should -Exist
    }
    It 'accepts targets separated by commas or spaces, typed in a session' -TestCases @(@{ Typed = 'tcp://127.0.0.1:1, tcp://127.0.0.1:2' }, @{ Typed = 'tcp://127.0.0.1:1 tcp://127.0.0.1:2' }) {
        $json = Join-Path $TestDrive "$([guid]::NewGuid()).json"
        $null = & $Shell -NoProfile -ExecutionPolicy Bypass -Command "& '$BatFile' $Typed -NoProxy -Json '$json'"
        @((Get-Content -Raw $json | ConvertFrom-Json).targets | ForEach-Object { $_.target }) -join ' ' | Should -Be '127.0.0.1:1 127.0.0.1:2'
    }
    It 'returns 2 and one line when it cannot run: <Arguments>' -TestCases @(
        @{ Arguments = @('ftp://x') }, @{ Arguments = @('-TargetFile', 'missing.txt') }, @{ Arguments = @('x', '-Proxy', 'http://p', '-NoProxy') }
    ) {
        $ErrorActionPreference = 'Continue'                                        # Windows PowerShell turns error output into exceptions
        $text = & $Shell -NoProfile -ExecutionPolicy Bypass -Command "& '$BatFile' $($Arguments -join ' ') 2>&1; exit `$LASTEXITCODE" 2>&1
        $LASTEXITCODE | Should -Be 2
        "$text" | Should -Match '^bat: '
    }
}
