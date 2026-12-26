#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Run with: Invoke-Pester tests
# Nothing here leaves this computer: servers, registries and Microsoft Graph are replaced by local ones.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:HogFile = Join-Path $Root 'Groundhog.ps1'
    . $HogFile
    . (Join-Path (Split-Path -Parent $Root) 'bat/tests/FakeServers.ps1')
    $script:Shell = (Get-Process -Id $PID).Path
    $script:Now = [datetime]::SpecifyKind([datetime]'2027-01-04', 'Utc')

    function New-Credential([string]$End, [string]$Start = '2025-01-01', [string]$Id = [guid]::NewGuid(), [string]$Custom = '') {
        [pscustomobject]@{ keyId = $Id; displayName = 'x'; startDateTime = "${Start}T00:00:00Z"; endDateTime = "${End}T00:00:00Z"; customKeyIdentifier = $Custom }
    }
    function New-App($Secrets, $Certificates = @()) {
        [pscustomobject]@{ id = 'o1'; appId = 'a1'; displayName = 'App'; passwordCredentials = @($Secrets); keyCredentials = @($Certificates); owners = @() }
    }
    function Get-Report([hashtable]$Answers, [int]$Days = 365) {
        $result = New-HogResult
        Add-HogTenant $result ([pscustomobject]@{ answers = [pscustomobject]$Answers; failed = [pscustomobject]@{} }) $Now
        New-HogReport $result $Now $Days
    }
}

Describe 'Demo' {
    It 'finds what the demo data was written to show' {
        $json = Join-Path $TestDrive 'demo.json'
        $null = & $Shell -NoProfile -ExecutionPolicy Bypass -File $HogFile -GraphFile (Join-Path $Root 'samples/demo-graph.json') -List (Join-Path $Root 'samples/list.csv') -Today 2027-01-04 -Json $json `
            -Html (Join-Path $TestDrive 'new/r.html') -Calendar (Join-Path $TestDrive 'new/r.ics')
        $LASTEXITCODE | Should -Be 0
        $r = Get-Content -Raw $json | ConvertFrom-Json
        $r.headline | Should -Be '1 expired, 6 to renew now'
        @($r.expired | ForEach-Object { $_.name }) -join ',' | Should -Be 'Report exporter'
        @($r.act | ForEach-Object { $_.name }) -join ',' | Should -Be 'POWER_BI_PRO,Payroll sync,Warehouse scanner API,FortiGate support contract,Apple push certificate,Travel and expenses'
        @($r.replaced | ForEach-Object { $_.name }) -join ',' | Should -Be 'Ticket integration'
        @($r.old | ForEach-Object { $_.name }) -join ',' | Should -Be 'Old intranet'
        $r.missing[0].what | Should -Be 'Microsoft 365: Apple app purchase tokens'
        Join-Path $TestDrive 'new/r.html' | Should -Exist
        Join-Path $TestDrive 'new/r.ics' | Should -Exist
    }
}

Describe 'App credentials' {
    It 'reports a secret that ends soon' {
        $r = Get-Report @{ applications = @(New-App (New-Credential '2027-01-20')) }
        $r.act.Count | Should -Be 1
        $r.act[0].days | Should -Be 16
    }
    It 'sets aside a secret that a newer one replaced' {
        $r = Get-Report @{ applications = @(New-App @((New-Credential '2027-01-20'), (New-Credential '2028-01-20'))) }
        $r.act.Count | Should -Be 0
        $r.replaced.Count | Should -Be 1
    }
    It 'does not count a credential that is not valid yet' {
        (Get-Report @{ applications = @(New-App @((New-Credential '2027-01-20'), (New-Credential '2028-01-20' -Start '2027-01-10'))) }).act.Count | Should -Be 1
    }
    It 'keeps a replaced secret that is still the one in use' {
        $apps = @(New-App @((New-Credential '2027-01-20' -Id 'old'), (New-Credential '2028-01-20' -Id 'new')))
        $use = { param($Id, $Date) [pscustomobject]@{ keyId = $Id; signInActivity = [pscustomobject]@{ lastSignInDateTime = "${Date}T00:00:00Z" } } }
        $r = Get-Report @{ applications = $apps; credentialUse = @(& $use 'old' '2027-01-03') }
        $r.act.Count | Should -Be 1
        $r.act[0].action | Should -BeLike 'A newer secret exists, but the program still uses this one*'
        (Get-Report @{ applications = $apps; credentialUse = @((& $use 'old' '2026-11-03'), (& $use 'new' '2027-01-03')) }).act.Count | Should -Be 0
    }
    It 'ignores managed identities and disabled applications' {
        $sp = { param($Type, $Enabled) [pscustomobject]@{ id = 's'; appId = 'a'; displayName = 'x'; accountEnabled = $Enabled; servicePrincipalType = $Type; preferredSingleSignOnMode = $null; preferredTokenSigningKeyThumbprint = $null; passwordCredentials = @(); keyCredentials = @(New-Credential '2027-01-20') } }
        $r = Get-Report @{ servicePrincipals = @((& $sp 'ManagedIdentity' $true), (& $sp 'Application' $false), (& $sp 'Application' $true)) }
        $r.act.Count | Should -Be 1
    }
    It 'shows a certificate and the password of its key as one thing' {
        $id = 'AB' * 20
        $r = Get-Report @{ applications = @(New-App (New-Credential '2027-01-20' -Custom $id) (New-Credential '2027-01-20' -Custom $id)) }
        @($r.act | ForEach-Object { $_.kind }) -join ',' | Should -Be 'App certificate'
        (Get-Report @{ applications = @(New-App (New-Credential '2027-01-20') (New-Credential '2027-01-20')) }).act.Count | Should -Be 2
    }
    It 'trusts the program that renews a 90-day certificate, until it is late' {
        (Get-Report @{ applications = @(New-App @() (New-Credential '2027-01-29' -Start '2026-10-31')) }).act.Count | Should -Be 0
        (Get-Report @{ applications = @(New-App @() (New-Credential '2027-01-15' -Start '2026-10-17')) }).act[0].action | Should -BeLike 'Automatic renewal is late*'
        (Get-Report @{ applications = @(New-App (New-Credential '2027-01-29' -Start '2026-10-31')) }).act.Count | Should -Be 1     # secrets are renewed by hand
    }
    It 'always warns before the last credential of an application ends' {
        # Checked against a simple definition: the application stops when its last valid credential ends
        $random = [Random]::new(11)
        foreach ($i in 1..400) {
            $list = @(1..$random.Next(1, 6) | ForEach-Object {
                $start = $Now.AddDays($random.Next(-700, 60)); New-Credential $start.AddDays($random.Next(30, 800)).ToString('yyyy-MM-dd') $start.ToString('yyyy-MM-dd')
            })
            $valid = @($list | Where-Object { [datetime]$_.startDateTime -le $Now })
            if (-not $valid) { continue }
            $stops = @($valid | ForEach-Object { $_.endDateTime.Substring(0, 10) } | Sort-Object)[-1]
            $r = Get-Report @{ applications = @(New-App $list) } 3650
            $shown = @(@($r.expired) + @($r.act) + @($r.later) + @($r.old) | Where-Object { $_ } | ForEach-Object { $_.date } | Sort-Object)
            $shown -contains $stops | Should -BeTrue -Because "case $i stops on $stops, shown: $shown"
            foreach ($gone in $r.replaced) { $gone.date -lt $stops | Should -BeTrue -Because "case $i" }
        }
    }
}

Describe 'SAML certificates' {
    BeforeAll {
        function New-Saml($Pairs, [string]$Active) {
            $keys = @(foreach ($p in $Pairs) { foreach ($n in 1, 2) { New-Credential $p[1] -Custom ([Convert]::ToBase64String([byte[]]@(1..20 | ForEach-Object { $p[0] }))) } })
            [pscustomobject]@{ id = 's'; appId = 'a'; displayName = 'Portal'; accountEnabled = $true; servicePrincipalType = 'Application'; preferredSingleSignOnMode = 'saml'; preferredTokenSigningKeyThumbprint = $Active; passwordCredentials = @(); keyCredentials = $keys }
        }
    }
    It 'shows one item for a certificate stored several times' {
        (Get-Report @{ servicePrincipals = @(New-Saml @(, @(1, '2027-02-01')) ('01' * 20)) }).act.Count | Should -Be 1
    }
    It 'follows the active certificate and says when a new one waits' {
        $r = Get-Report @{ servicePrincipals = @(New-Saml @(@(1, '2027-02-01'), @(2, '2029-02-01')) ('01' * 20)) }
        $r.act.Count | Should -Be 1
        $r.act[0].action | Should -BeLike 'A new certificate is ready (valid until 2029-02-01) but not active*'
        $r = Get-Report @{ servicePrincipals = @(New-Saml @(@(1, '2027-02-01'), @(2, '2029-02-01')) ('02' * 20)) }
        $r.act.Count | Should -Be 0
        $r.beyond | Should -Be 1
    }
}

Describe 'Other Microsoft 365 dates' {
    It 'skips roles activated for a few hours and permanent ones' {
        $role = { param($Type, $End) [pscustomobject]@{ principalId = 'p'; roleDefinitionId = 'r'; directoryScopeId = '/'; assignmentType = $Type; endDateTime = $End; principal = [pscustomobject]@{ displayName = 'Ann' }; roleDefinition = [pscustomobject]@{ displayName = 'Reader' } } }
        $r = Get-Report @{ activeRoles = @((& $role 'Activated' '2027-01-04T08:00:00Z'), (& $role 'Assigned' $null), (& $role 'Assigned' '2027-01-10T00:00:00Z')) }
        $r.act.Count | Should -Be 1
        $r.act[0].name | Should -Be 'Ann: Reader'
    }
    It 'reads the certificates of a federated domain' {
        $old = New-TestCertificate 'sts.contoso.com' -ToDays 10
        $new = New-TestCertificate 'sts.contoso.com' -ToDays 300
        $script:Now = [datetime]::UtcNow
        try {
            $text = { param($C) [Convert]::ToBase64String($C.Export('Cert')) }
            (Get-Report @{ federation = @([pscustomobject]@{ domain = 'contoso.com'; signingCertificate = & $text $old; nextSigningCertificate = $null }) }).act.Count | Should -Be 1
            (Get-Report @{ federation = @([pscustomobject]@{ domain = 'contoso.com'; signingCertificate = & $text $old; nextSigningCertificate = & $text $new }) }).replaced.Count | Should -Be 1
            (Get-Report @{ federation = @([pscustomobject]@{ domain = 'contoso.com'; signingCertificate = 'broken'; nextSigningCertificate = $null }) }).missing.Count | Should -Be 1
        } finally { $script:Now = [datetime]::SpecifyKind([datetime]'2027-01-04', 'Utc') }
    }
}

Describe 'Reading Microsoft Graph' {
    BeforeAll {
        function Invoke-HogGraph([string]$Url) {
            $script:Asked.Add($Url)
            switch -Wildcard ($Url) {
                '*page2*' { '{"value":[{"id":"2","appId":"a2","displayName":"Two","passwordCredentials":[{"keyId":"k2","endDateTime":"2027-01-20T00:00:00Z"}],"keyCredentials":[]}]}'; return }
                '*/applications*' { '{"@odata.nextLink":"https://graph.microsoft.com/v1.0/applications?page2","value":[{"id":"1","appId":"a1","displayName":"One","passwordCredentials":[],"keyCredentials":[]}]}'; return }
                '*/subscriptions' { throw 'Response status code does not indicate success: 403 (Forbidden).' }
                '*federationConfiguration' { '{"value":[{"signingCertificate":"AAAA"}]}'; return }
                '*/domains' { '{"value":[{"id":"fed.example","authenticationType":"Federated","isVerified":true},{"id":"b.example","authenticationType":"Managed","isVerified":true}]}'; return }
                '*applePush*' { '{"id":"1","appleIdentifier":"it@contoso.com","expirationDateTime":"2027-01-30T00:00:00Z"}'; return }
                '*vppTokens*' { throw 'Response status code does not indicate success: 400 (Bad Request).' }
                default { '{"value":[]}' }
            }
        }
    }
    BeforeEach { $script:Asked = [Collections.Generic.List[string]]::new() }

    It 'follows the pages, survives errors and says what is missing' {
        $data = Read-HogTenant $false
        $data = ConvertFrom-Json (ConvertTo-Json $data -Depth 20)                  # as saved and read back
        $result = New-HogResult
        Add-HogTenant $result $data $Now
        $r = New-HogReport $result $Now 365
        @($r.act | ForEach-Object { $_.name }) -join ',' | Should -Be 'Two,Apple push certificate'
        ($r.missing | Where-Object { $_.what -like '*Subscriptions' }).why | Should -BeLike 'access denied*'
        ($r.missing | Where-Object { $_.what -like '*Apple app*' }).why | Should -BeLike 'not available*'
        @($Asked | Where-Object { $_ -like '*b.example*' }).Count | Should -Be 0
        @($Asked | Where-Object { $_ -like '*SignInActivities' }).Count | Should -Be 0
    }
    It 'tells a push certificate that was never created from one it could not read' {
        $check = {
            param($Answers, $Why)
            $result = New-HogResult
            Add-HogTenant $result ([pscustomobject]@{ answers = [pscustomobject]$Answers; failed = [pscustomobject]@{ applePush = $Why } }) $Now
            $result.missing.Count
        }
        & $check @{ appleApps = @() } 'not available in this tenant' | Should -Be 0
        & $check @{} 'not available in this tenant' | Should -Be 1
        & $check @{ appleApps = @() } 'access denied' | Should -Be 1
    }
    It 'asks for the last use only on request' {
        $null = Read-HogTenant $true
        @($Asked | Where-Object { $_ -like '*appCredentialSignInActivities' }).Count | Should -Be 1
    }
    It 'refuses to follow a link outside Microsoft Graph' {
        function Invoke-HogGraph([string]$Url) { $null = $Url; '{"@odata.nextLink":"https://evil.example/","value":[]}' }
        { @(Get-HogGraph 'v1.0/domains') } | Should -Throw '*Unexpected address*'
    }
    It 'requests only read permissions' {
        foreach ($area in $HogAreas) { $area.scope | Should -Match '\.Read\.(All|Directory)$' }
    }
}

Describe 'Certificates on servers' {
    BeforeAll { $script:Servers = [Collections.Generic.List[object]]::new() }
    AfterAll { foreach ($s in $Servers) { $s.Dispose() } }

    It 'reads the date, and knows a certificate that renews itself: <Life> days, <Left> left -> <Status>' -TestCases @(
        @{ Life = 365; Left = 25; Status = 'act' }, @{ Life = 365; Left = 60; Status = 'later' }
        @{ Life = 365; Left = -900; Status = 'expired' }
        @{ Life = 90; Left = 25; Status = 'later' }, @{ Life = 90; Left = 10; Status = 'act' }, @{ Life = 365; Left = -5; Status = 'expired' }
    ) {
        $server = [FakeServer]::new('tls', '', (New-TestCertificate '127.0.0.1' -FromDays ($Left - $Life) -ToDays $Left))
        $Servers.Add($server)
        $result = New-HogResult
        Add-HogSite $result @(@{ host = '127.0.0.1'; port = $server.Port; name = 'x'; owner = '' }) 3000
        $r = New-HogReport $result ([datetime]::UtcNow) 365
        @($r.$Status).Count | Should -Be 1
    }
    It 'speaks to mail servers' {
        $server = [FakeServer]::new('smtp', '', (New-TestCertificate 'mail.contoso.com' -ToDays 20))
        $Servers.Add($server)
        (Read-HogCertificate '127.0.0.1' $server.Port 3000 $true).subject | Should -Be 'mail.contoso.com'
    }
    It 'lists the servers it could not read' {
        $silent = [FakeServer]::new('silent', '', $null)
        $Servers.Add($silent)
        $result = New-HogResult
        Add-HogSite $result @(@{ host = '127.0.0.1'; port = 1; name = 'closed'; owner = '' }, @{ host = 'nosuch.invalid'; port = 443; name = 'unknown'; owner = '' }, @{ host = '127.0.0.1'; port = $silent.Port; name = 'silent'; owner = '' }) 3000
        $result.items.Count | Should -Be 0
        $result.missing.Count | Should -Be 3
    }
}

Describe 'Domains' {
    BeforeAll {
        function Invoke-HogWeb([string]$Url) {
            switch -Wildcard ($Url) {
                '*data.iana.org*' { '{"services":[[["com","uk"],["https://rdap.example/"]]]}' | ConvertFrom-Json; return }
                '*/domain/contoso.co.uk' { '{"events":[{"eventAction":"registration","eventDate":"2001-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":"2027-01-20T00:00:00Z"}]}' | ConvertFrom-Json; return }
                '*/domain/nodate.com' { '{"events":[]}' | ConvertFrom-Json; return }
                default { $e = [Exception]::new('404'); $e | Add-Member Response ([pscustomobject]@{ StatusCode = 404 }); throw $e }
            }
        }
        function Invoke-HogWhois([string]$Server, [string]$Question) {
            switch ("$Server $Question") {
                'whois.iana.org it' { "domain: IT`
whois:        whois.nic.it`
" }
                'whois.iana.org eu' { "domain: EU`
whois:        whois.eu`
" }
                'whois.iana.org zz' { throw 'no answer' }
                'whois.nic.it contoso.it' { "Domain:             contoso.it`
Created:            2010-01-01 10:00:00`
Expire Date:        2027-01-25`
" }
                default { "Status: AVAILABLE`
" }
            }
        }
    }
    It 'finds the registered name above a subdomain and explains the rest' {
        $result = New-HogResult
        Add-HogDomain $result @(@{ name = 'mail.contoso.co.uk'; owner = '' }, @{ name = 'nodate.com'; owner = '' }, @{ name = 'www.contoso.it'; owner = '' }, @{ name = 'gone.com'; owner = '' }, @{ name = 'contoso.eu'; owner = '' }, @{ name = 'contoso.zz'; owner = '' })
        @($result.items | ForEach-Object { "$($_.name) $($_.date.ToString('yyyy-MM-dd'))" }) -join ', ' | Should -Be 'contoso.co.uk 2027-01-20, contoso.it 2027-01-25'
        $result.missing.Count | Should -Be 4
        ($result.missing | Where-Object { $_.what -eq 'contoso.eu' }).why | Should -BeLike '*add the date to your list'
        ($result.missing | Where-Object { $_.what -eq 'contoso.zz' }).why | Should -BeLike 'the registry did not answer*'
    }
    It 'reads a whois date only when it is clear: <Text>' -TestCases @(
        @{ Text = 'Expire Date: 2027-04-21'; Date = '2027-04-21' }, @{ Text = '   Registry Expiry Date: 2027-04-21T04:00:00Z'; Date = '2027-04-21' }
        @{ Text = 'expires: 21-Apr-2027'; Date = '2027-04-21' }, @{ Text = 'Expiry: 04/05/2027'; Date = '' }, @{ Text = 'Created: 2020-01-01'; Date = '' }
    ) {
        $found = Get-HogWhoisDate "Domain: x`
$Text`
"
        $(if ($found) { $found.ToString('yyyy-MM-dd') } else { '' }) | Should -Be $Date
    }
}

Describe 'Your list' {
    It 'accepts commas and semicolons' {
        $file = Join-Path $TestDrive 'l.csv'
        [IO.File]::WriteAllText($file, "Type;Name;Date;Owner;NoticeDays`r`ndate;Support, gold;2027-03-31;IT;60`r`nsite;www.contoso.com;;Web;`r`n;;;;`r`n")
        $rows = @(Read-HogList $file)
        $rows.Count | Should -Be 2
        $rows[0].name | Should -Be 'Support, gold'
        $rows[0].date.ToString('yyyy-MM-dd') | Should -Be '2027-03-31'
    }
    It 'explains what is wrong: <Row>' -TestCases @(@{ Row = 'date,x,31/03/2027,,' }, @{ Row = 'thing,x,,,' }, @{ Row = 'date,,2027-01-01,,' }, @{ Row = 'date,x,2027-01-01,,soon' }) {
        $file = Join-Path $TestDrive 'bad.csv'
        [IO.File]::WriteAllText($file, "Type,Name,Date,Owner,NoticeDays`n$Row`n")
        { Read-HogList $file } | Should -Throw 'Row 2 of the list*'
    }
}

Describe 'Output' {
    BeforeAll {
        $script:Nasty = "<script>x</script>, `"a`"; \ " + ([string][char]0xE9 * 80)
        $result = New-HogResult
        $result.items.Add((New-HogItem 'Your list' $Nasty $Nasty $Now.AddDays(5) 30 $Nasty $Nasty "line`nbreak" 'javascript:alert(1)'))
        Add-HogMissing $result $Nasty $Nasty
        $script:Report = New-HogReport $result $Now 365
    }
    It 'escapes everything in the HTML report' {
        $html = ConvertTo-HogHtml $Report
        $html | Should -Not -Match '<script|javascript:'
        $html | Should -Match "default-src 'none'"
    }
    It 'writes a calendar with short lines, stable identifiers and all-day events' {
        $one = ConvertTo-HogCalendar $Report $Now
        $two = ConvertTo-HogCalendar $Report $Now.AddDays(1)
        foreach ($line in $one -split "`r`n") { [Text.Encoding]::UTF8.GetByteCount($line) | Should -BeLessThan 76 }
        @([regex]::Matches($one, 'UID:.*') | ForEach-Object { $_.Value }) -join '' | Should -Be (@([regex]::Matches($two, 'UID:.*') | ForEach-Object { $_.Value }) -join '')
        @([regex]::Matches($one, 'BEGIN:VEVENT')).Count | Should -Be 2
        $one | Should -Match 'DTSTART;VALUE=DATE:20270109'
        $one | Should -Match 'DTSTART;VALUE=DATE:20261210'
    }
    It 'returns 2 and one line when it cannot run: <Arguments>' -TestCases @(
        @{ Arguments = @() }, @{ Arguments = @('-Site', 'bad:0') }, @{ Arguments = @('-List', 'missing.csv') }, @{ Arguments = @('-GraphFile', 'x', '-Microsoft365') }
    ) {
        $ErrorActionPreference = 'Continue'
        $text = & $Shell -NoProfile -ExecutionPolicy Bypass -File $HogFile @Arguments 2>&1
        $LASTEXITCODE | Should -Be 2
        "$text" | Should -Match '^groundhog: '
    }
}
