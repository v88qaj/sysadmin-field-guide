<#
.SYNOPSIS
    One calendar for everything that expires.

.DESCRIPTION
    Reads the expiry dates of web and mail certificates, domain registrations, local certificates and
    Microsoft 365 (app secrets and certificates, SAML signing certificates, subscriptions, Apple tokens,
    time-limited admin roles), adds the dates you keep by hand, and says what to renew now.

    Groundhog changes nothing. What it could not read is listed in the report, never left out in silence.

.PARAMETER Site
    Servers whose certificate to read: host, host:port or https://host. Ports 25 and 587 use STARTTLS.

.PARAMETER Domain
    Domain names whose registration to look up.

.PARAMETER List
    CSV file with the columns Type, Name, Date, Owner, NoticeDays. Type is site, domain or date.
    Rows of type date are your own: contracts, warranties, licences.

.PARAMETER LocalCertificates
    Read the certificates in the computer store of this machine.

.PARAMETER Microsoft365
    Read the tenant through Microsoft Graph, with read-only permissions. Needs the module Microsoft.Graph.Authentication.
    An existing Connect-MgGraph session is used as it is.

.PARAMETER LastUse
    With -Microsoft365, also read when each app credential was last used. Needs the permission AuditLog.Read.All.

.PARAMETER SaveGraph
    Save what was read from Microsoft 365 to this file, to analyse it later or elsewhere with -GraphFile.

.PARAMETER GraphFile
    Use a file written by -SaveGraph instead of connecting.

.PARAMETER Days
    How far ahead to look. Default: 365.

.PARAMETER Today
    Pretend that today is this date, for example to see what expires while you are away.

.PARAMETER Html
    Write an HTML report to this file.

.PARAMETER Calendar
    Write an iCalendar file (.ics) for Outlook or any other calendar.

.PARAMETER Json
    Write the results as JSON to this file.

.PARAMETER PassThru
    Return the results as an object.

.EXAMPLE
    .\Groundhog.ps1 -Site www.contoso.com, mail.contoso.com:25 -Domain contoso.com

.EXAMPLE
    .\Groundhog.ps1 -Microsoft365 -List C:\Scripts\groundhog\list.csv -Html C:\Scripts\groundhog\report.html -Calendar C:\Scripts\groundhog\expiry.ics
#>
#Requires -Version 5.1
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Coloured text for the person at the console; -PassThru and -Json are for programs.')]
[CmdletBinding()]
param(
    [string[]]$Site,
    [string[]]$Domain,
    [string]$List,
    [switch]$LocalCertificates,
    [switch]$Microsoft365,
    [switch]$LastUse,
    [string]$SaveGraph,
    [string]$GraphFile,
    [ValidateRange(1, 3650)]
    [int]$Days = 365,
    [datetime]$Today,
    [string]$Html,
    [string]$Calendar,
    [string]$Json,
    [switch]$PassThru
)

$HogVersion = '0.1.1'

# --------------------------------------------------------------------------
# 1. Items: one thing that expires
# --------------------------------------------------------------------------

# Id identifies the thing across runs, so that a calendar entry is updated rather than duplicated
function New-HogItem([string]$Kind, [string]$Id, [string]$Name, [datetime]$Date, [int]$Notice, [string]$Owner, [string]$Detail, [string]$Action, [string]$Link) {
    @{ kind = $Kind; id = "$Kind|$Id"; name = $Name; date = $Date; notice = $Notice; owner = $Owner; detail = $Detail; action = $Action; link = $Link; replaced = ''; lastUse = ''; status = '' }
}

function New-HogResult { @{ items = [Collections.Generic.List[object]]::new(); missing = [Collections.Generic.List[object]]::new(); sources = [Collections.Generic.List[string]]::new() } }

function Add-HogMissing($Result, [string]$What, [string]$Why) { $Result.missing.Add([pscustomobject]@{ what = $What; why = $Why }) }

# Dates arrive as text in Windows PowerShell and already converted in PowerShell 7
function ConvertTo-HogDate($Value) {
    if ($null -eq $Value -or "$Value" -eq '') { return }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $styles = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    $date = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [cultureinfo]::InvariantCulture, $styles, [ref]$date) -and $date.Year -gt 1970) { $date }
}

function Get-HogProperty($Object, [string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name }
}

# --------------------------------------------------------------------------
# 2. Certificates on servers
# --------------------------------------------------------------------------

function ConvertTo-HogSite([string]$Text) {
    $match = [regex]::Match($Text.Trim(), '^(?:https?://)?(?<host>\[[0-9a-f:.]+\]|[^\s/:\[\]]+)(?::(?<port>\d{1,5}))?(?:[/?#]\S*)?$', 'IgnoreCase')
    $port = if ($match.Groups['port'].Success) { [int]$match.Groups['port'].Value } else { 443 }
    $name = $match.Groups['host'].Value.Trim('[', ']').TrimEnd('.').ToLowerInvariant()
    if (-not $match.Success -or $port -lt 1 -or $port -gt 65535 -or [uri]::CheckHostName($name) -eq 'Unknown') { throw "'$Text' is not a valid server. Use host, host:port or https://host" }
    @{ host = $name; port = $port; name = if ($port -eq 443) { $name } else { "${name}:$port" } }
}

# Runs in a parallel runspace. The certificate is accepted whatever its state, and nothing is sent after the handshake.
function Read-HogCertificate([string]$HostName, [int]$Port, [int]$TimeoutMs, [bool]$Mail = ($Port -in 25, 587)) {
    $answer = @{ error = '' }
    $client = [Net.Sockets.TcpClient]::new()
    $ssl = $null
    try {
        $task = $client.ConnectAsync($HostName, $Port)
        if (-not $task.Wait($TimeoutMs)) { $answer.error = 'no answer'; return $answer }
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMs
        $stream.WriteTimeout = $TimeoutMs
        if ($Mail) {
            # Mail servers start in clear text and switch to TLS on request
            $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::ASCII, $false, 1024, $true)
            $read = { do { $line = $reader.ReadLine() } while ($line -and $line.Length -gt 3 -and $line[3] -eq '-'); "$line" }
            $say = { param($Text) $bytes = [Text.Encoding]::ASCII.GetBytes("$Text`r`n"); $stream.Write($bytes, 0, $bytes.Length); & $read }
            $null = & $read
            $null = & $say 'EHLO groundhog'
            if ((& $say 'STARTTLS') -notlike '220*') { $answer.error = 'the mail server does not offer STARTTLS'; return $answer }
        }
        $callback = [Net.Security.RemoteCertificateValidationCallback] {
            param($unused, $certificate, $chain, $errors)
            $null = $unused, $errors
            if ($certificate) {
                $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate)
                $answer.from = $leaf.NotBefore.ToUniversalTime()
                $answer.to = $leaf.NotAfter.ToUniversalTime()
                $answer.issuer = $leaf.GetNameInfo('SimpleName', $true)
                $answer.subject = $leaf.GetNameInfo('SimpleName', $false)
                $answer.thumbprint = $leaf.Thumbprint
                # An intermediate certificate that ends before the server certificate breaks the site just the same
                for ($i = 1; $chain -and $i -lt $chain.ChainElements.Count - 1; $i++) {
                    $one = $chain.ChainElements[$i].Certificate
                    if ($one.NotAfter.ToUniversalTime() -lt $answer.to) { $answer.to = $one.NotAfter.ToUniversalTime(); $answer.weakest = $one.GetNameInfo('SimpleName', $false) }
                }
            }
            $true
        }
        $protocols = [Security.Authentication.SslProtocols]::None
        if ($PSVersionTable.PSEdition -ne 'Core') {
            $value = if ([Environment]::OSVersion.Version.Build -ge 20348) { 3072 -bor 12288 } else { 3072 }
            $protocols = [Enum]::ToObject([Security.Authentication.SslProtocols], $value)
        }
        $ssl = [Net.Security.SslStream]::new($stream, $false, $callback)
        $ssl.AuthenticateAsClient($HostName, $null, $protocols, $false)
    } catch {
        if (-not $answer.ContainsKey('to')) {
            $e = $_.Exception
            while ($e.InnerException) { $e = $e.InnerException }
            $answer.error = if ($e -is [Net.Sockets.SocketException]) {
                switch ("$($e.SocketErrorCode)") { 'ConnectionRefused' { 'connection refused' } 'TimedOut' { 'no answer' } { $_ -in 'HostNotFound', 'NoData', 'TryAgain' } { 'name not found' } default { "connection failed ($_)" } }
            } else { 'the server did not complete the TLS handshake' }
        }
    } finally {
        if ($ssl) { $ssl.Dispose() }
        $client.Dispose()
    }
    $answer
}

function Add-HogSite($Result, $Sites, [int]$TimeoutMs = 8000) {
    $session = [initialsessionstate]::CreateDefault2()
    $session.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new('Read-HogCertificate', ${function:Read-HogCertificate}.ToString()))
    $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Min(32, $Sites.Count), $session, $Host)
    $pool.Open()
    try {
        $jobs = @(foreach ($site in $Sites) {
            $shell = [powershell]::Create()
            $shell.RunspacePool = $pool
            $null = $shell.AddCommand('Read-HogCertificate').AddParameters(@{ HostName = $site.host; Port = $site.port; TimeoutMs = $TimeoutMs })
            @{ site = $site; shell = $shell; handle = $shell.BeginInvoke() }
        })
        foreach ($job in $jobs) {
            $answer = @($job.shell.EndInvoke($job.handle))[-1]
            $job.shell.Dispose()
            $site = $job.site
            if ($answer.error -or -not $answer.ContainsKey('to')) { Add-HogMissing $Result $site.name "$(if ($answer.error) { $answer.error } else { 'no certificate received' })"; continue }
            $life = ($answer.to - $answer.from).TotalDays
            $action = 'Renew the certificate and install it on the server.'
            $notice = 30
            if ($life -le 100) {
                # So short a life means automatic renewal, which works well before the end: worry only when it is late
                $notice = [Math]::Max(1, [int][Math]::Floor($life * 0.2))
                $action = 'Automatic renewal is late: check the renewal client on the server.'
            }
            $detail = "Issued by $($answer.issuer)"
            if ($answer.ContainsKey('weakest')) { $detail = "The intermediate certificate `"$($answer.weakest)`" ends first"; $action = 'Install the current intermediate certificate on the server.' }
            if ($site.ContainsKey('notice') -and $site.notice) { $notice = $site.notice }
            $Result.items.Add((New-HogItem 'Server certificate' $site.name $site.name $answer.to $notice $site.owner $detail $action ''))
        }
    } finally { $pool.Dispose() }
    $Result.sources.Add("$($Sites.Count) server$(if ($Sites.Count -ne 1) { 's' })")
}

# --------------------------------------------------------------------------
# 3. Domain registrations, through RDAP, and through whois for the registries that do not have it
# --------------------------------------------------------------------------

function Invoke-HogWeb([string]$Url) {
    if ($PSVersionTable.PSEdition -ne 'Core') { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 }
    $answer = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 20 -Headers @{ Accept = 'application/rdap+json, application/json' }
    $text = if ($answer.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($answer.Content) } else { $answer.Content }
    ConvertFrom-Json $text
}

# One whois question: a line of text over TCP port 43
function Invoke-HogWhois([string]$Server, [string]$Question) {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        if (-not $client.ConnectAsync($Server, 43).Wait(8000)) { throw 'no answer' }
        $stream = $client.GetStream()
        $stream.ReadTimeout = 8000
        $bytes = [Text.Encoding]::ASCII.GetBytes("$Question`r`n")
        $stream.Write($bytes, 0, $bytes.Length)
        [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8).ReadToEnd()
    } finally { $client.Dispose() }
}

# Whois answers are free text. Only dates that can be read in one way are accepted.
function Get-HogWhoisDate([string]$Text) {
    $match = [regex]::Match($Text, '(?im)^\s*[^:\r\n]*(?:expir|renewal date|paid-till)[^:\r\n]*:\s*(\d{4}-\d\d-\d\d|\d{1,2}-[a-z]{3}-\d{4})')
    $date = [datetime]::MinValue
    if ($match.Success -and [datetime]::TryParseExact($match.Groups[1].Value, [string[]]('yyyy-MM-dd', 'd-MMM-yyyy'), [cultureinfo]::InvariantCulture, 'AssumeUniversal, AdjustToUniversal', [ref]$date)) { $date }
}

function Add-HogDomain($Result, $Domains) {
    $registries = $null
    try { $registries = (Invoke-HogWeb 'https://data.iana.org/rdap/dns.json').services } catch { Write-Verbose "RDAP list: $_" }
    $whois = @{}
    foreach ($d in $Domains) {
        $name = $d.name.Trim().TrimEnd('.').ToLowerInvariant()
        $top = $name.Split('.')[-1]
        $noDate = "the .$top registry does not publish expiry dates: add the date to your list"
        $why = ''
        $date = $null
        $registered = $name
        $server = ''
        foreach ($entry in $registries) { if ($top -in $entry[0]) { $server = @($entry[1] | Where-Object { $_ -like 'https://*' })[0]; break } }
        if ($server) {
            $why = 'the registry does not know this domain'
            # mail.contoso.co.uk is registered as contoso.co.uk: remove a label at a time
            for ($try = $name; $try.Contains('.'); $try = $try.Substring($try.IndexOf('.') + 1)) {
                try { $found = Invoke-HogWeb "$($server.TrimEnd('/'))/domain/$try" } catch {
                    $response = Get-HogProperty $_.Exception 'Response'
                    if (-not $response -or [int]$response.StatusCode -ne 404) { $why = 'the registry did not answer'; break }
                    continue
                }
                $registered = $try
                $expiry = @(Get-HogProperty $found 'events' | Where-Object { $_ -and $_.eventAction -eq 'expiration' })[0]
                if ($expiry) { $date = ConvertTo-HogDate $expiry.eventDate }
                $why = $noDate
                break
            }
        } else {
            $why = $noDate
            try {
                if (-not $whois.ContainsKey($top)) {
                    $refer = [regex]::Match((Invoke-HogWhois 'whois.iana.org' $top), '(?im)^whois:\s*([a-z0-9.-]+)')
                    $whois[$top] = if ($refer.Success) { $refer.Groups[1].Value } else { '' }
                }
                for ($try = $name; $whois[$top] -and $try.Contains('.') -and -not $date; $try = $try.Substring($try.IndexOf('.') + 1)) {
                    $date = Get-HogWhoisDate (Invoke-HogWhois $whois[$top] $try)
                    if ($date) { $registered = $try }
                }
            } catch { $why = 'the registry did not answer (whois, TCP port 43)' }
        }
        if (-not $date) { Add-HogMissing $Result $name $why; continue }
        $notice = if ($d.ContainsKey('notice') -and $d.notice) { $d.notice } else { 30 }
        $Result.items.Add((New-HogItem 'Domain' $registered $registered $date $notice $d.owner 'Domain registration' 'Check that automatic renewal is on and that the payment method is valid.' ''))
    }
    $Result.sources.Add("$($Domains.Count) domain$(if ($Domains.Count -ne 1) { 's' })")
}

# --------------------------------------------------------------------------
# 4. This computer, and the dates kept by hand
# --------------------------------------------------------------------------

function Add-HogLocalCertificate($Result, [datetime]$Now) {
    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { Add-HogMissing $Result 'Certificates of this computer' 'only available on Windows'; return }
    $all = @(foreach ($store in 'My', 'WebHosting') {
        if (Test-Path "Cert:\LocalMachine\$store") { Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509Certificate2] } }
    })
    foreach ($one in $all) {
        $name = $one.GetNameInfo('SimpleName', $false)
        $item = New-HogItem 'Local certificate' $one.Thumbprint $name $one.NotAfter.ToUniversalTime() 30 '' "On $([Environment]::MachineName), issued by $($one.GetNameInfo('SimpleName', $true)), thumbprint $($one.Thumbprint)" 'Renew it, then select the new certificate in the services that use it.' ''
        $newer = @($all | Where-Object { $_.Subject -eq $one.Subject -and $_.NotAfter -gt $one.NotAfter.AddDays(7) -and $_.NotBefore.ToUniversalTime() -le $Now } | Sort-Object NotAfter -Descending)
        if ($newer) { $item.replaced = "a newer one is valid until $($newer[0].NotAfter.ToString('yyyy-MM-dd'))" }
        $Result.items.Add($item)
    }
    $Result.sources.Add('certificates of this computer')
}

function Read-HogList([string]$Path) {
    $first = [IO.File]::ReadAllLines($Path) | Select-Object -First 1
    $separator = if ("$first".Split(';').Count -gt "$first".Split(',').Count) { ';' } else { ',' }     # Excel uses ; in many languages
    $number = 1
    foreach ($row in Import-Csv -LiteralPath $Path -Delimiter $separator -Encoding UTF8) {
        $number++
        $get = { param($Name) "$(Get-HogProperty $row $Name)".Trim() }
        $type = (& $get 'Type').ToLowerInvariant()
        $name = & $get 'Name'
        if (-not $type -and -not $name) { continue }
        if ($type -notin 'site', 'domain', 'date') { throw "Row $number of the list: the type '$type' is not site, domain or date." }
        if (-not $name) { throw "Row $number of the list has no name." }
        $notice = 0
        $text = & $get 'NoticeDays'
        if ($text -and (-not [int]::TryParse($text, [ref]$notice) -or $notice -lt 0)) { throw "Row $number of the list: '$text' is not a number of days." }
        $entry = @{ type = $type; name = $name; owner = & $get 'Owner'; notice = $notice }
        if ($type -eq 'date') {
            $date = [datetime]::MinValue
            if (-not [datetime]::TryParseExact((& $get 'Date'), 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, 'AssumeUniversal, AdjustToUniversal', [ref]$date)) { throw "Row $number of the list: '$(& $get 'Date')' is not a date. Write it as 2027-03-31." }
            $entry.date = $date
        }
        $entry
    }
}

# --------------------------------------------------------------------------
# 5. Microsoft 365. Reading and understanding are separate, so that saved data can be analysed later.
# --------------------------------------------------------------------------

$HogAreas = @(
    @{ name = 'applications'; label = 'App registrations'; scope = 'Application.Read.All'; path = 'v1.0/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials&$expand=owners($select=id,displayName,userPrincipalName)' }
    @{ name = 'servicePrincipals'; label = 'Enterprise applications'; scope = 'Application.Read.All'; path = 'v1.0/servicePrincipals?$select=id,appId,displayName,accountEnabled,servicePrincipalType,preferredSingleSignOnMode,preferredTokenSigningKeyThumbprint,passwordCredentials,keyCredentials' }
    @{ name = 'domains'; label = 'Domains'; scope = 'Domain.Read.All'; path = 'v1.0/domains' }
    @{ name = 'subscriptions'; label = 'Subscriptions'; scope = 'Organization.Read.All'; path = 'v1.0/directory/subscriptions' }
    @{ name = 'eligibleRoles'; label = 'Eligible admin roles'; scope = 'RoleEligibilitySchedule.Read.Directory'; path = 'v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal,roleDefinition' }
    @{ name = 'activeRoles'; label = 'Active admin roles'; scope = 'RoleAssignmentSchedule.Read.Directory'; path = 'v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal,roleDefinition' }
    @{ name = 'applePush'; label = 'Apple push certificate'; scope = 'DeviceManagementServiceConfig.Read.All'; path = 'v1.0/deviceManagement/applePushNotificationCertificate' }
    @{ name = 'appleEnrollment'; label = 'Apple enrolment tokens'; scope = 'DeviceManagementServiceConfig.Read.All'; path = 'beta/deviceManagement/depOnboardingSettings' }
    @{ name = 'appleApps'; label = 'Apple app purchase tokens'; scope = 'DeviceManagementApps.Read.All'; path = 'v1.0/deviceAppManagement/vppTokens' }
    @{ name = 'credentialUse'; label = 'Last use of credentials'; scope = 'AuditLog.Read.All'; path = 'beta/reports/appCredentialSignInActivities' }
)

# One request to Graph, as text, so that both PowerShell versions see the same thing. Replaced in the tests.
function Invoke-HogGraph([string]$Url) { Invoke-MgGraphRequest -Method GET -Uri $Url -OutputType Json -ErrorAction Stop }

# Read every page of a collection, or a single object
function Get-HogGraph([string]$Path) {
    $url = "https://graph.microsoft.com/$Path"
    while ($url) {
        $page = ConvertFrom-Json (Invoke-HogGraph $url)
        if ($page.PSObject.Properties['value'] -and $page.value -isnot [string]) { $page.value } else { $page }
        $url = Get-HogProperty $page '@odata.nextLink'
        if ($url -and $url -notlike 'https://graph.microsoft.com/*') { throw 'Unexpected address in the response.' }
    }
}

function Read-HogTenant([bool]$LastUse) {
    $answers = [ordered]@{}
    $failed = [ordered]@{}
    foreach ($area in $HogAreas) {
        if ($area.name -eq 'credentialUse' -and -not $LastUse) { continue }
        Write-Verbose "Reading $($area.label)"
        try { $answers[$area.name] = @(Get-HogGraph $area.path) } catch { $failed[$area.name] = Get-HogGraphError $_ }
    }
    if ($answers.Contains('domains')) {
        $answers.federation = @(foreach ($d in $answers.domains) {
            if ((Get-HogProperty $d 'authenticationType') -ne 'Federated') { continue }
            try { foreach ($f in Get-HogGraph "v1.0/domains/$($d.id)/federationConfiguration") { [pscustomobject]@{ domain = $d.id; signingCertificate = Get-HogProperty $f 'signingCertificate'; nextSigningCertificate = Get-HogProperty $f 'nextSigningCertificate' } } }
            catch { $failed["federation of $($d.id)"] = Get-HogGraphError $_ }
        })
    }
    [pscustomobject]@{ tool = 'Groundhog'; saved = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); answers = [pscustomobject]$answers; failed = [pscustomobject]$failed }
}

# Say what is missing in words. Graph answers with long blocks of text.
function Get-HogGraphError($Problem) {
    $response = Get-HogProperty $Problem.Exception 'Response'
    $code = if ($response) { [int]$response.StatusCode } else { 0 }
    if (-not $code -and "$($Problem.Exception.Message)" -match '\b(40[0134]|429|50[0-4])\b') { $code = [int]$Matches[1] }
    switch ($code) {
        { $_ -in 401, 403 } { 'access denied: your account lacks a role, or the permission was not granted' }
        { $_ -in 400, 404 } { 'not available in this tenant (licence or service missing)' }
        429 { 'Microsoft Graph asked to slow down: try again later' }
        default { "error$(if ($code) { " $code" }): $(("$($Problem.Exception.Message)" -split "`n")[0].Trim())" }
    }
}

function Add-HogTenant($Result, $Data, [datetime]$Now) {
    $a = $Data.answers
    $labels = @{}
    foreach ($area in $HogAreas) { $labels[$area.name] = $area.label }
    # Where the other Apple requests get an answer, Intune is there: no push certificate means that none was ever created
    $intune = $a.PSObject.Properties['appleEnrollment'] -or $a.PSObject.Properties['appleApps']
    foreach ($p in $Data.failed.PSObject.Properties) {
        if ($p.Name -eq 'applePush' -and $intune -and $p.Value -like 'not available*') { continue }
        Add-HogMissing $Result "Microsoft 365: $(if ($labels.ContainsKey($p.Name)) { $labels[$p.Name] } else { $p.Name })" $p.Value
    }

    $used = $null
    if ($a.PSObject.Properties['credentialUse']) {
        $used = @{}
        foreach ($u in $a.credentialUse) {
            $date = ConvertTo-HogDate (Get-HogProperty (Get-HogProperty $u 'signInActivity') 'lastSignInDateTime')
            $key = "$(Get-HogProperty $u 'keyId')"
            if ($date -and (-not $used.ContainsKey($key) -or $used[$key] -lt $date)) { $used[$key] = $date }
        }
    }
    foreach ($app in Get-HogProperty $a 'applications') {
        $owners = @(Get-HogProperty $app 'owners' | Where-Object { $_ } | ForEach-Object { $n = Get-HogProperty $_ 'displayName'; if ($n) { $n } else { Get-HogProperty $_ 'userPrincipalName' } } | Where-Object { $_ }) -join ', '
        $link = "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/Credentials/appId/$($app.appId)"
        Add-HogCredential $Result $app 'App' $owners $link $used $Now
    }
    foreach ($sp in Get-HogProperty $a 'servicePrincipals') {
        # Azure renews the credentials of managed identities; a disabled application cannot break
        if ((Get-HogProperty $sp 'servicePrincipalType') -eq 'ManagedIdentity' -or (Get-HogProperty $sp 'accountEnabled') -eq $false) { continue }
        $link = "https://entra.microsoft.com/#view/Microsoft_AAD_IAM/ManagedAppMenuBlade/~/SignOn/objectId/$($sp.id)/appId/$($sp.appId)"
        $active = "$(Get-HogProperty $sp 'preferredTokenSigningKeyThumbprint')"
        if ((Get-HogProperty $sp 'preferredSingleSignOnMode') -eq 'saml' -or $active) { Add-HogSaml $Result $sp $active $link $Now }
        else { Add-HogCredential $Result $sp 'Enterprise app' '' $link $used $Now }
    }
    foreach ($s in Get-HogProperty $a 'subscriptions') {
        $date = ConvertTo-HogDate (Get-HogProperty $s 'nextLifecycleDateTime')
        $state = Get-HogProperty $s 'status'
        if (-not $date -or $state -in 'Deleted', 'LockedOut') { continue }
        $trial = [bool](Get-HogProperty $s 'isTrial')
        $detail = "$($s.totalLicenses) licences$(if ($trial) { ', trial' })$(if ($state -ne 'Enabled') { ", already in the state $state" })"
        $action = if ($trial) { 'Buy it or move the users before it ends.' } else { 'Check in the Microsoft 365 admin center that it renews.' }
        $Result.items.Add((New-HogItem 'Subscription' $s.id $s.skuPartNumber $date 14 '' $detail $action 'https://admin.microsoft.com/#/subscriptions'))
    }
    foreach ($area in 'eligibleRoles', 'activeRoles') {
        foreach ($r in Get-HogProperty $a $area) {
            $date = ConvertTo-HogDate (Get-HogProperty $r 'endDateTime')
            # A role activated for a few hours is not something to renew
            if (-not $date -or (Get-HogProperty $r 'assignmentType') -eq 'Activated') { continue }
            $who = Get-HogProperty (Get-HogProperty $r 'principal') 'displayName'
            $role = Get-HogProperty (Get-HogProperty $r 'roleDefinition') 'displayName'
            if (-not $who) { $who = $r.principalId }
            if (-not $role) { $role = $r.roleDefinitionId }
            $Result.items.Add((New-HogItem 'Admin role' "$area|$($r.principalId)|$($r.roleDefinitionId)|$(Get-HogProperty $r 'directoryScopeId')" "${who}: $role" $date 14 $who "$(if ($area -eq 'eligibleRoles') { 'Eligible' } else { 'Active' }) assignment in PIM" 'Extend it only if it is still needed.' 'https://entra.microsoft.com/#view/Microsoft_Azure_PIMCommon/ResourceMenuBlade/~/roles/resourceId//resourceType/tenant/provider/aadroles'))
        }
    }
    foreach ($p in Get-HogProperty $a 'applePush') {
        $date = ConvertTo-HogDate (Get-HogProperty $p 'expirationDateTime')
        if ($date) { $Result.items.Add((New-HogItem 'Apple' 'push' 'Apple push certificate' $date 30 (Get-HogProperty $p 'appleIdentifier') 'Without it, Intune stops managing every iPhone, iPad and Mac' 'Renew it with the same Apple account: with another one, every device must be enrolled again.' 'https://intune.microsoft.com')) }
    }
    foreach ($t in Get-HogProperty $a 'appleEnrollment') {
        $date = ConvertTo-HogDate (Get-HogProperty $t 'tokenExpirationDateTime')
        if ($date) { $Result.items.Add((New-HogItem 'Apple' "enrolment|$($t.id)" "Apple enrolment token $(Get-HogProperty $t 'tokenName')".Trim() $date 30 (Get-HogProperty $t 'appleIdentifier') 'Automated Device Enrollment' 'Download a new token from Apple Business Manager and upload it to Intune.' 'https://intune.microsoft.com')) }
    }
    foreach ($t in Get-HogProperty $a 'appleApps') {
        $date = ConvertTo-HogDate (Get-HogProperty $t 'expirationDateTime')
        if ($date) { $Result.items.Add((New-HogItem 'Apple' "apps|$($t.id)" "Apple app token $(Get-HogProperty $t 'organizationName')".Trim() $date 30 (Get-HogProperty $t 'appleId') 'Apps bought in volume' 'Download a new token from Apple Business Manager and upload it to Intune.' 'https://intune.microsoft.com')) }
    }
    foreach ($f in Get-HogProperty $a 'federation') {
        $read = { param($Text) if ($Text) { try { ([Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($Text))).NotAfter.ToUniversalTime() } catch { $null } } }
        $date = & $read $f.signingCertificate
        if (-not $date) { Add-HogMissing $Result "Microsoft 365: federation of $($f.domain)" 'the signing certificate cannot be read'; continue }
        $item = New-HogItem 'Federation' $f.domain "Federation of $($f.domain)" $date 45 '' 'Token signing certificate: without it nobody in this domain can sign in' 'Renew it on the federation server, then update the domain in Entra ID.' ''
        $next = & $read $f.nextSigningCertificate
        if ($next -and $next -gt $date.AddDays(7)) { $item.replaced = "the next certificate is already registered, valid until $($next.ToString('yyyy-MM-dd'))" }
        $Result.items.Add($item)
    }
    $Result.sources.Add('Microsoft 365')
}

# Secrets and certificates of one application. A credential matters only if nothing newer took its place.
function Add-HogCredential($Result, $App, [string]$Prefix, [string]$Owner, [string]$Link, $Used, [datetime]$Now) {
    # A certificate that Entra ID created comes with the password of its private key: the two are one thing
    $paired = @(foreach ($c in Get-HogProperty $App 'keyCredentials') { "$(Get-HogProperty $c 'customKeyIdentifier')" }) -ne ''
    $all = @(foreach ($type in 'passwordCredentials', 'keyCredentials') {
        foreach ($c in Get-HogProperty $App $type) {
            if ($type -eq 'passwordCredentials' -and "$(Get-HogProperty $c 'customKeyIdentifier')" -in $paired) { continue }
            $end = ConvertTo-HogDate (Get-HogProperty $c 'endDateTime')
            if ($end) { @{ type = if ($type -eq 'passwordCredentials') { 'secret' } else { 'certificate' }; end = $end; start = ConvertTo-HogDate (Get-HogProperty $c 'startDateTime'); id = "$(Get-HogProperty $c 'keyId')"; label = "$(Get-HogProperty $c 'displayName')" } }
        }
    })
    foreach ($c in $all) {
        $newer = @($all | Where-Object { $_.end -gt $c.end.AddDays(7) -and (-not $_.start -or $_.start -le $Now) } | Sort-Object { $_.end } -Descending)
        $item = New-HogItem "$Prefix $($c.type)" $c.id $App.displayName $c.end 30 $Owner $(if ($c.label) { "`"$($c.label)`"" } else { 'No description' }) "Create a new $($c.type), update the program that uses it, then delete the old one." $Link
        if ($c.type -eq 'certificate' -and $c.start -and ($c.end - $c.start).TotalDays -le 100) {
            # So short a life means that a program renews it, as Microsoft Entra Connect does at 70% of the life
            $item.notice = [Math]::Max(1, [int][Math]::Floor(($c.end - $c.start).TotalDays * 0.2))
            $item.action = 'Automatic renewal is late: check the program that owns it, for example Microsoft Entra Connect.'
        }
        if ($App.displayName -eq 'P2P Server') { $item.action = 'Microsoft creates it for Remote Desktop between joined devices, and normally renews it.'; $item.notice = 7 }
        if ($newer) { $item.replaced = "another $($newer[0].type) is valid until $($newer[0].end.ToString('yyyy-MM-dd'))" }
        if ($null -ne $Used) {
            $item.lastUse = if ($Used.ContainsKey($c.id)) { $Used[$c.id].ToString('yyyy-MM-dd') } else { 'none recorded' }
            # A newer credential that nobody uses does not replace the one in use
            if ($newer -and $Used.ContainsKey($c.id) -and $Used[$c.id] -gt $Now.AddDays(-14) -and -not @($newer | Where-Object { $Used.ContainsKey($_.id) -and $Used[$_.id] -ge $Used[$c.id].AddDays(-1) })) {
                $item.action = "A newer $($newer[0].type) exists, but the program still uses this one: update the program."
                $item.replaced = ''
            }
        }
        $Result.items.Add($item)
    }
}

# SAML: each signing certificate appears as several credentials that share an identifier. Only the active one signs.
function Add-HogSaml($Result, $App, [string]$Active, [string]$Link, [datetime]$Now) {
    $certificates = @{}
    foreach ($c in Get-HogProperty $App 'keyCredentials') {
        $end = ConvertTo-HogDate (Get-HogProperty $c 'endDateTime')
        if (-not $end) { continue }
        $id = "$(Get-HogProperty $c 'customKeyIdentifier')"
        $thumbprint = $id
        try { $bytes = [Convert]::FromBase64String($id); if ($bytes.Length -eq 20) { $thumbprint = [BitConverter]::ToString($bytes).Replace('-', '') } } catch { $null = $_ }
        if (-not $thumbprint) { $thumbprint = "$(Get-HogProperty $c 'keyId')" }
        $certificates[$thumbprint] = $end
    }
    if (-not $certificates.Count) { return }
    $current = @($certificates.Keys | Where-Object { $_ -eq $Active })
    # Without a preferred certificate, the one that lasts longest is the best guess
    if (-not $current) { $current = @($certificates.Keys | Sort-Object { $certificates[$_] } -Descending | Select-Object -First 1) }
    $end = $certificates[$current[0]]
    $item = New-HogItem 'SAML certificate' $App.id $App.displayName $end 45 '' 'Without it, nobody can sign in to this application' 'Create a new certificate, give it to the application, then make it active.' $Link
    $ready = @($certificates.Values | Where-Object { $_ -gt $end.AddDays(7) } | Sort-Object -Descending)
    if ($ready) { $item.action = "A new certificate is ready (valid until $($ready[0].ToString('yyyy-MM-dd'))) but not active: give it to the application, then activate it." }
    $Result.items.Add($item)
}

# --------------------------------------------------------------------------
# 6. What to do, and when
# --------------------------------------------------------------------------

function New-HogReport($Result, [datetime]$Now, [int]$Days) {
    $groups = @{}
    foreach ($name in 'expired', 'act', 'later', 'replaced', 'old', 'beyond') { $groups[$name] = [Collections.Generic.List[object]]::new() }
    foreach ($item in $Result.items) {
        $left = [int][Math]::Floor(($item.date - $Now).TotalDays)
        $item.status = if ($item.replaced) { 'replaced' }
            # A credential that ended long ago without anyone noticing is a leftover. A server that still shows an old certificate is not.
            elseif ($item.date -lt $Now.AddDays(-90) -and $item.kind -match '^(App|Enterprise app|Local) ') { 'old' }
            elseif ($item.date -lt $Now) { 'expired' }
            elseif ($left -le $item.notice) { 'act' }
            elseif ($left -gt $Days) { 'beyond' }
            else { 'later' }
        $groups[$item.status].Add([pscustomobject][ordered]@{
            date = $item.date.ToString('yyyy-MM-dd'); days = $left; status = $item.status; kind = $item.kind; name = $item.name; owner = $item.owner; detail = $item.detail
            lastUse = $item.lastUse; action = $item.action; replaced = $item.replaced; actBy = $item.date.AddDays(-$item.notice).ToString('yyyy-MM-dd'); link = $item.link; id = $item.id
        })
    }
    $sort = { param($List) @($List | Sort-Object date, kind, name) }
    $urgent = $groups.expired.Count + $groups.act.Count
    $next = @(& $sort $groups.later)
    $headline = if ($groups.expired.Count -and $groups.act.Count) { "$($groups.expired.Count) expired, $($groups.act.Count) to renew now" }
        elseif ($groups.expired.Count) { "$($groups.expired.Count) expired" }
        elseif ($groups.act.Count) { "$($groups.act.Count) to renew now" }
        elseif ($next) { "Nothing to renew now. Next: $($next[0].name), $($next[0].date)" }
        elseif ($Result.items.Count) { "Nothing expires in the next $Days days" }
        else { 'No expiry dates were found' }
    [pscustomobject][ordered]@{
        tool = 'Groundhog'; version = $HogVersion; today = $Now.ToString('yyyy-MM-dd'); days = $Days; headline = $headline; urgent = $urgent
        expired = @(& $sort $groups.expired); act = @(& $sort $groups.act); later = $next
        replaced = @(& $sort $groups.replaced); old = @(& $sort $groups.old); beyond = $groups.beyond.Count
        missing = @($Result.missing); sources = @($Result.sources)
    }
}

# --------------------------------------------------------------------------
# 7. Output
# --------------------------------------------------------------------------

function Format-HogDays([int]$Left) {
    if ($Left -lt -1) { "$(-$Left) days ago" } elseif ($Left -eq -1) { 'yesterday' } elseif ($Left -eq 0) { 'today' } elseif ($Left -eq 1) { 'tomorrow' } else { "in $Left days" }
}

function Write-HogText($Report) {
    Write-Host ''
    Write-Host $Report.headline -ForegroundColor $(if ($Report.expired) { 'Red' } elseif ($Report.act) { 'Yellow' } else { 'Green' })
    foreach ($part in @(@('expired', 'Expired', 'Red'), @('act', 'Renew now', 'Yellow'), @('later', "Later, within $($Report.days) days", 'Gray'))) {
        $rows = @($Report.($part[0]))
        if (-not $rows) { continue }
        Write-Host "`n  $($part[1])" -ForegroundColor $part[2]
        foreach ($i in $rows) {
            Write-Host "  $($i.date)  $((Format-HogDays $i.days).PadRight(13))  $($i.kind.PadRight(18))  $($i.name)$(if ($i.owner) { "  ($($i.owner))" })"
            if ($part[0] -ne 'later') { Write-Host "              $($i.action)$(if ($i.lastUse) { " Last use: $($i.lastUse)." })" -ForegroundColor DarkGray }
        }
    }
    Write-Host ''
    if ($Report.replaced) { Write-Host "  Already replaced: $($Report.replaced.Count)" }
    if ($Report.old) { Write-Host "  Expired more than 90 days ago, to clean up: $($Report.old.Count)" }
    if ($Report.beyond) { Write-Host "  Beyond $($Report.days) days: $($Report.beyond)" }
    if ($Report.missing) {
        Write-Host '  Not checked' -ForegroundColor Yellow
        foreach ($m in $Report.missing) { Write-Host "  - $($m.what): $($m.why)" }
    }
    Write-Host ''
}

# RFC 5545. Two entries for each item: the day to act and the day it expires.
function ConvertTo-HogCalendar($Report, [datetime]$Stamp) {
    $lines = [Collections.Generic.List[string]]::new()
    $escape = { param($Text) "$Text".Replace('\', '\\').Replace(';', '\;').Replace(',', '\,').Replace("`r", '').Replace("`n", '\n') }
    # Lines are folded at 75 bytes, never in the middle of a character
    $add = {
        param($Line)
        $size = 0
        $text = [Text.StringBuilder]::new()
        $parts = [Globalization.StringInfo]::GetTextElementEnumerator($Line)
        while ($parts.MoveNext()) {
            $bytes = [Text.Encoding]::UTF8.GetByteCount($parts.Current)
            if ($size + $bytes -gt 74) { $lines.Add($text.ToString()); $null = $text.Clear().Append(' '); $size = 1 }
            $null = $text.Append($parts.Current)
            $size += $bytes
        }
        $lines.Add($text.ToString())
    }
    foreach ($l in 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//sysadmin-field-guide//Groundhog//EN', 'CALSCALE:GREGORIAN', 'X-WR-CALNAME:Groundhog') { $lines.Add($l) }
    $sha = [Security.Cryptography.SHA256]::Create()
    foreach ($i in @($Report.expired) + @($Report.act) + @($Report.later)) {
        $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($i.id))).Replace('-', '').Substring(0, 24).ToLowerInvariant()
        $about = @($i.kind, $i.detail, $(if ($i.owner) { "Owner: $($i.owner)" }), $(if ($i.lastUse) { "Last use: $($i.lastUse)" }), $i.action, $i.link | Where-Object { $_ }) -join "`n"
        foreach ($entry in @(@('act', $i.actBy, "Renew $($i.name) (expires $($i.date))"), @('end', $i.date, "Expires: $($i.name)"))) {
            if ($entry[0] -eq 'act' -and $i.actBy -eq $i.date) { continue }
            $day = [datetime]::ParseExact($entry[1], 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
            foreach ($l in 'BEGIN:VEVENT', "UID:$hash-$($entry[0])@groundhog", "DTSTAMP:$($Stamp.ToString('yyyyMMdd\THHmmss\Z', [cultureinfo]::InvariantCulture))",
                "DTSTART;VALUE=DATE:$($day.ToString('yyyyMMdd', [cultureinfo]::InvariantCulture))", "DTEND;VALUE=DATE:$($day.AddDays(1).ToString('yyyyMMdd', [cultureinfo]::InvariantCulture))",
                "SUMMARY:$(& $escape $entry[2])", "DESCRIPTION:$(& $escape $about)", 'TRANSP:TRANSPARENT', 'BEGIN:VALARM', 'ACTION:DISPLAY', "DESCRIPTION:$(& $escape $entry[2])", 'TRIGGER:PT9H', 'END:VALARM', 'END:VEVENT') { & $add $l }
        }
    }
    $sha.Dispose()
    $lines.Add('END:VCALENDAR')
    ($lines -join "`r`n") + "`r`n"
}

function ConvertTo-HogHtml($Report) {
    $e = { param($Text) [Net.WebUtility]::HtmlEncode("$Text") }
    $style = @'
:root{--bg:#f6f7f8;--card:#fff;--ink:#1b2126;--soft:#5a656e;--line:#d9dee2;--red:#a3123a;--amber:#8a6100;--green:#1f6b45;--bar:#8fa3b0}
@media(prefers-color-scheme:dark){:root{--bg:#14181b;--card:#1c2226;--ink:#e6eaed;--soft:#9ca8b0;--line:#323b41;--red:#ff7d9c;--amber:#e6b84a;--green:#74c79b;--bar:#5f7480}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}h1{font-size:30px;line-height:1.2;margin:4px 0 12px;text-wrap:balance}
h2{font-size:20px;margin:36px 0 12px}p{margin:0 0 8px;max-width:75ch;overflow-wrap:anywhere}.soft{color:var(--soft)}
.red{color:var(--red)}.amber{color:var(--amber)}.green{color:var(--green)}
.year{display:grid;grid-template-columns:repeat(12,1fr);gap:4px;margin:20px 0 0;padding:0;list-style:none;align-items:end}
.year li{display:flex;flex-direction:column;justify-content:flex-end;height:112px;text-align:center;font-size:13px;color:var(--soft)}
.year b{color:var(--ink)}.year i{display:block;background:var(--bar);border-radius:3px 3px 0 0;min-height:2px}.year .hot i{background:var(--amber)}
.t{display:grid;grid-template-columns:118px 1fr;gap:0 18px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 18px;margin:0 0 8px}
.t time{font-variant-numeric:tabular-nums;font-weight:600}.t time span{display:block;font-weight:400;font-size:14px}
.t h3{margin:0;font-size:17px;overflow-wrap:anywhere}.t h3 span{font-weight:400;color:var(--soft)}.t p{margin:2px 0 0;font-size:15px}.t a{color:inherit}
details{margin:12px 0}summary{cursor:pointer}summary:focus-visible,a:focus-visible{outline:2px solid var(--amber);outline-offset:2px}
ul.plain{padding-left:20px;margin:8px 0}ul.plain li{margin:0 0 4px;overflow-wrap:anywhere}
@media(max-width:560px){.t{grid-template-columns:1fr}.t time span{display:inline;margin-left:8px}.year{font-size:11px;gap:2px}}
@media print{body{background:#fff}.t{break-inside:avoid}}
'@
    $out = [Collections.Generic.List[string]]::new()
    $out.Add('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">' +
        "<meta name=`"viewport`" content=`"width=device-width,initial-scale=1`"><title>What expires and when</title><style>$style</style></head><body><main>")
    $out.Add("<p class=`"soft`">What expires and when &middot; $(& $e $Report.today)$(if ($Report.sources) { " &middot; $(& $e ($Report.sources -join ', '))" })</p>")
    $out.Add("<h1 class=`"$(if ($Report.expired) { 'red' } elseif ($Report.act) { 'amber' } else { 'green' })`">$(& $e $Report.headline)</h1>")
    if ($Report.missing) { $out.Add("<p><b>Not everything was checked:</b> see the list at the end.</p>") }

    # The next twelve months at a glance
    $start = [datetime]::ParseExact($Report.today, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
    $start = $start.AddDays(1 - $start.Day)
    $months = @(0..11 | ForEach-Object { $m = $start.AddMonths($_); $key = $m.ToString('yyyy-MM', [cultureinfo]::InvariantCulture); $in = @(@($Report.act) + @($Report.later) | Where-Object { $_ -and $_.date.StartsWith($key) }); @{ label = $m.ToString('MMM', [cultureinfo]::InvariantCulture); count = $in.Count; hot = @($in | Where-Object { $_.status -eq 'act' }).Count } })
    $top = [Math]::Max(1, ($months | ForEach-Object { $_.count } | Measure-Object -Maximum).Maximum)
    $out.Add('<ul class="year" aria-label="Items that expire in each of the next twelve months">')
    foreach ($m in $months) { $out.Add("<li$(if ($m.hot) { ' class="hot"' })>$(if ($m.count) { "<b>$($m.count)</b>" })<i style=`"height:$([int](70 * $m.count / $top))px`"></i>$($m.label)</li>") }
    $out.Add('</ul>')

    foreach ($part in @(@('expired', 'Expired', 'red'), @('act', 'Renew now', 'amber'), @('later', 'Later', 'soft'))) {
        $rows = @($Report.($part[0]))
        if (-not $rows) { continue }
        $out.Add("<h2>$($part[1])</h2>")
        foreach ($i in $rows) {
            $name = if ($i.link -like 'https://*') { "<a href=`"$(& $e $i.link)`" rel=`"noreferrer`">$(& $e $i.name)</a>" } else { & $e $i.name }
            $facts = @($i.detail, $(if ($i.owner) { "Owner: $($i.owner)" }), $(if ($i.lastUse) { "Last use: $($i.lastUse)" }) | Where-Object { $_ }) -join '. '
            $out.Add("<section class=`"t`"><time datetime=`"$($i.date)`">$($i.date)<span class=`"$($part[2])`">$(Format-HogDays $i.days)</span></time><div><h3>$name <span>$(& $e $i.kind)</span></h3><p class=`"soft`">$(& $e $facts)</p>$(if ($part[0] -ne 'later') { "<p>$(& $e $i.action)</p>" })</div></section>")
        }
    }
    foreach ($part in @(@('replaced', 'already replaced'), @('old', 'expired more than 90 days ago, to clean up'))) {
        $rows = @($Report.($part[0]))
        if (-not $rows) { continue }
        $out.Add("<details><summary>$($rows.Count) $($part[1])</summary><ul class=`"plain`">")
        foreach ($i in $rows) { $out.Add("<li>$($i.date) &middot; $(& $e $i.name) <span class=`"soft`">$(& $e $i.kind)$(if ($i.replaced) { ": $(& $e $i.replaced)" })</span></li>") }
        $out.Add('</ul></details>')
    }
    if ($Report.beyond) { $out.Add("<p class=`"soft`">$($Report.beyond) more beyond $($Report.days) days.</p>") }
    if ($Report.missing) {
        $out.Add('<h2>Not checked</h2><ul class="plain">')
        foreach ($m in $Report.missing) { $out.Add("<li><b>$(& $e $m.what)</b>: $(& $e $m.why)</li>") }
        $out.Add('</ul>')
    }
    $out.Add("<p class=`"soft`" style=`"margin-top:40px`">Groundhog $($Report.version). This file describes your systems: share it with care.</p></main></body></html>")
    $out -join "`n"
}

# --------------------------------------------------------------------------
# 8. Command line
# --------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }                               # dot-sourced by the tests

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') {
    Write-Host 'Groundhog cannot run here: a security policy limits PowerShell on this computer (Constrained Language Mode).'
    exit 2
}
try {
    $resolve = { param($Path) $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
    $now = if ($PSBoundParameters.ContainsKey('Today')) { [datetime]::SpecifyKind($Today.Date, 'Utc') } else { [datetime]::UtcNow }
    if ($Microsoft365 -and $GraphFile) { throw 'Use either -Microsoft365 or -GraphFile.' }
    if (($LastUse -or $SaveGraph) -and -not $Microsoft365) { throw '-LastUse and -SaveGraph need -Microsoft365.' }
    if (-not ($Site -or $Domain -or $List -or $LocalCertificates -or $Microsoft365 -or $GraphFile)) { throw 'Nothing to check. Use -Site, -Domain, -List, -LocalCertificates or -Microsoft365. See Get-Help .\Groundhog.ps1' }

    # Fail on bad paths before the checks, not after
    $inputs = @()
    foreach ($name in 'List', 'GraphFile') {
        $path = Get-Variable $name -ValueOnly
        if (-not $path) { continue }
        $path = & $resolve $path
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "File not found: $path" }
        Set-Variable $name $path
        $inputs += $path
    }
    $files = @{}
    foreach ($name in 'Html', 'Calendar', 'Json', 'SaveGraph') {
        $path = Get-Variable $name -ValueOnly
        if (-not $path) { continue }
        $path = & $resolve $path
        if ($path -in $inputs -or $path -in $files.Values) { throw "Two files have the same path: $path" }
        $folder = Split-Path -Parent $path
        if ($folder -and -not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        $files[$name] = $path
    }

    $result = New-HogResult
    $sites = @(foreach ($s in $Site -split '[,;\s]+' -ne '') { $one = ConvertTo-HogSite $s; $one.owner = ''; $one })
    $domains = @(foreach ($d in $Domain -split '[,;\s]+' -ne '') { @{ name = $d; owner = '' } })
    if ($List) {
        $own = 0
        foreach ($entry in Read-HogList $List) {
            switch ($entry.type) {
                'site' { $one = ConvertTo-HogSite $entry.name; $one.owner = $entry.owner; $one.notice = $entry.notice; $sites += $one }
                'domain' { $domains += $entry }
                'date' { $own++; $result.items.Add((New-HogItem 'Your list' $entry.name $entry.name $entry.date $(if ($entry.notice) { $entry.notice } else { 30 }) $entry.owner '' 'Renew it or cancel it.' '')) }
            }
        }
        if ($own) { $result.sources.Add("$own from your list") }
    }

    $data = $null
    if ($Microsoft365) {
        if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) { throw 'The module Microsoft.Graph.Authentication is missing. Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' }
        Import-Module Microsoft.Graph.Authentication
        if (-not (Get-MgContext)) {
            $scopes = @($HogAreas | Where-Object { $_.name -ne 'credentialUse' -or $LastUse } | ForEach-Object { $_.scope }) + 'User.ReadBasic.All', 'Domain-InternalFederation.Read.All' | Select-Object -Unique
            Connect-MgGraph -Scopes $scopes -NoWelcome
        }
        $data = Read-HogTenant $LastUse.IsPresent
        if ($files.ContainsKey('SaveGraph')) { [IO.File]::WriteAllText($files.SaveGraph, (ConvertTo-Json $data -Depth 20)) }
    } elseif ($GraphFile) {
        try { $data = ConvertFrom-Json ([IO.File]::ReadAllText($GraphFile)) } catch { throw "$GraphFile is not a valid JSON file." }
        if (-not (Get-HogProperty $data 'answers')) { throw "$GraphFile was not written by -SaveGraph." }
        if (-not $data.PSObject.Properties['failed']) { $data | Add-Member failed ([pscustomobject]@{}) }
    }
    if ($data) {
        Add-HogTenant $result $data $now
        # The domains of the tenant are registered somewhere too. Saved data is analysed without network access.
        if ($Microsoft365) {
            foreach ($d in Get-HogProperty $data.answers 'domains') {
                if ((Get-HogProperty $d 'isVerified') -and $d.id -notlike '*.onmicrosoft.com' -and $d.id -notin @($domains | ForEach-Object { $_.name })) { $domains += @{ name = $d.id; owner = '' } }
            }
        }
    }
    if ($LocalCertificates) { Add-HogLocalCertificate $result $now }
    $seen = [Collections.Generic.HashSet[string]]::new()
    $sites = @($sites | Where-Object { $seen.Add($_.name) })
    if ($sites) { Add-HogSite $result $sites }
    if ($domains) { Add-HogDomain $result $domains }

    $report = New-HogReport $result $now $Days
    Write-HogText $report
    if ($files.ContainsKey('Html')) { [IO.File]::WriteAllText($files.Html, (ConvertTo-HogHtml $report)); Write-Host "  Report: $($files.Html)" }
    if ($files.ContainsKey('Calendar')) { [IO.File]::WriteAllText($files.Calendar, (ConvertTo-HogCalendar $report ([datetime]::UtcNow))); Write-Host "  Calendar: $($files.Calendar)" }
    if ($files.ContainsKey('Json')) { [IO.File]::WriteAllText($files.Json, (ConvertTo-Json $report -Depth 6)); Write-Host "  JSON: $($files.Json)" }
    if ($files.ContainsKey('SaveGraph')) { Write-Host "  Microsoft 365 data: $($files.SaveGraph). Keep it private." }
    if ($files.Count) { Write-Host '' }
    if ($PassThru) { $report }
} catch {
    [Console]::Error.WriteLine("groundhog: $($_.Exception.Message)")
    Write-Verbose "$($_.InvocationInfo.PositionMessage)"
    exit 2
}
