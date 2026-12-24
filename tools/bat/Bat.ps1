<#
.SYNOPSIS
    Answers one question: is it the network?

.DESCRIPTION
    Follows the path to each service step by step (DNS, proxy, TCP, TLS, packet size) and
    says where it breaks and who can fix it.

    Bat changes nothing and needs no administrator rights. It contacts only the targets,
    the DNS servers and the proxy configured on this computer, and the address Windows itself
    uses to detect Internet access (www.msftconnecttest.com). The names of the built-in targets
    are also compared with a public DNS server when the local one cannot find them. Your own
    names are not, unless you pass -PublicDns.

.PARAMETER Target
    What to check: host, host:port, https://host/path, tls://host:port or tcp://host:port.
    Without a port, Bat uses 443. Without any target, it checks Microsoft 365.

.PARAMETER TargetFile
    Text file with one target per line, optionally followed by a label. Lines starting with # are ignored.

.PARAMETER Preset
    Built-in list of targets: Microsoft365.

.PARAMETER Tenant
    Tenant name for SharePoint: contoso adds contoso.sharepoint.com to Microsoft 365.

.PARAMETER Proxy
    Use this proxy for web targets instead of the one configured, for example http://proxy.contoso.com:8080

.PARAMETER NoProxy
    Ignore the configured proxy.

.PARAMETER PublicDns
    Compare your own names with this public DNS server too, for example 1.1.1.1

.PARAMETER TimeoutMs
    How long to wait at each step. The default, 4000, is enough to tell a closed port from a filtered one.

.PARAMETER Html
    Write an HTML report to this file.

.PARAMETER Json
    Write the results as JSON to this file.

.PARAMETER PassThru
    Return the results as an object.

.EXAMPLE
    .\Bat.ps1

    Checks Microsoft 365.

.EXAMPLE
    .\Bat.ps1 erp.contoso.com, sql01:1433 -Html C:\Scripts\bat\report.html
#>
#Requires -Version 5.1
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Coloured text for the person at the console; -PassThru and -Json are for programs.')]
[CmdletBinding()]
param(
    [Parameter(Position = 0, ValueFromRemainingArguments)]
    [string[]]$Target,
    [string]$TargetFile,
    [ValidateSet('Microsoft365')]
    [string]$Preset,
    [ValidatePattern('^[A-Za-z0-9-]+$')]
    [string]$Tenant,
    [string]$Proxy,
    [switch]$NoProxy,
    [ipaddress]$PublicDns,
    [ValidateRange(500, 60000)]
    [int]$TimeoutMs = 4000,
    [string]$Html,
    [string]$Json,
    [switch]$PassThru
)

$BatVersion = '0.1.0'

# --------------------------------------------------------------------------
# 1. Targets
# --------------------------------------------------------------------------

# Names published by Microsoft: https://learn.microsoft.com/microsoft-365/enterprise/urls-and-ip-address-ranges
# The live check of this repository compares them with the current list.
$BatPresets = @{
    Microsoft365 = @(
        @('Sign-in', 'login.microsoftonline.com'),
        @('Sign-in page content', 'aadcdn.msauth.net'),
        @('Microsoft Graph', 'graph.microsoft.com'),
        @('Outlook', 'outlook.office365.com'),
        @('Outlook on the web', 'outlook.cloud.microsoft'),
        @('Teams', 'teams.microsoft.com'),
        @('Teams (new address)', 'teams.cloud.microsoft'),
        @('Microsoft 365 home', 'www.microsoft365.com'),
        @('Device registration', 'enterpriseregistration.windows.net')
    )
}

# Turn "host:port" or a URL into a target. Known targets are public services that Bat expects to work.
function ConvertTo-BatTarget([string]$Text, [string]$Label, [bool]$Known) {
    $pattern = '^(?:(?<scheme>[a-z]+)://)?(?<host>\[[0-9a-f:.]+\]|[^\s/:\[\]]+)(?::(?<port>\d{1,5}))?(?:[/?#]\S*)?$'
    $match = [regex]::Match($Text.Trim(), $pattern, 'IgnoreCase')
    if (-not $match.Success) { throw "'$Text' is not a valid target. Use host, host:port or https://host" }
    $scheme = $match.Groups['scheme'].Value.ToLowerInvariant()
    $name = $match.Groups['host'].Value.Trim('[', ']').TrimEnd('.').ToLowerInvariant()
    $literal = $null
    if (-not [ipaddress]::TryParse($name, [ref]$literal)) {
        try { $name = [Globalization.IdnMapping]::new().GetAscii($name) } catch { throw "'$Text' is not a valid host name." }
        if ([uri]::CheckHostName($name) -ne 'Dns') { throw "'$Text' is not a valid host name." }
    }
    $port = 443
    if ($match.Groups['port'].Success) { $port = [int]$match.Groups['port'].Value }
    elseif ($scheme -eq 'http') { $port = 80 }
    elseif ($scheme -eq 'tcp') { throw "'$Text' needs a port, for example tcp://${name}:1433" }
    if ($port -lt 1 -or $port -gt 65535) { throw "'$Text' has an invalid port." }
    switch ($scheme) {
        'https' { $tls = $true; $web = $true }
        'http' { $tls = $false; $web = $true }
        'tls' { $tls = $true; $web = $false }
        'tcp' { $tls = $false; $web = $false }
        '' {
            $tls = $port -in 443, 465, 636, 853, 989, 990, 993, 995, 3269, 5061, 5671, 5986, 8443
            $web = $port -in 80, 443, 8080, 8443
        }
        default { throw "'$Text' uses an unsupported scheme. Use https, http, tls or tcp." }
    }
    $builtIn = @($BatPresets.Values | ForEach-Object { $_ } | ForEach-Object { $_[1] })
    New-BatFact -HostName $name -Port $port -Tls $tls -Web $web -Known ($Known -or $name -in $builtIn) -Label $Label
}

# Everything Bat learns about one target. The probes fill it in, the verdict reads it.
function New-BatFact([string]$HostName, [int]$Port, [bool]$Tls, [bool]$Web, [bool]$Known, [string]$Label) {
    $literal = $null
    $isAddress = [ipaddress]::TryParse($HostName, [ref]$literal)
    [hashtable]::Synchronized(@{
        host = $HostName; port = $Port; useTls = $Tls; web = $Web; known = $Known; label = $Label
        name = if ($HostName.Contains(':')) { "[$HostName]:$Port" } else { "${HostName}:$Port" }
        isAddress = $isAddress
        running = ''; stuck = $false; watch = $null
        dns = 'notrun'; dnsMs = 0; addresses = @(); dnsServers = @(); hostsFile = $false; publicDns = 'notasked'
        proxy = ''; proxyState = 'none'; proxyDetail = ''; proxyMs = 0; direct = 'notrun'
        tcp = 'notrun'; tcpMs = 0; tcpResults = @()
        ping = 'notrun'; mtu = 0; mtuSilent = $false
        tls = 'notrun'; tlsMs = 0; tlsVersion = ''; issuer = ''; subject = ''; root = 'unknown'
        validFrom = $null; validTo = $null; badDate = $false
    })
}

function Read-BatTargetFile([string]$Path) {
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $line = $line.Trim()
        if (-not $line -or $line.StartsWith('#')) { continue }
        $parts = $line -split '\s+', 2
        ConvertTo-BatTarget $parts[0] $(if ($parts.Count -gt 1) { $parts[1] } else { '' }) $false
    }
}

# --------------------------------------------------------------------------
# 2. Probes. They run in parallel runspaces and record facts, never opinions.
#    They avoid cmdlets such as Start-Sleep or Select-Object: each runspace would load a module for them.
# --------------------------------------------------------------------------

# Name the kind of failure from the exception types, because messages change with the Windows language
function Get-BatFailure([Exception]$Exception) {
    for ($e = $Exception; $e; $e = $e.InnerException) {
        if ($e -is [Net.Sockets.SocketException]) {
            switch ("$($e.SocketErrorCode)") {
                'ConnectionRefused' { return 'refused' }
                { $_ -in 'TimedOut', 'WouldBlock', 'TryAgain' } { return 'timeout' }
                { $_ -in 'HostUnreachable', 'NetworkUnreachable', 'NetworkDown', 'HostDown', 'AddressNotAvailable', 'AddressFamilyNotSupported' } { return 'unreachable' }
                'AccessDenied' { return 'denied' }
                { $_ -in 'ConnectionReset', 'ConnectionAborted', 'Shutdown', 'NotConnected' } { return 'cut' }
                default { return 'other' }
            }
        }
    }
    for ($e = $Exception; $e; $e = $e.InnerException) {
        if ($e -is [Security.Authentication.AuthenticationException]) { return 'handshake' }
        if ($e -is [IO.IOException]) { return 'cut' }
    }
    'other'
}

function Test-BatPrivateAddress([ipaddress]$Address) {
    if ($Address.IsIPv4MappedToIPv6) { $Address = $Address.MapToIPv4() }
    $b = $Address.GetAddressBytes()
    if ($b.Length -eq 4) {
        return $b[0] -in 0, 10, 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or
            ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)
    }
    ($b[0] -band 0xFE) -eq 0xFC -or $Address.IsIPv6LinkLocal -or [ipaddress]::IsLoopback($Address) -or $Address.Equals([ipaddress]::IPv6Any)
}

# Ask several DNS servers for the same name at once, over UDP. Returns one result per server:
# found, nodata, nxdomain, servfail, refused, invalid or silent.
function Invoke-BatDnsQuery([string[]]$Server, [string]$Name, [int]$TimeoutMs, [int]$Port = 53) {
    $id = [guid]::NewGuid().ToByteArray()
    $query = [Collections.Generic.List[byte]]::new()
    $query.AddRange([byte[]]@($id[0], $id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    foreach ($part in $Name.TrimEnd('.').Split('.')) {
        $bytes = [Text.Encoding]::ASCII.GetBytes($part)
        $query.Add([byte]$bytes.Length)
        $query.AddRange($bytes)
    }
    $query.AddRange([byte[]]@(0, 0, 1, 0, 1))
    $packet = $query.ToArray()

    $asked = foreach ($s in $Server) {
        $one = @{ server = $s; status = 'silent'; addresses = @(); ms = 0; socket = $null }
        try {
            $address = [ipaddress]::Parse($s)
            $one.socket = [Net.Sockets.Socket]::new($address.AddressFamily, 'Dgram', 'Udp')
            $one.socket.Connect($address, $Port)
            $null = $one.socket.Send($packet)
        } catch { $one.failed = $true }
        $one
    }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $again = $false
    $buffer = [byte[]]::new(4096)
    while ($watch.ElapsedMilliseconds -lt $TimeoutMs) {
        $waiting = @($asked | Where-Object { $_.status -eq 'silent' -and -not $_.ContainsKey('failed') })
        if (-not $waiting) { break }
        if (-not $again -and $watch.ElapsedMilliseconds -gt $TimeoutMs / 2) {      # one packet can get lost
            $again = $true
            foreach ($one in $waiting) { try { $null = $one.socket.Send($packet) } catch { $one.failed = $true } }
        }
        foreach ($one in $waiting) {
            try {
                if (-not $one.socket.Poll(0, 'SelectRead')) { continue }
                $length = $one.socket.Receive($buffer)
            } catch { $one.failed = $true; continue }
            if ($length -lt 12 -or $buffer[0] -ne $packet[0] -or $buffer[1] -ne $packet[1] -or -not ($buffer[2] -band 128)) { continue }
            $one.ms = [int]$watch.ElapsedMilliseconds
            switch ($buffer[3] -band 15) {
                0 {
                    try { $one.addresses = @(Read-BatDnsAnswer $buffer $length) } catch { $one.status = 'invalid'; break }
                    $one.status = if ($one.addresses) { 'found' } else { 'nodata' }
                }
                3 { $one.status = 'nxdomain' }
                5 { $one.status = 'refused' }
                default { $one.status = 'servfail' }
            }
        }
        [Threading.Thread]::Sleep(10)
    }
    foreach ($one in $asked) {
        if ($one.socket) { $one.socket.Dispose() }
        @{ server = $one.server; status = $one.status; addresses = $one.addresses; ms = $one.ms }
    }
}

# Return the IPv4 addresses in a DNS response
function Read-BatDnsAnswer([byte[]]$Data, [int]$Length) {
    $skipName = {
        param([int]$At)
        while ($Data[$At] -ne 0) {
            if (($Data[$At] -band 0xC0) -eq 0xC0) { return $At + 2 }
            $At += $Data[$At] + 1
            if ($At -ge $Length) { throw 'Malformed DNS response' }
        }
        $At + 1
    }
    $at = 12
    for ($i = $Data[4] * 256 + $Data[5]; $i -gt 0; $i--) { $at = (& $skipName $at) + 4 }
    for ($i = $Data[6] * 256 + $Data[7]; $i -gt 0; $i--) {
        $at = & $skipName $at
        if ($at + 10 -gt $Length) { return }                                       # truncated: what we have is enough
        $size = $Data[$at + 8] * 256 + $Data[$at + 9]
        if ($Data[$at] -eq 0 -and $Data[$at + 1] -eq 1 -and $size -eq 4 -and $at + 14 -le $Length) {
            '{0}.{1}.{2}.{3}' -f $Data[$at + 10], $Data[$at + 11], $Data[$at + 12], $Data[$at + 13]
        }
        $at += 10 + $size
    }
}

# Resolve a name the way every program on this computer does: hosts file, cache, suffixes, VPN rules
function Resolve-BatName([string]$Name, [int]$TimeoutMs) {
    $literal = $null
    if ([ipaddress]::TryParse($Name, [ref]$literal)) { return @{ status = 'ok'; addresses = @($literal) } }
    $task = [Net.Dns]::GetHostAddressesAsync($Name)
    try { $null = $task.Wait($TimeoutMs) } catch { return @{ status = 'failed'; addresses = @() } }
    if (-not $task.IsCompleted) { return @{ status = 'timeout'; addresses = @() } }
    $found = @($task.Result)
    @{ status = if ($found) { 'ok' } else { 'failed' }; addresses = $found }
}

# Connect to every address at once. The first that answers is kept open; the others get a little longer,
# so that one dead address out of several is noticed without waiting for the full timeout.
function Connect-BatAddress([ipaddress[]]$Address, [int]$Port, [int]$TimeoutMs) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $number = 0
    $tries = foreach ($a in $Address) {
        if (++$number -gt 8) { break }
        $one = @{ address = "$a"; state = 'timeout'; ms = 0; client = $null; task = $null; done = $false }
        try {
            $one.client = [Net.Sockets.TcpClient]::new($a.AddressFamily)
            $one.task = $one.client.ConnectAsync($a, $Port)
        } catch { $one.state = Get-BatFailure $_.Exception; $one.done = $true }
        $one
    }
    $tries = @($tries)
    $limit = $TimeoutMs
    $first = $null
    while ($watch.ElapsedMilliseconds -lt $limit) {
        $waiting = [Threading.Tasks.Task[]]@(foreach ($one in $tries) { if (-not $one.done) { $one.task } })
        if (-not $waiting) { break }
        $null = [Threading.Tasks.Task]::WaitAny($waiting, [int][Math]::Max(1, $limit - $watch.ElapsedMilliseconds))
        foreach ($one in $tries) {
            if ($one.done -or -not $one.task.IsCompleted) { continue }
            $one.done = $true
            $one.ms = [int]$watch.ElapsedMilliseconds
            if ($one.task.Status -eq 'RanToCompletion') {
                $one.state = 'ok'
                if (-not $first) { $first = $one; $limit = [Math]::Min($limit, $watch.ElapsedMilliseconds + 1500) }
            } else { $one.state = Get-BatFailure $one.task.Exception }
        }
    }
    foreach ($one in $tries) { if ($one.client -and $one -ne $first) { $one.client.Dispose() } }
    $states = @($tries | ForEach-Object { $_.state })
    $state = 'ok'
    if (-not $first) {
        # "refused" proves that something answered, so it says more than silence
        foreach ($state in 'refused', 'denied', 'timeout', 'unreachable', 'cut', 'other') { if ($state -in $states) { break } }
    }
    @{
        state = $state; ms = if ($first) { $first.ms } else { [int]$watch.ElapsedMilliseconds }
        client = if ($first) { $first.client } else { $null }; address = if ($first) { $first.address } else { '' }
        results = @($tries | ForEach-Object { @{ address = $_.address; state = $_.state; ms = $_.ms } })
    }
}

# Send a request and read the response headers, plus the body up to $BodyLimit bytes
function Invoke-BatHttp([IO.Stream]$Stream, [string]$Request, [int]$BodyLimit) {
    $bytes = [Text.Encoding]::ASCII.GetBytes($Request)
    $Stream.Write($bytes, 0, $bytes.Length)
    $head = [Text.StringBuilder]::new()
    while ($head.Length -lt 16384) {
        $byte = $Stream.ReadByte()
        if ($byte -lt 0) { break }
        $null = $head.Append([char]$byte)
        if ($byte -eq 10 -and $head.ToString($head.Length - [Math]::Min(4, $head.Length), [Math]::Min(4, $head.Length)) -eq "`r`n`r`n") { break }
    }
    $lines = $head.ToString() -split "`r`n"
    $code = 0
    if ($lines[0] -match '^HTTP/\d\.\d (\d{3})') { $code = [int]$Matches[1] }
    $headers = @{}
    foreach ($line in $lines) {                                
        $colon = $line.IndexOf(':')
        if ($colon -gt 0) { $headers[$line.Substring(0, $colon).Trim()] = $line.Substring($colon + 1).Trim() }
    }
    $body = ''
    if ($BodyLimit -gt 0) {
        $buffer = [byte[]]::new($BodyLimit)
        $have = 0
        try {
            while ($have -lt $BodyLimit -and ($read = $Stream.Read($buffer, $have, $BodyLimit - $have)) -gt 0) { $have += $read }
        } catch { $null = $_ }                                                      # judge on what arrived
        $body = [Text.Encoding]::ASCII.GetString($buffer, 0, $have)
    }
    @{ code = $code; headers = $headers; body = $body }
}

# Is this root certificate in the public trust programme of Microsoft, or did someone add it to this computer?
function Get-BatRootKind([string]$Thumbprint) {
    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { return 'unknown' }
    # Microsoft RSA and ECC Root Certificate Authority 2017
    if ($Thumbprint -in '73A5E64A3BFF8316FF0EDCCC618A906E4EAE4D74', '999A64C37FF47D9FAB95F14769891460EEC4C3C5') { return 'public' }
    # Windows keeps the signed list of the programme in the registry. It contains the thumbprint of every root.
    $list = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate', 'EncodedCtl', $null)
    if ($list -and [BitConverter]::ToString($list).IndexOf(($Thumbprint -replace '(..)(?!$)', '$1-'), [StringComparison]::OrdinalIgnoreCase) -ge 0) { return 'public' }
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('AuthRoot', 'LocalMachine')
    try {
        $store.Open('ReadOnly')
        if ($store.Certificates.Find('FindByThumbprint', $Thumbprint, $false).Count) { return 'public' }
    } catch { $null = $_ } finally { $store.Close() }
    if ($list) { 'private' } else { 'unknown' }                                     # without the list, do not guess
}

# TLS handshake. Every certificate is accepted so that it can be examined, and nothing is sent afterwards.
function Test-BatTls([Net.Sockets.TcpClient]$Client, $Fact, [int]$TimeoutMs) {
    $seen = @{ errors = 0; status = @() }
    $callback = [Net.Security.RemoteCertificateValidationCallback] {
        param($unused, $certificate, $chain, $errors)
        $null = $unused
        $seen.errors = [int]$errors
        if ($certificate) { $seen.leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate) }
        if ($chain) {
            $seen.status = @($chain.ChainStatus | ForEach-Object { "$($_.Status)" })
            $count = $chain.ChainElements.Count
            if ($count -gt 0) { $seen.root = $chain.ChainElements[$count - 1].Certificate.Thumbprint }
        }
        $true
    }
    $protocols = [Security.Authentication.SslProtocols]::None                       # let the system choose
    if ($PSVersionTable.PSEdition -ne 'Core') {
        # Windows PowerShell can default to old versions: ask for 1.2, and for 1.3 where Windows has it
        $value = if ([Environment]::OSVersion.Version.Build -ge 20348) { 3072 -bor 12288 } else { 3072 }
        $protocols = [Enum]::ToObject([Security.Authentication.SslProtocols], $value)
    }
    $ssl = $null
    try {
        $stream = $Client.GetStream()
        $stream.ReadTimeout = $TimeoutMs
        $stream.WriteTimeout = $TimeoutMs
        $ssl = [Net.Security.SslStream]::new($stream, $false, $callback)
        $ssl.AuthenticateAsClient($Fact.host, $null, $protocols, $false)
        $Fact.tlsVersion = switch ([int]$ssl.SslProtocol) { 12288 { 'TLS 1.3' } 3072 { 'TLS 1.2' } default { "$($ssl.SslProtocol)" } }
        $Fact.tls = 'ok'
    } catch {
        $Fact.tls = Get-BatFailure $_.Exception
    } finally { if ($ssl) { $ssl.Dispose() } }

    if ($seen.ContainsKey('leaf')) {
        $leaf = $seen.leaf
        $Fact.issuer = $leaf.GetNameInfo('SimpleName', $true)
        $Fact.subject = $leaf.GetNameInfo('SimpleName', $false)
        $Fact.validFrom = $leaf.NotBefore.ToUniversalTime()
        $Fact.validTo = $leaf.NotAfter.ToUniversalTime()
        $now = [datetime]::UtcNow
        $Fact.badDate = $now -lt $Fact.validFrom -or $now -gt $Fact.validTo
        if ($seen.ContainsKey('root')) { $Fact.root = Get-BatRootKind $seen.root }
    }
    if ($Fact.tls -eq 'ok' -and $seen.errors) {
        # Servers do not send the root, so an unknown authority shows up as a partial chain more often than as untrusted
        $Fact.tls = if ('UntrustedRoot' -in $seen.status -or 'PartialChain' -in $seen.status) { 'untrusted' }
            elseif ($Fact.badDate -or 'NotTimeValid' -in $seen.status) { 'expired' }
            elseif ($seen.errors -band 2) { 'wrongname' }
            else { 'untrusted' }
    }
}

# Pings with "do not fragment" set. The total size on the wire is the MTU under test.
function Start-BatPing([ipaddress]$Address, [int[]]$Mtu, [int]$TimeoutMs) {
    foreach ($size in $Mtu) {
        $one = @{ mtu = $size; ping = [Net.NetworkInformation.Ping]::new(); task = $null }
        try {
            $options = [Net.NetworkInformation.PingOptions]::new(64, $true)
            $one.task = $one.ping.SendPingAsync($Address, $TimeoutMs, [byte[]]::new($size - 28), $options)
        } catch { $null = $_ }
        $one
    }
}

# Returns ok, toobig (the path said so), or silent, for each size
function Read-BatPing($Pings, [int]$TimeoutMs) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    foreach ($one in $Pings) {
        $state = 'silent'
        if ($one.task) {
            try {
                $left = [Math]::Max(1, $TimeoutMs + 200 - $watch.ElapsedMilliseconds)
                if ($one.task.Wait([int]$left)) {
                    $state = switch ("$($one.task.Result.Status)") { 'Success' { 'ok' } 'PacketTooBig' { 'toobig' } default { 'silent' } }
                }
            } catch { $null = $_ }
        }
        $one.ping.Dispose()
        @{ mtu = $one.mtu; state = $state }
    }
}

function Measure-BatMtu($Pings, [ipaddress]$Address, $Fact, [int]$TimeoutMs) {
    $first = @(Read-BatPing $Pings $TimeoutMs)
    if (-not @($first | Where-Object { $_.mtu -lt 100 -and $_.state -eq 'ok' })) {
        $Fact.ping = 'no'
        return
    }
    $Fact.ping = 'yes'
    if (@($first | Where-Object { $_.mtu -eq 1500 -and $_.state -eq 'ok' })) { $Fact.mtu = 1500; return }
    $sizes = 1500, 1492, 1480, 1460, 1440, 1420, 1400, 1380, 1360, 1340, 1320, 1300, 1280, 1200, 1000, 576
    $all = @(Read-BatPing (Start-BatPing $Address $sizes $TimeoutMs) $TimeoutMs)
    $passed = 0
    $next = $null                                                                  # the smallest size that did not pass
    foreach ($one in $all) {                                                       # from the largest to the smallest
        if ($one.state -eq 'ok') { $passed = $one.mtu; break }
        $next = $one
    }
    if (-not $passed) { return }                                                   # answers only small pings: says nothing
    $Fact.mtu = $passed
    if ($next -and $next.state -eq 'silent') {
        # Packets that vanish without a message are what breaks connections. Larger sizes do not count: this computer
        # itself may report them. Routers limit their messages, so ask once more before believing in the silence.
        $again = Read-BatPing (Start-BatPing $Address $next.mtu $TimeoutMs) $TimeoutMs
        if ($again.state -eq 'ok') { $Fact.mtu = $next.mtu } else { $Fact.mtuSilent = $again.state -eq 'silent' }
    }
}

# Open the connection to the proxy and ask it for the target. Returns the open connection if it agrees.
function Connect-BatProxy($Fact, [int]$TimeoutMs) {
    $uri = [uri]$Fact.proxy
    if ($uri.Scheme -ne 'http') { $Fact.proxyState = 'unsupported'; return }
    $resolved = Resolve-BatName $uri.DnsSafeHost $TimeoutMs
    if ($resolved.status -ne 'ok') { $Fact.proxyState = 'dns'; return }
    $connection = Connect-BatAddress $resolved.addresses $uri.Port $TimeoutMs
    $Fact.proxyMs = $connection.ms
    if ($connection.state -ne 'ok') { $Fact.proxyState = $connection.state; return }
    $client = $connection.client
    $keep = $false
    try {
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMs * 2                                       # the proxy has its own timeouts
        $stream.WriteTimeout = $TimeoutMs
        $request = if ($Fact.useTls) { "CONNECT $($Fact.name) HTTP/1.1`r`nHost: $($Fact.name)`r`n`r`n" }
            else { "HEAD http://$($Fact.name)/ HTTP/1.1`r`nHost: $($Fact.name)`r`nConnection: close`r`n`r`n" }
        $response = Invoke-BatHttp $stream $request 0
        $Fact.proxyDetail = "$($response.code)"
        $Fact.proxyState = switch ($response.code) {
            0 { 'cut' }
            407 { 'auth' }
            { $_ -in 502, 503, 504 } { 'gateway' }
            { $_ -ge 200 -and $_ -lt 300 } { 'ok' }
            { -not $Fact.useTls -and $_ -notin 403, 451 } { 'ok' }                 # any other answer comes from the site
            default { 'blocked' }
        }
        if ($Fact.proxyState -eq 'ok' -and $Fact.useTls) { $keep = $true; return $client }
    } catch {
        $Fact.proxyState = if ((Get-BatFailure $_.Exception) -eq 'timeout') { 'stalled' } else { 'cut' }
    } finally { if (-not $keep) { $client.Dispose() } }
}

# The whole path to one target, one step after the other. Stops at the first step that fails.
function Invoke-BatProbe($Fact, [string[]]$DnsServer, [string]$PublicDns, [int]$TimeoutMs) {
    $Fact.watch = [Diagnostics.Stopwatch]::StartNew()
    if ($Fact.proxy) {
        $Fact.running = 'proxy'
        $client = Connect-BatProxy $Fact $TimeoutMs
        if ($Fact.proxyState -eq 'ok') {
            if ($Fact.useTls) {
                $Fact.running = 'tls'
                $watch = [Diagnostics.Stopwatch]::StartNew()
                Test-BatTls $client $Fact ($TimeoutMs * 2)
                $Fact.tlsMs = [int]$watch.ElapsedMilliseconds
                $client.Dispose()
            }
        } elseif ($Fact.proxyState -notin 'auth', 'unsupported') {
            # Would it work without the proxy? The answer decides who has to fix it.
            $Fact.running = 'direct'
            $copy = New-BatFact -HostName $Fact.host -Port $Fact.port -Tls $Fact.useTls -Web $Fact.web -Known $Fact.known -Label ''
            $address = Resolve-BatName $copy.host $TimeoutMs
            $Fact.direct = 'fail'
            if ($address.status -eq 'ok') {
                $connection = Connect-BatAddress $address.addresses $copy.port $TimeoutMs
                if ($connection.state -eq 'ok') {
                    if ($copy.useTls) { Test-BatTls $connection.client $copy $TimeoutMs }
                    if (-not $copy.useTls -or $copy.tls -eq 'ok') { $Fact.direct = 'ok' }
                    $connection.client.Dispose()
                }
            }
        }
        $Fact.running = ''
        return
    }

    $Fact.running = 'dns'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $resolved = Resolve-BatName $Fact.host $TimeoutMs
    $Fact.dnsMs = [int]$watch.ElapsedMilliseconds
    $Fact.dns = $resolved.status
    $Fact.addresses = @($resolved.addresses | ForEach-Object { "$_" })
    if ($Fact.dns -ne 'ok') {
        # The system resolver does not say why. The DNS servers do.
        $Fact.running = 'dns servers'
        $qualified = $Fact.host.Contains('.')
        if ($DnsServer -and $qualified) {
            $Fact.dnsServers = @(Invoke-BatDnsQuery $DnsServer $Fact.host 2000 | ForEach-Object {
                # Windows treats 0.0.0.0 as "not found", but it is the usual answer of a DNS filter
                $blocked = $_.status -eq 'found' -and -not @($_.addresses | Where-Object { $_ -notmatch '^(0\.0\.0\.0|127\.)' })
                @{ server = $_.server; status = if ($blocked) { 'blocked' } else { $_.status } }
            })
        }
        if ($PublicDns -and $qualified) {
            $Fact.publicDns = (Invoke-BatDnsQuery $PublicDns $Fact.host 2000).status
        }
        $Fact.running = ''
        return
    }

    $Fact.running = 'tcp'
    $v4 = $null
    foreach ($a in $resolved.addresses) { if ("$($a.AddressFamily)" -eq 'InterNetwork') { $v4 = $a; break } }
    $pingTimeout = [Math]::Min(1000, $TimeoutMs)
    $pings = if ($v4) { @(Start-BatPing $v4 @(60, 60, 1500) $pingTimeout) } else { @() }
    $connection = Connect-BatAddress $resolved.addresses $Fact.port $TimeoutMs
    $Fact.tcpMs = $connection.ms
    $Fact.tcpResults = $connection.results
    $Fact.tcp = $connection.state
    if ($connection.client) {
        if ($Fact.useTls) {
            $Fact.running = 'tls'
            $watch.Restart()
            Test-BatTls $connection.client $Fact ($TimeoutMs * 2)
            $Fact.tlsMs = [int]$watch.ElapsedMilliseconds
        }
        $connection.client.Dispose()
    }
    if ($v4) {
        $Fact.running = 'packet size'
        Measure-BatMtu $pings $v4 $Fact $pingTimeout
    }
    $Fact.running = ''
}

# --------------------------------------------------------------------------
# 3. This computer: adapters, DNS servers, proxy, Internet access, clock
# --------------------------------------------------------------------------

function Get-BatAdapter {
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ("$($nic.OperationalStatus)" -notin 'Up', 'Unknown' -or "$($nic.NetworkInterfaceType)" -eq 'Loopback') { continue }
        $ip = $nic.GetIPProperties()
        $addresses = @($ip.UnicastAddresses | ForEach-Object { $_.Address } | Where-Object { -not $_.IsIPv6LinkLocal } | ForEach-Object { "$_" })
        if (-not $addresses) { continue }
        $mtu = 0
        try { $mtu = $ip.GetIPv4Properties().Mtu } catch { $null = $_ }
        $text = "$($nic.Name) $($nic.Description)"
        @{
            name = $nic.Name; description = $nic.Description; addresses = $addresses; mtu = $mtu
            gateway = [bool]@($ip.GatewayAddresses | Where-Object { "$($_.Address)" -notin '0.0.0.0', '::' })
            dns = @($ip.DnsAddresses | ForEach-Object { "$_" } | Where-Object { $_ -notlike 'fec0:*' })
            vpn = "$($nic.NetworkInterfaceType)" -eq 'Ppp' -or $text -match
                'VPN|WireGuard|Wintun|TAP-Windows|AnyConnect|Cisco Secure|FortiClient|Fortinet|GlobalProtect|PANGP|Zscaler|Netskope|Tailscale|Check Point Virtual|Juniper|Pulse Secure'
        }
    }
}

# Find the proxy for each web target, including automatic configuration scripts
function Resolve-BatProxy($Facts, [string]$Fixed) {
    $system = $null
    if (-not $Fixed) {
        $system = if ($PSVersionTable.PSEdition -eq 'Core') { [Net.Http.HttpClient]::DefaultProxy } else { [Net.WebRequest]::GetSystemWebProxy() }
    }
    foreach ($fact in $Facts) {
        if (-not $fact.web) { continue }
        if ($Fixed) { $fact.proxy = $Fixed; continue }
        if (-not $system) { continue }
        $uri = [uri]"$(if ($fact.useTls) { 'https' } else { 'http' })://$($fact.name)/"
        $found = $system.GetProxy($uri)
        if ($found -and $found.Authority -ne $uri.Authority -and -not $system.IsBypassed($uri)) {
            $fact.proxy = $found.GetLeftPart('Authority')
        }
    }
}

# The same test Windows does to decide whether there is Internet access. A sign-in page answers in its place.
function Test-BatInternet($State, [string]$Url, [int]$TimeoutMs) {
    $uri = [uri]$Url
    $via = if ($State.proxy) { [uri]$State.proxy } else { $uri }
    if ($via.Scheme -ne 'http') { return }
    $resolved = Resolve-BatName $via.DnsSafeHost $TimeoutMs
    if ($resolved.status -ne 'ok') { $State.internet = 'none'; return }
    $connection = Connect-BatAddress $resolved.addresses $via.Port $TimeoutMs
    if ($connection.state -ne 'ok') { $State.internet = 'none'; return }
    try {
        $stream = $connection.client.GetStream()
        $stream.ReadTimeout = $TimeoutMs
        $stream.WriteTimeout = $TimeoutMs
        $path = if ($State.proxy) { $uri.AbsoluteUri } else { $uri.PathAndQuery }
        $response = Invoke-BatHttp $stream "GET $path HTTP/1.1`r`nHost: $($uri.Authority)`r`nConnection: close`r`n`r`n" 2048
        if ($response.code -eq 200 -and $response.body.Contains('Microsoft Connect Test')) {
            $State.internet = 'ok'
            if ($response.headers.ContainsKey('Date') -and -not $response.headers.ContainsKey('Age')) {
                $date = [datetime]::MinValue
                if ([datetime]::TryParseExact($response.headers['Date'], 'r', [cultureinfo]::InvariantCulture, 'None', [ref]$date)) {
                    $State.clockOffset = [int]([datetime]::UtcNow - $date).TotalSeconds
                    $State.clockKnown = $true
                }
            }
        } elseif (-not $State.proxy -and ($response.code -eq 200 -or $response.code -eq 511 -or ($response.code -ge 300 -and $response.code -lt 400))) {
            $State.internet = 'portal'
            if ($response.headers.ContainsKey('Location')) { $State.portal = $response.headers['Location'] }
        }
    } catch { $null = $_ } finally { $connection.client.Dispose() }
}

function Test-BatDnsServer($State, [string]$Name) {
    if ($State.dnsServers) { $State.dnsResults = @(Invoke-BatDnsQuery $State.dnsServers $Name 2000) }
}

# --------------------------------------------------------------------------
# 4. Run the probes in parallel
# --------------------------------------------------------------------------

function Start-BatJob($Pool, [string]$Command, [hashtable]$Parameters, $Fact) {
    $shell = [powershell]::Create()
    $shell.RunspacePool = $Pool
    $null = $shell.AddCommand($Command).AddParameters($Parameters)
    @{ shell = $shell; handle = $shell.BeginInvoke(); fact = $Fact; watch = [Diagnostics.Stopwatch]::StartNew(); command = $Command; done = $false }
}

# Wait for the jobs. A job that hangs is abandoned: the facts it already recorded are kept.
function Wait-BatJob($Jobs, [int]$LimitMs) {
    $clean = $true
    while ($true) {
        $open = @($Jobs | Where-Object { -not $_.done })
        if (-not $open) { break }
        foreach ($job in $open) {
            if ($job.handle.IsCompleted) {
                $job.done = $true
                try { $null = $job.shell.EndInvoke($job.handle) } catch { if ($job.fact) { $job.fact.stuck = $true }; Write-Verbose "$($job.command): $_" }
                foreach ($problem in $job.shell.Streams.Error) { Write-Verbose "$($job.command): $problem" }
                $job.shell.Dispose()
                continue
            }
            # Jobs can queue, so the time counts from when the probe really started
            $watch = if ($job.fact) { $job.fact.watch } else { $job.watch }
            if ($watch -and $watch.ElapsedMilliseconds -gt $LimitMs) {
                $job.done = $true
                $clean = $false
                if ($job.fact) { $job.fact.stuck = $true }
                $null = $job.shell.BeginStop($null, $null)
            }
        }
        Start-Sleep -Milliseconds 10
    }
    $clean
}

function Invoke-Bat($Facts, [string]$Proxy, [bool]$NoProxy, [string]$PublicDns, [int]$TimeoutMs, [string]$InternetUrl = 'http://www.msftconnecttest.com/connecttest.txt') {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $adapters = @(Get-BatAdapter)
    $state = [hashtable]::Synchronized(@{
        adapters = $adapters
        connected = [bool]$adapters
        gateway = [bool]@($adapters | Where-Object { $_.gateway })
        noDhcp = [bool]$adapters -and -not @($adapters | ForEach-Object { $_.addresses } | Where-Object { $_ -notlike '169.254.*' })
        dnsServers = @($adapters | ForEach-Object { $_.dns } | Select-Object -Unique)
        dnsResults = @(); proxy = ''; internet = 'unknown'; portal = ''; clockKnown = $false; clockOffset = 0
    })

    $session = [initialsessionstate]::CreateDefault2()
    foreach ($function in Get-ChildItem -Path 'Function:\*-Bat*') {
        $session.Commands.Add([Management.Automation.Runspaces.SessionStateFunctionEntry]::new($function.Name, $function.Definition))
    }
    $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Min(32, $Facts.Count + 2), $session, $Host)
    $pool.Open()
    $clean = $true
    try {
        # The proxy comes first, because it decides which path the others follow
        $internet = New-BatFact -HostName ([uri]$InternetUrl).DnsSafeHost -Port ([uri]$InternetUrl).Port -Tls $false -Web $true -Known $true -Label ''
        if (-not $NoProxy) {
            $job = Start-BatJob $pool 'Resolve-BatProxy' @{ Facts = @($Facts) + $internet; Fixed = $Proxy } $null
            $clean = Wait-BatJob @($job) 8000
        }
        $state.proxy = $internet.proxy
        $hostsText = ''
        if ([Environment]::OSVersion.Platform -eq 'Win32NT') {
            try { $hostsText = [IO.File]::ReadAllText((Join-Path ([Environment]::SystemDirectory) 'drivers\etc\hosts')) } catch { $null = $_ }
        }
        $jobs = @(foreach ($fact in $Facts) {
            $fact.hostsFile = -not $fact.isAddress -and $hostsText -match "(?im)^[ \t]*[0-9a-f.:]+[ \t][^#\r\n]*(?<![\w.-])$([regex]::Escape($fact.host))(?![\w.-])"
            # Only names that everyone knows are sent to a public DNS server, unless the user asked for more
            $compare = if ($PublicDns) { $PublicDns } elseif ($fact.known) { '1.1.1.1' } else { '' }
            Start-BatJob $pool 'Invoke-BatProbe' @{ Fact = $fact; DnsServer = $state.dnsServers; PublicDns = $compare; TimeoutMs = $TimeoutMs } $fact
        })
        $names = @($Facts | Where-Object { -not $_.isAddress -and $_.host.Contains('.') } | ForEach-Object { $_.host })
        $jobs += Start-BatJob $pool 'Test-BatDnsServer' @{ State = $state; Name = @($names + 'www.msftconnecttest.com')[0] } $null
        $jobs += Start-BatJob $pool 'Test-BatInternet' @{ State = $state; Url = $InternetUrl; TimeoutMs = $TimeoutMs } $null
        $clean = (Wait-BatJob $jobs ($TimeoutMs * 6 + 10000)) -and $clean
    } finally {
        if ($clean) { $pool.Dispose() } else { $null = $pool.BeginClose($null, $null) }   # closing would wait for the stuck job
    }
    New-BatReport $Facts $state ([Math]::Round($watch.Elapsed.TotalSeconds, 1))
}

# --------------------------------------------------------------------------
# 5. Verdict: from facts to an answer. No network access from here on.
# --------------------------------------------------------------------------

function New-BatVerdict([string]$Code, [string]$Answer, [string]$Title, [string]$Summary, [string]$Who, [string]$Next, [string]$NextMany) {
    # Title and NextMany replace Summary and Next when several targets share the cause
    @{ code = $Code; answer = $Answer; title = $Title; summary = $Summary; who = $Who; next = $Next; nextMany = if ($NextMany) { $NextMany } else { $Next } }
}

function Format-BatDuration([int]$Seconds) {
    $s = [Math]::Abs($Seconds)
    if ($s -ge 172800) { "$([Math]::Round($s / 86400)) days" } elseif ($s -ge 7200) { "$([Math]::Round($s / 3600)) hours" }
    elseif ($s -ge 120) { "$([Math]::Round($s / 60)) minutes" } else { "$s seconds" }
}

# Answer: yes (it is the network), no, or unsure. When two causes give the same signal, Bat says so.
function Get-BatVerdict($F, $State) {
    $n = $F.name
    $network = 'your network team'; $owner = 'the owner of the service'; $pc = 'whoever manages this computer'

    if ($F.stuck) {
        return New-BatVerdict 'stuck' 'unsure' 'Some checks did not finish.' "The check of $n did not finish: it hung at the $($F.running) step." $pc `
            'Run Bat again. If it repeats, look for security software that holds connections.'
    }

    # Proxy
    $proxyName = if ($F.proxy) { ([uri]$F.proxy).Authority } else { '' }
    $proxyDown = switch ($F.proxyState) {
        'dns' { "The name of the proxy $proxyName cannot be found." }
        'timeout' { "The proxy $proxyName does not answer." }
        'refused' { "The proxy $proxyName refuses connections." }
        'unreachable' { "There is no route to the proxy $proxyName." }
        'denied' { "Software on this computer blocks the connection to the proxy $proxyName." }
        default { '' }
    }
    if ($proxyDown) {
        $next = if ($F.direct -eq 'ok') { 'Without the proxy the target answers: check whether this proxy setting is still right for this network.' }
            else { 'Check that the proxy is running and that this computer is on the network, or VPN, where the proxy lives.' }
        return New-BatVerdict 'proxy-down' 'yes' $proxyDown $proxyDown $network $next
    }
    switch ($F.proxyState) {
        'blocked' { return New-BatVerdict 'proxy-block' 'yes' "The proxy $proxyName blocks some targets." "The proxy $proxyName refuses to open $n (HTTP $($F.proxyDetail))." $network "Ask for $($F.host) to be allowed on the proxy." 'Ask for the names below to be allowed on the proxy.' }
        'auth' { return New-BatVerdict 'proxy-auth' 'unsure' "The proxy $proxyName asks for a sign-in, so Bat cannot see further." "The proxy $proxyName asks for a sign-in before it opens $n." $network 'The proxy works. Bat never sends credentials: test the target in a browser, or run Bat from a network without this proxy.' }
        'gateway' { return New-BatVerdict 'proxy-gateway' 'unsure' "The proxy $proxyName answers, but cannot reach some targets." "The proxy $proxyName answers, but cannot reach $n." $network $(if ($F.direct -eq 'ok') { 'The target answers without the proxy, so check the proxy first: its DNS, its firewall rules, its Internet access.' } else { 'Either the proxy has a problem on its way out, or the service is down. Try the service from another network.' }) }
        'stalled' { return New-BatVerdict 'proxy-gateway' 'unsure' "The proxy $proxyName accepts connections, then stops answering." "The proxy $proxyName accepts the connection, then stops answering when asked for $n." $network $(if ($F.direct -eq 'ok') { 'The target answers without the proxy, so check the proxy first.' } else { 'Either the proxy is overloaded, or it is waiting for a service that is down. Try the service from another network.' }) }
        { $_ -in 'cut', 'other' } { return New-BatVerdict 'proxy-odd' 'unsure' "The proxy $proxyName closes the connection without an answer." "The proxy $proxyName closed the connection when asked for $n." $network 'Check that the address is a web proxy and that this computer is allowed to use it.' }
        'unsupported' { return New-BatVerdict 'proxy-unsupported' 'unsure' "Bat cannot test the proxy $($F.proxy)." "Bat cannot test the proxy $($F.proxy): only http:// proxies are supported." $network 'Test the target in a browser.' }
    }

    # DNS
    if ($F.dns -notin 'ok', 'notrun') {
        if ($F.hostsFile) { return New-BatVerdict 'hosts-file' 'no' 'The hosts file of this computer blocks some names.' "The hosts file of this computer blocks $($F.host)." $pc 'Remove the line from C:\Windows\System32\drivers\etc\hosts.' }
        $statuses = @($F.dnsServers | ForEach-Object { $_.status })
        $list = @($F.dnsServers | ForEach-Object { $_.server }) -join ', '
        $dead = @($F.dnsServers | Where-Object { $_.status -eq 'silent' } | ForEach-Object { $_.server }) -join ', '
        if ($statuses -and -not @($statuses | Where-Object { $_ -ne 'silent' })) {
            $title = if ($statuses.Count -eq 1) { "The DNS server $list does not answer." } else { "None of the DNS servers answers ($list)." }
            return New-BatVerdict 'dns-down' 'yes' $title $title $network 'Check the DNS servers and the path to them. If you are on a VPN, reconnect it.'
        }
        if ('blocked' -in $statuses) {
            return New-BatVerdict 'dns-filter' 'yes' 'Your DNS blocks some names.' "The name $($F.host) is blocked by a DNS filter ($list)." $network "Ask for $($F.host) to be allowed on the DNS filter." 'Ask for the names below to be allowed on the DNS filter.'
        }
        if ('found' -in $statuses) {
            if ($dead) { return New-BatVerdict 'dns-slow' 'yes' "A DNS server does not answer ($dead), so names take too long." "$($F.host) was not resolved in time: the DNS server $dead does not answer, another one does." $network "Repair $dead or remove it from the network settings." }
            return New-BatVerdict 'dns-client' 'unsure' 'The DNS servers know the name, but this computer cannot resolve it.' "The DNS servers find $($F.host), but this computer does not." $pc 'Run "ipconfig /flushdns". Then check name resolution policies (NRPT) and VPN or security software that filters DNS.'
        }
        if ($F.publicDns -eq 'found') {
            return New-BatVerdict 'dns-filter' 'yes' 'Your DNS does not resolve names that exist.' "$($F.host) exists, but your DNS servers ($list) do not resolve it." $network 'Check DNS filtering and the forwarders of the DNS servers.'
        }
        if ('nxdomain' -in $statuses -or 'nodata' -in $statuses) {
            if ($F.publicDns -in 'nxdomain', 'nodata') {
                return New-BatVerdict 'dns-noname' 'unsure' 'Some names have no address, neither in your DNS nor in the public one.' "$($F.host) has no address, neither in your DNS nor in the public one." $owner 'Check the spelling. If it is an internal name, you may need the VPN or the company network.'
            }
            return New-BatVerdict 'dns-noname' 'unsure' 'The DNS servers answer, but have no address for some names.' "Your DNS servers answer, but have no address for $($F.host)." $owner 'Check the spelling. If it is an internal name, you may need the VPN or the company network.'
        }
        if ('servfail' -in $statuses -or 'refused' -in $statuses) {
            return New-BatVerdict 'dns-fail' 'unsure' 'The DNS servers answer with an error.' "Your DNS servers ($list) answer with an error for $($F.host)." $network 'Check their forwarders. If other names work, the DNS of that domain may be broken.'
        }
        return New-BatVerdict 'dns-unknown' 'unsure' 'Some names cannot be resolved.' "$($F.host) cannot be resolved." $network 'Check the spelling, and use the full name with its domain.'
    }

    # A name that points to this computer or to nowhere is a block, if the connection then fails
    $broken = $F.tcp -notin 'ok', 'notrun' -or ($F.useTls -and $F.tls -ne 'ok')
    $nowhere = $F.addresses -and -not @($F.addresses | Where-Object { $_ -notmatch '^(0\.0\.0\.0|127\..*|::|::1)$' })
    if ($broken -and $nowhere -and -not $F.isAddress -and $F.host -ne 'localhost') {
        if ($F.hostsFile) { return New-BatVerdict 'hosts-file' 'no' 'The hosts file of this computer blocks some names.' "The hosts file of this computer sends $($F.host) to $($F.addresses[0])." $pc 'Remove the line from C:\Windows\System32\drivers\etc\hosts.' }
        return New-BatVerdict 'dns-filter' 'yes' 'Your DNS blocks some names.' "DNS answers $($F.addresses[0]) for $($F.host): the name is blocked by a DNS filter." $network "Ask for $($F.host) to be allowed on the DNS filter." 'Ask for the names below to be allowed on the DNS filter.'
    }

    # TCP
    switch ($F.tcp) {
        'refused' { return New-BatVerdict 'tcp-refused' 'unsure' 'Some servers answer, but refuse the connection.' "$($F.host) answers, but refuses connections on port $($F.port)." $owner 'Most often the service is stopped or uses another port. If it runs, a firewall is rejecting the connection.' }
        'denied' { return New-BatVerdict 'tcp-denied' 'yes' 'Software on this computer blocks the connection.' "Software on this computer blocks the connection to $n." $pc 'Check the outbound rules of Windows Firewall and the security software.' }
        'unreachable' { return New-BatVerdict 'tcp-unreachable' 'yes' 'There is no route to some targets.' "There is no route to $n." $network 'Check the routing, the VPN and whether the network of the target is reachable from here.' }
        'timeout' {
            if ($F.ping -eq 'yes') { return New-BatVerdict 'tcp-filtered' 'yes' 'Some servers are on, but a firewall drops the connection.' "$($F.host) answers to ping, but port $($F.port) is silent: a firewall drops the connection." $network "Look for a rule missing for port $($F.port), on the path or on the server itself." 'Look for missing firewall rules, on the path or on the servers themselves.' }
            return New-BatVerdict 'tcp-silent' 'unsure' 'Some targets do not answer at all.' "$n does not answer at all: either a firewall drops the connection or the server is off." $network "Ask whether the server is on. If it is, look for a firewall rule missing for port $($F.port)." 'Ask whether the servers are on. If they are, look for missing firewall rules.'
        }
        { $_ -in 'cut', 'other' } { return New-BatVerdict 'tcp-odd' 'unsure' 'Some connections fail in an unusual way.' "The connection to $n fails in an unusual way." $network 'Check security software on this computer and the firewalls on the path.' }
    }

    # TLS
    if ($F.useTls) {
        $clockWrong = $State.clockKnown -and [Math]::Abs($State.clockOffset) -gt 300
        if ($clockWrong -and $F.badDate) {
            $side = if ($State.clockOffset -gt 0) { 'ahead' } else { 'behind' }
            $title = "The clock of this computer is $(Format-BatDuration $State.clockOffset) $side, so certificates look invalid."
            return New-BatVerdict 'clock' 'no' $title $title $pc 'Set the clock, then find out why time synchronisation stopped.'
        }
        $external = $F.known -or $F.proxy -or @($F.addresses | Where-Object { -not (Test-BatPrivateAddress $_) })
        switch ($F.tls) {
            'timeout' {
                if ($F.mtuSilent) { return New-BatVerdict 'mtu' 'yes' "Large packets get lost: nothing above $($F.mtu) bytes gets through." "The connection to $n opens, then stalls: packets above $($F.mtu) bytes are lost without a message." $network "Set the MTU of the VPN or tunnel to $($F.mtu) or less, or adjust the TCP MSS on the firewall, and let ICMP `"fragmentation needed`" through." }
                return New-BatVerdict 'tls-stall' 'unsure' 'Some connections open, then stall.' "The connection to $n opens, then stalls during the TLS handshake." $network 'A firewall that inspects traffic, a packet size problem or an overloaded server look the same from here. Try from another network.'
            }
            { $_ -in 'cut', 'other' } {
                if ($F.known) { return New-BatVerdict 'tls-cut' 'yes' 'Something on the path closes encrypted connections.' "The connection to $n opens, then is closed during the TLS handshake. This service does not normally do that." $network "Look for a web filter or a firewall that blocks $($F.host) by name." 'Look for a web filter or a firewall that blocks the names below.' }
                return New-BatVerdict 'tls-cut' 'unsure' 'Some connections are closed during the TLS handshake.' "The connection to $n opens, then is closed during the TLS handshake." $network "Either a firewall blocks $($F.host) by name, or the service does not speak TLS on this port. Try from another network." 'Either a firewall blocks these names, or the services do not speak TLS on these ports. Try from another network.'
            }
            'handshake' { return New-BatVerdict 'tls-version' 'no' 'This computer and some servers have no TLS version or cipher in common.' "$n and this computer cannot agree on a TLS version or cipher." $owner 'Check the TLS versions and ciphers enabled on the server and on this computer.' }
            'untrusted' {
                $signer = if ($F.issuer -eq $F.subject) { 'self-signed, so this computer does not trust it' } else { "signed by `"$($F.issuer)`", which this computer does not trust" }
                $text = "The certificate of $n is $signer."
                if ($F.known) { return New-BatVerdict 'tls-intercepted' 'yes' "TLS is inspected, and this computer does not trust the inspector (`"$($F.issuer)`")." $text $network 'A firewall or proxy replaces the certificates and its own is not installed here. Install it, or exclude this service from inspection.' }
                if ($external) { return New-BatVerdict 'tls-untrusted' 'unsure' 'Some certificates are not trusted by this computer.' $text $network 'If that name belongs to your firewall or proxy, its certificate is missing on this computer. Otherwise the server uses a private certificate or does not send its intermediate one.' }
                return New-BatVerdict 'tls-untrusted' 'no' 'Some servers use certificates that this computer does not trust.' $text $owner 'Install the certificate of the internal authority on this computer, or have the server send its full chain.'
            }
            'expired' {
                if (-not $F.badDate) { return New-BatVerdict 'tls-expired' 'no' 'A certificate in the chain of some servers has expired.' "A certificate in the chain of $n has expired." $owner 'Renew the chain on the server.' }
                $early = [datetime]::UtcNow -lt $F.validFrom
                $text = if ($early) { "The certificate of $n is not valid before $($F.validFrom.ToString('yyyy-MM-dd'))." } else { "The certificate of $n expired on $($F.validTo.ToString('yyyy-MM-dd'))." }
                if (-not $State.clockKnown) { return New-BatVerdict 'tls-expired' 'unsure' 'Some certificates are out of date, or the clock of this computer is wrong.' $text $owner 'First check the date and time of this computer: Bat could not verify them.' }
                return New-BatVerdict 'tls-expired' 'no' 'Some certificates are out of date.' $text $owner 'Renew the certificate.'
            }
            'wrongname' { return New-BatVerdict 'tls-wrongname' 'unsure' 'Some servers present a certificate for another name.' "The server that answers for $($F.host) presents a certificate for `"$($F.subject)`"." $owner 'Either the certificate is wrong or DNS points to the wrong server. Check the address with the owner.' }
            'notrun' { return New-BatVerdict 'stuck' 'unsure' 'Some checks did not finish.' "The check of $n did not finish." $pc 'Run Bat again.' }
        }
    }
    New-BatVerdict 'ok' 'no' 'Everything answers.' "$n answers." '' ''
}

# One answer for the whole run
function Get-BatConclusion($Facts, $State) {
    $total = $Facts.Count
    $failed = @($Facts | Where-Object { $_.verdict.code -ne 'ok' })
    if (-not $failed) {
        $text = if ($total -eq 1) { "$($Facts[0].name) answers: the path works at every step." } else { "$(if ($total -eq 2) { 'Both' } else { "All $total" }) targets answer: the path works at every step." }
        return @{ answer = 'no'; code = 'ok'; headline = $text; count = ''; who = ''; next = 'Look at the application, the account or the service itself.'; others = @() }
    }
    $count = if ($total -gt 1) { "$($failed.Count) of $total targets affected." } else { '' }
    $make = { param($Code, $Text, $Who, $Next) @{ answer = 'yes'; code = $Code; headline = $Text; count = $count; who = $Who; next = $Next; others = @() } }

    # Causes that explain every failure at once
    if (-not $State.connected) { return & $make 'offline' 'This computer is not connected to any network.' 'whoever manages this computer' 'Check the cable, the Wi-Fi and the adapter.' }
    if ($State.noDhcp) { return & $make 'no-dhcp' 'This computer did not receive an address from the network.' 'your network team' 'Check the DHCP server, the cable and the switch port or VLAN.' }
    if ($State.internet -eq 'portal' -and @($failed | Where-Object { $_.verdict.code -match '^(tcp|tls|dns)-' })) {
        return & $make 'portal' 'This network wants you to sign in first.' 'you, from this computer' "Open a browser and complete the sign-in page$(if ($State.portal) { " ($($State.portal))" })."
    }
    if ($total -gt 1 -and $failed.Count -eq $total -and $State.internet -eq 'none' -and
        -not @($failed | Where-Object { $_.verdict.code -notin 'tcp-silent', 'tcp-unreachable' })) {
        return & $make 'no-way-out' 'Nothing outside this computer answers, whatever the target.' 'your network team' $(
            if ($State.gateway) { 'Check the gateway, the firewall and the Internet line.' } else { 'This computer has no default gateway: check its network settings.' })
    }

    # Otherwise the most certain and most frequent cause comes first
    $groups = @($failed | Group-Object { $_.verdict.code } | Sort-Object `
        @{ Expression = { switch ($_.Group[0].verdict.answer) { 'yes' { 0 } 'unsure' { 1 } default { 2 } } } }, @{ Expression = 'Count'; Descending = $true }, Name)
    $main = $groups[0].Group
    $v = $main[0].verdict
    @{
        answer = $v.answer; code = $v.code; headline = if ($main.Count -gt 1) { $v.title } else { $v.summary }
        count = if ($total -gt 1) { "$($main.Count) of $total targets affected." } else { '' }; who = $v.who; next = if ($main.Count -gt 1) { $v.nextMany } else { $v.next }
        others = @($groups | Select-Object -Skip 1 | ForEach-Object {
            $first = $_.Group[0].verdict
            if ($_.Count -gt 1) { "$($first.title) ($($_.Count) targets)" } else { $first.summary }
        })
    }
}

# Things that did not cause a failure, but that the reader wants to know
function Get-BatNote($Facts, $State) {
    if ($State.clockKnown -and [Math]::Abs($State.clockOffset) -gt 300 -and -not @($Facts | Where-Object { $_.verdict.code -eq 'clock' })) {
        "The clock of this computer is $(Format-BatDuration $State.clockOffset) $(if ($State.clockOffset -gt 0) { 'ahead' } else { 'behind' }). Beyond 5 minutes, Kerberos sign-ins fail."
    }
    $dead = @($State.dnsResults | Where-Object { $_.status -eq 'silent' } | ForEach-Object { $_.server })
    if ($dead -and $dead.Count -lt @($State.dnsResults).Count) {
        "The DNS server $($dead -join ', ') does not answer. The others do, but names can resolve slowly."
    }
    $slow = @($Facts | Where-Object { $_.dns -eq 'ok' -and $_.dnsMs -gt 1000 })
    if ($slow) { "Name resolution is slow: up to $(($slow | ForEach-Object { $_.dnsMs } | Measure-Object -Maximum).Maximum) ms." }
    $inspected = @($Facts | Where-Object { $_.tls -eq 'ok' -and $_.root -eq 'private' -and ($_.known -or $_.proxy -or @($_.addresses | Where-Object { -not (Test-BatPrivateAddress $_) })) })
    foreach ($group in $inspected | Group-Object { $_.issuer }) {
        $sure = @($group.Group | Where-Object { $_.known }).Count -gt 0
        "$(if ($sure) { 'TLS is inspected' } else { 'TLS is probably inspected' }): the certificate of $(@($group.Group | ForEach-Object { $_.host }) -join ', ') is signed by `"$($group.Name)`", an authority added to this computer. Programs that do not use the Windows certificate store can fail."
    }
    foreach ($f in $Facts | Where-Object { $_.tcp -eq 'ok' }) {
        # An IPv6 address without an IPv6 route is normal and costs nothing
        $bad = @($f.tcpResults | Where-Object { $_.state -ne 'ok' -and -not ($_.state -eq 'unreachable' -and $_.address.Contains(':')) })
        if ($bad) { "$($f.host): $($bad.Count) of $(@($f.tcpResults).Count) addresses did not answer in time ($(@($bad | ForEach-Object { $_.address }) -join ', ')). Connections can be slow or fail now and then." }
    }
    foreach ($f in $Facts | Where-Object { $_.hostsFile -and $_.verdict.code -ne 'hosts-file' }) { "$($f.host) is set in the hosts file of this computer, so DNS is not used." }
    $small = @($Facts | Where-Object { $_.mtuSilent -and $_.verdict.code -ne 'mtu' })
    if ($small) { "Large pings are lost on the way to $(@($small | ForEach-Object { $_.host }) -join ', ') (largest answered: $(($small | ForEach-Object { $_.mtu } | Measure-Object -Minimum).Minimum) bytes). If uploads stall, check the MTU; some servers simply ignore large pings." }
    foreach ($a in $State.adapters | Where-Object { $_.vpn }) { "A VPN adapter is active: $($a.name)$(if ($a.mtu -gt 0) { ", MTU $($a.mtu)" })." }
    if ($State.internet -eq 'portal' -and -not @($Facts | Where-Object { $_.verdict.code -ne 'ok' })) { 'The Internet check of Windows is answered by another page. If Windows shows "No Internet", this is why.' }
}

# What happened at each step, for the text and HTML reports
function Get-BatStep($F) {
    $words = @{
        timeout = 'no answer'; refused = 'refused'; unreachable = 'no route'; denied = 'blocked on this computer'; cut = 'connection closed'; other = 'failed'
        failed = 'not found'; dns = 'name not found'; blocked = "refused, HTTP $($F.proxyDetail)"; auth = 'asks for a sign-in'; stalled = 'stops answering'; gateway = 'cannot reach the target'
        unsupported = 'not supported'; handshake = 'no common version'; untrusted = 'certificate not trusted'
        expired = 'certificate out of date'; wrongname = 'certificate for another name'
    }
    $step = { param($Name, $State, $Good) @{ name = $Name; ok = $State -eq 'ok'; text = if ($State -eq 'ok') { $Good } elseif ($words.ContainsKey($State)) { $words[$State] } else { $State } } }
    if ($F.proxyState -ne 'none') { & $step 'Proxy' $F.proxyState "$($F.proxyMs) ms" }
    elseif ($F.proxy) { & $step 'Proxy' 'not finished' '' }
    if ($F.dns -ne 'notrun' -and -not $F.isAddress) { & $step 'DNS' $F.dns "$($F.dnsMs) ms" }
    if ($F.tcp -ne 'notrun') { & $step 'TCP' $F.tcp "$($F.tcpMs) ms" }
    if ($F.tls -ne 'notrun') { & $step 'TLS' $F.tls "$($F.tlsMs) ms" }
}

function New-BatReport($Facts, $State, [double]$Seconds) {
    foreach ($f in $Facts) { $f.verdict = Get-BatVerdict $f $State }
    $end = Get-BatConclusion $Facts $State
    [pscustomobject][ordered]@{
        tool = 'Bat'; version = $BatVersion; time = (Get-Date).ToString('yyyy-MM-dd HH:mm'); computer = [Environment]::MachineName; seconds = $Seconds
        answer = $end.answer; cause = $end.code; headline = $end.headline; count = $end.count; who = $end.who; next = $end.next; others = @($end.others)
        notes = @(Get-BatNote $Facts $State)
        environment = [pscustomobject][ordered]@{
            internet = $State.internet; proxy = $State.proxy; clockOffsetSeconds = if ($State.clockKnown) { $State.clockOffset } else { $null }
            dnsServers = @($State.dnsResults | ForEach-Object { [pscustomobject][ordered]@{ server = $_.server; answers = $_.status -ne 'silent'; ms = $_.ms } })
            adapters = @($State.adapters | ForEach-Object { [pscustomobject][ordered]@{ name = $_.name; addresses = @($_.addresses); mtu = $_.mtu; vpn = $_.vpn } })
        }
        targets = @($Facts | ForEach-Object {
            $f = $_
            [pscustomobject][ordered]@{
                target = $f.name; label = $f.label; answer = $f.verdict.answer; cause = $f.verdict.code; summary = $f.verdict.summary; next = $f.verdict.next
                steps = @(Get-BatStep $f | ForEach-Object { [pscustomobject][ordered]@{ name = $_.name; ok = $_.ok; text = $_.text } })
                proxy = $f.proxy; addresses = @($f.addresses)
                connections = @($f.tcpResults | ForEach-Object { [pscustomobject][ordered]@{ address = $_.address; state = $_.state; ms = $_.ms } })
                tlsVersion = $f.tlsVersion; certificate = $f.subject; issuer = $f.issuer; rootCertificate = $f.root
                validTo = if ($f.validTo) { $f.validTo.ToString('yyyy-MM-dd') } else { '' }
                largestPacket = if ($f.mtu) { $f.mtu } else { $null }
            }
        })
    }
}

# --------------------------------------------------------------------------
# 6. Output
# --------------------------------------------------------------------------

$BatAnswers = @{ yes = 'YES'; no = 'NO'; unsure = 'NOT SURE' }

function Write-BatText($Report) {
    $colors = @{ yes = 'Red'; no = 'Green'; unsure = 'Yellow' }
    Write-Host ''
    Write-Host 'Is it the network?  ' -NoNewline
    Write-Host $BatAnswers[$Report.answer] -ForegroundColor $colors[$Report.answer]
    Write-Host ''
    Write-Host "  $($Report.headline)"
    if ($Report.count) { Write-Host "  $($Report.count)" }
    if ($Report.who) { Write-Host "  Who can fix it: $($Report.who)" }
    if ($Report.next) { Write-Host "  Next: $($Report.next)" }
    foreach ($other in $Report.others) { Write-Host "  Also: $other" }
    Write-Host ''
    $width = ($Report.targets | ForEach-Object { $_.target.Length } | Measure-Object -Maximum).Maximum
    foreach ($t in $Report.targets) {
        Write-Host "  $($t.target.PadRight($width))" -NoNewline
        foreach ($s in $t.steps) {
            Write-Host "  $($s.name) " -NoNewline
            if ($s.ok) { Write-Host $s.text.PadLeft(7) -NoNewline -ForegroundColor Green } else { Write-Host $s.text -NoNewline -ForegroundColor Red }
        }
        Write-Host ''
    }
    if ($Report.notes) {
        Write-Host ''
        Write-Host '  Worth knowing'
        foreach ($note in $Report.notes) { Write-Host "  - $note" }
    }
    Write-Host ''
    Write-Host "  Checked in $($Report.seconds.ToString([cultureinfo]::InvariantCulture)) s" -ForegroundColor DarkGray
}

function ConvertTo-BatHtml($Report) {
    $e = { param($Text) [Net.WebUtility]::HtmlEncode("$Text") }
    $style = @'
:root{--bg:#f6f7f8;--card:#fff;--ink:#1b2126;--soft:#5a656e;--line:#d9dee2;--yes:#a3123a;--unsure:#8a6100;--no:#1f6b45}
@media(prefers-color-scheme:dark){:root{--bg:#14181b;--card:#1c2226;--ink:#e6eaed;--soft:#9ca8b0;--line:#323b41;--yes:#ff7d9c;--unsure:#e6b84a;--no:#74c79b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}h1{font-size:30px;line-height:1.2;margin:4px 0 12px;text-wrap:balance}
h2{font-size:20px;margin:40px 0 12px}p{margin:0 0 8px;max-width:75ch;overflow-wrap:anywhere}.soft{color:var(--soft)}
.yes{color:var(--yes)}.unsure{color:var(--unsure)}.no{color:var(--no)}.lead{font-size:19px;font-weight:600}
.t{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 18px;margin:0 0 10px}
.t h3{margin:0 0 8px;font-size:17px;overflow-wrap:anywhere}.t h3 span{font-weight:400;color:var(--soft)}.t p{margin:8px 0 0}
ol{list-style:none;display:flex;flex-wrap:wrap;gap:8px;margin:0;padding:0}
ol li{border:1px solid var(--line);border-radius:6px;padding:4px 12px;font-size:14px;font-variant-numeric:tabular-nums}
ol li b{margin-right:6px}ol .good{color:var(--no)}ol .fail{color:var(--yes);border-color:currentColor}
ul{padding-left:20px;margin:0}ul li{margin:0 0 6px;max-width:75ch;overflow-wrap:anywhere}
summary{cursor:pointer;color:var(--soft);font-size:14px;margin-top:8px}summary:focus-visible{outline:2px solid var(--unsure);outline-offset:2px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:8px 0 0;font-size:14px}dt{color:var(--soft)}dd{margin:0;overflow-wrap:anywhere}
@media print{body{background:#fff}.t{break-inside:avoid}}
'@
    $out = [Collections.Generic.List[string]]::new()
    $out.Add('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">' +
        "<meta name=`"viewport`" content=`"width=device-width,initial-scale=1`"><title>Bat report</title><style>$style</style></head><body><main>")
    $out.Add("<p class=`"soft`">Bat report &middot; $(& $e $Report.computer) &middot; $(& $e $Report.time)</p>")
    $out.Add("<h1>Is it the network? <span class=`"$($Report.answer)`">$($BatAnswers[$Report.answer])</span></h1>")
    $out.Add("<p class=`"lead`">$(& $e $Report.headline)</p>")
    if ($Report.count) { $out.Add("<p>$(& $e $Report.count)</p>") }
    if ($Report.who) { $out.Add("<p><b>Who can fix it:</b> $(& $e $Report.who)</p>") }
    if ($Report.next) { $out.Add("<p><b>Next:</b> $(& $e $Report.next)</p>") }
    foreach ($other in $Report.others) { $out.Add("<p><b>Also:</b> $(& $e $other)</p>") }
    if ($Report.notes) {
        $out.Add('<h2>Worth knowing</h2><ul>')
        foreach ($note in $Report.notes) { $out.Add("<li>$(& $e $note)</li>") }
        $out.Add('</ul>')
    }
    $out.Add('<h2>Step by step</h2>')
    foreach ($t in $Report.targets | Sort-Object { $_.cause -eq 'ok' }) {
        $out.Add("<section class=`"t`"><h3>$(& $e $t.target)$(if ($t.label) { " <span>$(& $e $t.label)</span>" })</h3><ol>")
        foreach ($s in $t.steps) { $out.Add("<li class=`"$(if ($s.ok) { 'good' } else { 'fail' })`"><b>$(& $e $s.name)</b>$(& $e $s.text)</li>") }
        $out.Add('</ol>')
        if ($t.cause -ne 'ok') { $out.Add("<p>$(& $e $t.summary)$(if ($t.next -ne $Report.next) { ' ' + (& $e $t.next) })</p>") }
        $rows = [ordered]@{
            'Proxy' = $t.proxy
            'Addresses' = if ($t.connections) { @($t.connections | ForEach-Object { "$($_.address) ($(if ($_.state -eq 'ok') { "$($_.ms) ms" } else { $_.state }))" }) -join ', ' } else { $t.addresses -join ', ' }
            'TLS' = $t.tlsVersion; 'Certificate' = $t.certificate; 'Issued by' = $t.issuer; 'Valid until' = $t.validTo
            'Largest packet' = if ($t.largestPacket) { "$($t.largestPacket) bytes" } else { '' }
        }
        $filled = @($rows.Keys | Where-Object { $rows[$_] })
        if ($filled) {
            $out.Add('<details><summary>Details</summary><dl>')
            foreach ($key in $filled) { $out.Add("<dt>$key</dt><dd>$(& $e $rows[$key])</dd>") }
            $out.Add('</dl></details>')
        }
        $out.Add('</section>')
    }
    $env = $Report.environment
    $out.Add('<h2>This computer</h2><dl>')
    foreach ($a in $env.adapters) { $out.Add("<dt>$(if ($a.vpn) { 'VPN adapter' } else { 'Adapter' })</dt><dd>$(& $e "$($a.name): $($a.addresses -join ', ')")</dd>") }
    foreach ($d in $env.dnsServers) { $out.Add("<dt>DNS server</dt><dd>$(& $e $d.server) ($(if ($d.answers) { "$($d.ms) ms" } else { 'no answer' }))</dd>") }
    $out.Add("<dt>Proxy</dt><dd>$(if ($env.proxy) { & $e $env.proxy } else { 'none' })</dd>")
    $access = @{ ok = 'yes'; portal = 'sign-in page'; none = 'no'; unknown = 'not known' }[$env.internet]
    $out.Add("<dt>Internet access</dt><dd>$access</dd></dl>")
    $out.Add("<p class=`"soft`" style=`"margin-top:40px`">Bat $($Report.version). This file describes your network: share it with care.</p></main></body></html>")
    $out -join "`n"
}

# --------------------------------------------------------------------------
# 7. Command line
# --------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }                               # dot-sourced by the tests

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') {
    Write-Host 'Bat cannot run here: a security policy limits PowerShell on this computer (Constrained Language Mode).'
    exit 2
}
try {
    if ($Proxy -and $NoProxy) { throw 'Use either -Proxy or -NoProxy.' }
    if ($Proxy) {
        if ($Proxy -notmatch '^[a-z0-9]+://') { $Proxy = "http://$Proxy" }
        $uri = $null
        if (-not [uri]::TryCreate($Proxy, 'Absolute', [ref]$uri) -or -not $uri.Host) { throw "'$Proxy' is not a valid proxy address." }
        $Proxy = $uri.GetLeftPart('Authority')
    }
    $resolve = { param($Path) $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
    $facts = @(foreach ($text in $Target -split '[,;\s]+' -ne '') { ConvertTo-BatTarget $text '' $false })
    if ($TargetFile) {
        $TargetFile = & $resolve $TargetFile
        if (-not (Test-Path -LiteralPath $TargetFile -PathType Leaf)) { throw "File not found: $TargetFile" }
        $facts += @(Read-BatTargetFile $TargetFile)
        if (-not $facts) { throw "No targets in $TargetFile" }
    }
    if ($Tenant -and -not $Preset) { $Preset = 'Microsoft365' }
    if (-not $facts -and -not $Preset) { $Preset = 'Microsoft365' }
    if ($Preset) { $facts += @($BatPresets[$Preset] | ForEach-Object { ConvertTo-BatTarget $_[1] $_[0] $true }) }
    if ($Tenant) { $facts += ConvertTo-BatTarget "$Tenant.sharepoint.com" 'SharePoint' $false }
    $names = [Collections.Generic.HashSet[string]]::new()
    $facts = @($facts | Where-Object { $names.Add($_.name) })                         # no duplicates, same order

    # Fail on a bad output path before the checks, not after
    $files = @{}
    foreach ($pair in @(@('Html', $Html), @('Json', $Json))) {
        if (-not $pair[1]) { continue }
        $path = & $resolve $pair[1]
        if ($path -eq $TargetFile) { throw 'An output file has the same path as the target file.' }
        $folder = Split-Path -Parent $path
        if ($folder -and -not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        $files[$pair[0]] = $path
    }
    if ($files.Count -eq 2 -and $files.Html -eq $files.Json) { throw 'The two output files have the same path.' }

    $report = Invoke-Bat $facts $Proxy $NoProxy.IsPresent "$PublicDns" $TimeoutMs
    Write-BatText $report
    if ($files.ContainsKey('Html')) { [IO.File]::WriteAllText($files.Html, (ConvertTo-BatHtml $report)); Write-Host "  Report: $($files.Html)" }
    if ($files.ContainsKey('Json')) { [IO.File]::WriteAllText($files.Json, (ConvertTo-Json $report -Depth 6)); Write-Host "  JSON: $($files.Json)" }
    Write-Host ''
    if ($PassThru) { $report }
} catch {
    [Console]::Error.WriteLine("bat: $($_.Exception.Message)")
    Write-Verbose "$($_.InvocationInfo.PositionMessage)"
    exit 2
}
