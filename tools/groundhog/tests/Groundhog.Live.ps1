# Uses real registries and servers, so it runs apart from the tests: Invoke-Pester tests/Groundhog.Live.ps1
BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Shell = (Get-Process -Id $PID).Path
    function Invoke-Hog([string[]]$Arguments) {
        $json = Join-Path $TestDrive "$([guid]::NewGuid()).json"
        $text = & $Shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'Groundhog.ps1') @Arguments -Days 3650 -Json $json 2>&1
        $LASTEXITCODE | Should -Be 0 -Because "$text"
        Write-Host ($text -join "`n")
        Get-Content -Raw $json | ConvertFrom-Json
    }
    function Get-Item2($Report, [string]$Name) { @(@($Report.expired) + @($Report.act) + @($Report.later) + @($Report.old) | Where-Object { $_ -and $_.name -eq $Name })[0] }
}

Describe 'Real sources' {
    It 'reads servers on the web, and mail servers' {
        $calendar = Join-Path $Root 'live.ics'
        $r = Invoke-Hog @('-Site', 'github.com,expired.badssl.com,smtp.gmail.com:587,smtp.office365.com:587,nosuch.invalid', '-Calendar', $calendar)
        (Get-Item2 $r 'github.com').days | Should -BeGreaterThan 0
        @($r.expired | ForEach-Object { "$($_.name) $($_.date)" }) | Should -Be 'expired.badssl.com 2015-04-12'
        (Get-Item2 $r 'smtp.gmail.com:587').days | Should -BeGreaterThan 0
        (Get-Item2 $r 'smtp.office365.com:587').days | Should -BeGreaterThan 0
        @($r.missing | ForEach-Object { $_.what }) | Should -Be 'nosuch.invalid'
    }
    It 'reads domain registrations' {
        $r = Invoke-Hog @('-Domain', 'github.com,www.bbc.co.uk,wikipedia.org,www.google.it,europa.eu')
        (Get-Item2 $r 'github.com').days | Should -BeGreaterThan 0
        (Get-Item2 $r 'wikipedia.org').days | Should -BeGreaterThan 0
        (Get-Item2 $r 'bbc.co.uk').days | Should -BeGreaterThan 0
        (Get-Item2 $r 'google.it').days | Should -BeGreaterThan 0                  # whois
        @($r.missing | ForEach-Object { $_.what }) | Should -Be 'europa.eu'
    }
    It 'reads the certificates of a Windows computer' -Skip:([Environment]::OSVersion.Platform -ne 'Win32NT') {
        $old = New-SelfSignedCertificate -Subject 'CN=groundhog-test' -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddDays(10)
        $alone = New-SelfSignedCertificate -Subject 'CN=groundhog-alone' -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddDays(12)
        $new = New-SelfSignedCertificate -Subject 'CN=groundhog-test' -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddDays(400)
        try {
            $r = Invoke-Hog @('-LocalCertificates')
            @($r.act | ForEach-Object { $_.name }) | Should -Contain 'groundhog-alone'
            @($r.act | ForEach-Object { $_.name }) | Should -Not -Contain 'groundhog-test'
            @($r.replaced | ForEach-Object { $_.name }) | Should -Contain 'groundhog-test'
        } finally { $old, $new, $alone | Remove-Item }
    }
    It 'fits the Microsoft Graph module' {
        Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber
        Import-Module Microsoft.Graph.Authentication
        $command = Get-Command Invoke-MgGraphRequest
        $command.Parameters.Keys | Should -Contain 'OutputType'
        [Enum]::GetNames($command.Parameters['OutputType'].ParameterType) | Should -Contain 'Json'
        (Get-Command Connect-MgGraph).Parameters.Keys | Should -Contain 'NoWelcome'
    }
}
