#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Run with: Invoke-Pester tests
# Microsoft Graph is replaced by a small model of a tenant: nothing leaves this computer.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:CrabFile = Join-Path $Root 'HermitCrab.ps1'
    . $CrabFile
    $script:Shell = (Get-Process -Id $PID).Path
    $script:Now = [datetime]::SpecifyKind([datetime]'2027-01-04 08:00', 'Utc')
    $script:Me = '00000000-0000-4000-8000-000000000001'

    function New-Fact([hashtable]$With = @{}, [hashtable]$UserWith = @{}) {
        $user = @{ id = $Me; displayName = 'Ann'; userPrincipalName = 'ann@contoso.com'; accountEnabled = $true; onPremisesSyncEnabled = $null; passwordPolicies = $null }
        foreach ($k in $UserWith.Keys) { $user[$k] = $UserWith[$k] }
        $facts = @{ user = [pscustomobject]$user; read = '2027-01-04T08:00:00Z'; days = 14; failed = [pscustomobject]@{} }
        foreach ($k in $With.Keys) { $facts[$k] = $With[$k] }
        [pscustomobject]$facts
    }
    function New-Person([string]$Name = 'Bob', [bool]$Enabled = $true, [string]$Type = 'user') { [pscustomobject]@{ name = $Name; type = $Type; enabled = $Enabled } }
    function New-Owned([string]$Name, $Others, [string]$Kind = 'team') { [pscustomobject]@{ id = [guid]::NewGuid().ToString(); set = 'groups'; kind = $Kind; name = $Name; others = $Others } }
    function New-Use([hashtable]$With) {
        $use = @{ app = 'App'; count = 10; days = 3; hours = 5; weekend = $false; last = '2027-01-03'; protocols = @(); clients = @('Browser'); failed = 0 }
        foreach ($k in $With.Keys) { $use[$k] = $With[$k] }
        [pscustomobject]$use
    }
    function Get-Title($Facts, [string]$Level = '*') { @(Get-CrabFinding $Facts | Where-Object { $_.level -like $Level } | ForEach-Object { $_.title }) }
}

Describe 'Demo' {
    It 'finds what the demo data was written to show' {
        $json = Join-Path $TestDrive 'demo.json'
        $null = & $Shell -NoProfile -ExecutionPolicy Bypass -File $CrabFile -FactFile (Join-Path $Root 'samples/demo-facts.json') -Json $json -Html (Join-Path $TestDrive 'new/r.html')
        $LASTEXITCODE | Should -Be 0
        $r = Get-Content -Raw $json | ConvertFrom-Json
        @($r | ForEach-Object { $_.answer }) -join ',' | Should -Be 'wait,wait,stop'
        $r[0].headline | Should -Be '8 things to settle first'
        ($r[0].findings | Where-Object { $_.title -like '*teams would have*' }).names -join ',' | Should -Be 'Budget 2027,Suppliers'
        ($r[0].findings | Where-Object { $_.title -eq 'Nobody else holds 1 admin role' }).names | Should -Be 'Billing Administrator'
        $r[2].missing.Count | Should -Be 1
        [IO.File]::ReadAllText((Join-Path $TestDrive 'new/r.html')) | Should -Match 'account\? &middot; 2027-01-04<'
        Join-Path $TestDrive 'new/r.html' | Should -Exist
    }
}

Describe 'Accounts that must not be touched' {
    It 'the last active Global Administrator' {
        $role = { param($Others) New-Fact @{ roles = @([pscustomobject]@{ role = 'Global Administrator'; template = $CrabGlobalAdmin; scope = '/'; viaGroup = $false; others = $Others }) } }
        Get-Title (& $role @()) 'stop' | Should -Be 'This is the last active Global Administrator'
        Get-Title (& $role @((New-Person 'Old' $false), (New-Person 'App' $true 'servicePrincipal'))) 'stop' | Should -Be 'This is the last active Global Administrator'
        Get-Title (& $role @(New-Person)) 'stop' | Should -BeNullOrEmpty
        Get-Title (& $role $null) 'stop' | Should -BeNullOrEmpty                   # unreadable is not the same as nobody
    }
    It 'an emergency account, left out of every active policy' {
        $facts = {
            param($Second)
            New-Fact @{
                roles = @([pscustomobject]@{ role = 'Global Administrator'; template = $CrabGlobalAdmin; scope = '/'; viaGroup = $false; others = @(New-Person) })
                policies = @([pscustomobject]@{ name = 'A'; state = 'enabled'; excluded = $true; included = $false; excludedByGroup = $false }, $Second)
            }
        }
        Get-Title (& $facts ([pscustomobject]@{ name = 'B'; state = 'enabled'; excluded = $false; included = $false; excludedByGroup = $true })) 'stop' | Should -Be 'This looks like an emergency access account'
        Get-Title (& $facts ([pscustomobject]@{ name = 'B'; state = 'enabled'; excluded = $false; included = $false; excludedByGroup = $false })) 'stop' | Should -BeNullOrEmpty
        Get-Title (& $facts ([pscustomobject]@{ name = 'B'; state = 'disabled'; excluded = $false; included = $false; excludedByGroup = $false })) 'stop' | Should -Be 'This looks like an emergency access account'
    }
    It 'a Global Administrator that nobody uses, where no policy gives it away' {
        $role = @([pscustomobject]@{ role = 'Global Administrator'; template = $CrabGlobalAdmin; scope = '/'; viaGroup = $false; others = @((New-Person 'Bob'), (New-Person 'Eve')) })
        Get-Title (New-Fact @{ roles = $role; signIns = @(); silentSignIns = @() }) 'stop' | Should -Be 'This could be an emergency access account'
        Get-Title (New-Fact @{ roles = $role; signIns = @(New-Use @{}); silentSignIns = @() }) 'stop' | Should -BeNullOrEmpty
        Get-Title (New-Fact @{ roles = $role }) 'stop' | Should -BeNullOrEmpty     # the sign-ins could not be read
    }
    It 'a Global Administrator with the name of an emergency account: <Name>' -TestCases @(
        @{ Name = 'ea-adm01'; Stop = $true }, @{ Name = 'BreakGlass 1'; Stop = $true }, @{ Name = 'Emergency access'; Stop = $true }
        @{ Name = 'Andrea Neri'; Stop = $false }, @{ Name = 'lea-anna'; Stop = $false }
    ) {
        $role = @([pscustomobject]@{ role = 'Global Administrator'; template = $CrabGlobalAdmin; scope = '/'; viaGroup = $false; others = @((New-Person 'Bob'), (New-Person 'Eve')) })
        $user = @{ displayName = $Name; userPrincipalName = 'x@contoso.com' }
        [bool](Get-Title (New-Fact @{ roles = $role; signIns = @(New-Use @{}) } $user) 'stop') | Should -Be $Stop
        [bool](Get-Title (New-Fact @{} $user) 'stop') | Should -Be $false         # the name alone is not enough
    }
    It 'warns when a single Global Administrator would remain' {
        $facts = { param($Others) New-Fact @{ roles = @([pscustomobject]@{ role = 'Global Administrator'; template = $CrabGlobalAdmin; scope = '/'; viaGroup = $false; others = $Others }) } }
        Get-Title (& $facts @(New-Person)) 'orphan' | Should -Be 'Only one Global Administrator would remain'
        Get-Title (& $facts @((New-Person 'Bob'), (New-Person 'Eve'))) 'orphan' | Should -BeNullOrEmpty
    }
    It 'the account that synchronises Active Directory' {
        $facts = New-Fact @{ roles = @([pscustomobject]@{ role = 'Directory Synchronization Accounts'; template = $CrabSyncRole; scope = '/'; viaGroup = $false; others = @() }) } @{ userPrincipalName = 'x@contoso.com' }
        @(Get-Title $facts 'stop') | Should -Contain 'This account synchronises Active Directory with Entra ID'
        (New-CrabReport $facts).headline | Should -Be 'Do not disable this account'
    }
}

Describe 'What stops working' {
    It '<Case>' -TestCases @(
        @{ Case = 'password in a script'; Use = @{ app = 'Old script'; protocols = @('ropc') }; Title = 'Programs sign in with the password of this user' }
        @{ Case = 'printer that sends mail'; Use = @{ app = 'Printer'; clients = @('Authenticated SMTP') }; Title = 'Old mail protocols sign in as this user' }
        @{ Case = 'flows'; Use = @{ app = 'Microsoft Flow Portal' }; Title = 'Automations may run with the connections of this user' }
        @{ Case = 'scheduled command line'; Use = @{ app = 'Microsoft Azure CLI'; days = 12 }; Title = 'Command line tools use this account day after day' }
    ) {
        Get-Title (New-Fact @{ silentSignIns = @(New-Use $Use) }) 'break' | Should -Be $Title
    }
    It 'does not take normal work for a program' {
        Get-Title (New-Fact @{ signIns = @(New-Use @{ app = 'Microsoft Teams Web Client' }); silentSignIns = @(New-Use @{ app = 'Microsoft Outlook'; hours = 12 }) }) 'break' | Should -BeNullOrEmpty
        Get-Title (New-Fact @{ silentSignIns = @(New-Use @{ app = 'Microsoft Outlook'; hours = 24; days = 14; weekend = $true }) }) 'break' | Should -BeNullOrEmpty
    }
    It 'recognises a service account' {
        $use = @(New-Use @{ app = 'ERP' })
        Get-Title (New-Fact @{ silentSignIns = $use } @{ passwordPolicies = 'DisablePasswordExpiration' }) 'break' | Should -Be 'This looks like a service account'
        Get-Title (New-Fact @{ silentSignIns = $use; signIns = $use } @{ passwordPolicies = 'DisablePasswordExpiration' }) 'break' | Should -BeNullOrEmpty
    }
    It 'says nothing about stopping for an account that is already disabled' {
        Get-Title (New-Fact @{ silentSignIns = @(New-Use @{ protocols = @('ropc') }) } @{ accountEnabled = $false }) 'break' | Should -BeNullOrEmpty
    }
}

Describe 'What remains without anyone in charge' {
    It 'does not call an object an orphan when its owners could not be read' {
        Get-Title (New-Fact @{ owned = @((New-Owned 'A' $null)) }) 'orphan' | Should -BeNullOrEmpty
        Get-Title (New-Fact @{ owned = @((New-Owned 'A' @())) }) 'orphan' | Should -Be '1 team would have no active owner'
    }
    It 'does not worry about the groups that Viva Engage creates' {
        $group = New-Owned 'All Company' @() 'Microsoft 365 group'
        $group | Add-Member system $true
        $facts = New-Fact @{ owned = @($group, (New-Owned 'Budget' @())) }
        Get-Title $facts 'orphan' | Should -Be '1 team would have no active owner'
        Get-Title $facts 'know' | Should -Be 'Viva Engage created 1 group that belongs to this user'
    }
    It 'agrees with a simple count on random tenants' {
        # Checked against the definition: an object is an orphan when no enabled person other than this user owns it
        $random = [Random]::new(5)
        foreach ($i in 1..300) {
            $expected = @()
            $owned = @(foreach ($n in 1..$random.Next(1, 8)) {
                $others = @(for ($k = $random.Next(0, 4); $k -gt 0; $k--) { New-Person "p$k" ($random.Next(3) -gt 0) @('user', 'user', 'servicePrincipal')[$random.Next(3)] })
                $alive = 0
                foreach ($o in $others) { if ($o.enabled -and $o.type -eq 'user') { $alive++ } }
                if ($alive -eq 0) { $expected += "o$n" }
                New-Owned "o$n" $others @('team', 'security group', 'app registration')[$random.Next(3)]
            })
            $facts = ConvertFrom-Json (ConvertTo-Json (New-Fact @{ owned = $owned }) -Depth 8)     # as saved and read back
            $found = @(Get-CrabFinding $facts | Where-Object { $_.title -like '*no active owner' } | ForEach-Object { $_.names })
            ($found | Sort-Object) -join ',' | Should -Be (($expected | Sort-Object) -join ',') -Because "case $i"
        }
    }
}

Describe 'Reading Microsoft Graph' {
    BeforeAll {
        $script:Reply = {
            param([string]$Url)
            switch -Wildcard ($Url) {
                '*/users/ann%40contoso.com[?]*' { "{`"id`":`"$Me`",`"displayName`":`"Ann`",`"userPrincipalName`":`"ann@contoso.com`",`"accountEnabled`":true,`"onPremisesSyncEnabled`":true}"; return }
                '*/users/nobody*' { throw 'Response status code does not indicate success: 404 (Not Found).' }
                '*/directReports*' { '{"value":[{"id":"r1","displayName":"Bob"}]}'; return }
                '*/transitiveMemberOf/*' { '{"value":[{"id":"g-ea","displayName":"Excluded","membershipRule":null},{"id":"g-dyn","displayName":"Staff","membershipRule":"(user.accountEnabled -eq true)"}]}'; return }
                '*page2*' { '{"value":[{"@odata.type":"#microsoft.graph.application","id":"a1","displayName":"ERP connector"}]}'; return }
                '*/ownedObjects' { '{"@odata.nextLink":"https://graph.microsoft.com/v1.0/users/x/ownedObjects?page2","value":[{"@odata.type":"#microsoft.graph.group","id":"t1","displayName":"Budget","groupTypes":["Unified"],"resourceProvisioningOptions":["Team"]},{"@odata.type":"#microsoft.graph.group","id":"t2","displayName":"Locked","groupTypes":[],"resourceProvisioningOptions":[]},{"@odata.type":"#microsoft.graph.group","id":"t3","displayName":"All Company","groupTypes":["Unified"],"resourceProvisioningOptions":[]},{"@odata.type":"#microsoft.graph.device","id":"d1","displayName":"PC"}]}'; return }
                '*/groups/t1/owners*' { "{`"value`":[{`"@odata.type`":`"#microsoft.graph.user`",`"id`":`"$Me`",`"displayName`":`"Ann`",`"accountEnabled`":true},{`"@odata.type`":`"#microsoft.graph.user`",`"id`":`"o1`",`"displayName`":`"Gone`",`"accountEnabled`":false}]}"; return }
                '*/groups/t2/owners*' { throw 'Response status code does not indicate success: 403 (Forbidden).' }
                '*/applications/a1/owners*' { '{"value":[{"@odata.type":"#microsoft.graph.user","id":"o2","displayName":"Bob","accountEnabled":true}]}'; return }
                '*/transitiveRoleAssignments*' { "{`"value`":[{`"id`":`"1`",`"principalId`":`"$Me`",`"roleDefinitionId`":`"$CrabGlobalAdmin`",`"directoryScopeId`":`"/`"}]}"; return }
                "*/roleDefinitions/$CrabGlobalAdmin*" { "{`"id`":`"$CrabGlobalAdmin`",`"templateId`":`"$CrabGlobalAdmin`",`"displayName`":`"Global Administrator`",`"isBuiltIn`":true}"; return }
                '*/directoryRoles(*' { "{`"value`":[{`"@odata.type`":`"#microsoft.graph.user`",`"id`":`"$Me`",`"displayName`":`"Ann`",`"accountEnabled`":true}]}"; return }
                '*/roleDefinitions[?]*' { '{"value":[{"id":"ra","displayName":"User Administrator"}]}'; return }
                '*/roleManagementPolicyAssignments*' { "{`"value`":[{`"roleDefinitionId`":`"ra`",`"policy`":{`"rules`":[{`"id`":`"x`"},{`"id`":`"Approval_EndUser_Assignment`",`"setting`":{`"isApprovalRequired`":true,`"approvalStages`":[{`"primaryApprovers`":[{`"@odata.type`":`"#microsoft.graph.singleUser`",`"userId`":`"$Me`"}]}]}}]}}]}"; return }
                '*/assignmentPolicies*' { "{`"value`":[{`"displayName`":`"Staff`",`"accessPackage`":{`"displayName`":`"Finance`"},`"requestApprovalSettings`":{`"stages`":[{`"primaryApprovers`":[{`"@odata.type`":`"#microsoft.graph.singleUser`",`"userId`":`"$Me`"},{`"@odata.type`":`"#microsoft.graph.singleUser`",`"userId`":`"zz`"}]}]}}]}"; return }
                '*/accessReviews/definitions' { "{`"value`":[{`"displayName`":`"Q1`",`"status`":`"InProgress`",`"reviewers`":[{`"query`":`"/v1.0/users/$Me`"}]},{`"displayName`":`"Old`",`"status`":`"Completed`",`"reviewers`":[{`"query`":`"/v1.0/users/$Me`"}]}]}"; return }
                '*/conditionalAccess/policies' { '{"value":[{"displayName":"MFA","state":"enabled","conditions":{"users":{"includeUsers":["All"],"excludeUsers":[],"excludeGroups":["g-ea"]}}}]}'; return }
                '*/oauth2PermissionGrants' { '{"value":[{"clientId":"c1","scope":"User.Read offline_access"}]}'; return }
                '*/servicePrincipals/c1*' { '{"displayName":"Scanner"}'; return }
                "*signInEventTypes*" { '{"value":[{"appDisplayName":"ERP","appId":"e","createdDateTime":"2027-01-02T03:00:00Z","authenticationProtocol":"ropc","clientAppUsed":"Mobile Apps and Desktop clients","status":{"errorCode":0}},{"appDisplayName":"ERP","appId":"e","createdDateTime":"2027-01-03T04:00:00Z","authenticationProtocol":"none","clientAppUsed":"Browser","status":{"errorCode":50126}}]}'; return }
                '*auditLogs/signIns*' { throw 'Response status code does not indicate success: 403 (Forbidden).' }
                default { '{"value":[]}' }
            }
        }
        function Invoke-CrabGraph([string]$Url) { $script:Asked.Add($Url); & $Reply $Url }
        $script:Asked = [Collections.Generic.List[string]]::new()
        $script:Facts = Read-CrabUser 'ann@contoso.com' 14 $Now
        $script:Report = New-CrabReport (ConvertFrom-Json (ConvertTo-Json $Facts -Depth 12))
    }
    It 'reads every part and keeps going when one fails' {
        $Facts.owned.Count | Should -Be 4
        @($Facts.owned | Where-Object { $_.system } | ForEach-Object { $_.name }) | Should -Be 'All Company'
        $Facts.silentSignIns[0].count | Should -Be 2
        $Facts.silentSignIns[0].failed | Should -Be 1
        $Facts.silentSignIns[0].weekend | Should -BeTrue
        @($Report.missing | ForEach-Object { $_.what } | Sort-Object) -join ',' | Should -Be 'Owners of Locked,Sign-ins with a password or MFA'
    }
    It 'draws the right conclusions' {
        $titles = @($Report.findings | ForEach-Object { $_.title })
        foreach ($expected in 'This is the last active Global Administrator', 'This looks like an emergency access account', 'Programs sign in with the password of this user', '1 team would have no active owner',
            '1 person reports to this user', 'Only this user approves the activation of admin roles', 'This user is one of those who take care of requests for access packages', 'Only this user carries out access reviews',
            'This user comes from Active Directory', 'Some groups drop disabled users by themselves', 'Applications may act for this user when they are away') { $titles | Should -Contain $expected }
        $titles -join ' ' | Should -Not -BeLike '*app registration*'
        ($Report.findings | Where-Object { $_.title -like 'Only this user carries out*' }).names | Should -Be 'Q1'
    }
    It 'only reads, and only from Microsoft Graph' {
        foreach ($url in $Asked) { $url | Should -BeLike 'https://graph.microsoft.com/*' }
        foreach ($scope in $CrabScopes) { $scope | Should -Match '\.Read\.(All|Directory)$' }
        [IO.File]::ReadAllText($CrabFile) -replace '(?m)^.*"Invoke-MgGraphRequest -Method POST.*$', '' | Should -Not -Match '-Method (POST|PATCH|PUT|DELETE)'
    }
    It 'says when the user does not exist' { { Read-CrabUser 'nobody' 14 $Now } | Should -Throw '*was not found*' }
}

Describe 'Output' {
    BeforeAll { $script:Nasty = "<script>x</script>'; Remove-Item C:\ `r`nRemove-Item D:\ " }
    It 'escapes everything in the HTML report' {
        $facts = New-Fact @{ owned = @((New-Owned $Nasty @())); reports = @([pscustomobject]@{ name = $Nasty }); failed = [pscustomobject]@{ $Nasty = $Nasty } } @{ displayName = $Nasty }
        $html = ConvertTo-CrabHtml @(New-CrabReport $facts $Me $Nasty)
        $html | Should -Not -Match '<script'
        $html | Should -Match "default-src 'none'"
    }
    It 'writes commands that a strange name cannot change' {
        $facts = New-Fact @{ owned = @((New-Owned $Nasty @()), [pscustomobject]@{ id = "x'; bad"; set = 'groups'; kind = 'team'; name = 'y'; others = @() }) }
        $commands = (New-CrabReport $facts $Me 'Bob').commands
        $commands.Count | Should -Be 3                                             # a comment, the member and the owner; the second object is refused
        foreach ($line in $commands -split "`r?`n") { $line | Should -Match "^(# |Invoke-MgGraphRequest -Method POST -Uri 'https://graph\.microsoft\.com/v1\.0/groups/[0-9a-f-]{36}/(members|owners)/\`$ref' )" }
        { New-CrabReport $facts "x'; bad" 'Bob' } | Should -Throw '*not valid*'
    }
    It 'always lists what Microsoft Graph does not show, and never says that it is safe' {
        $r = New-CrabReport (New-Fact)
        $r.answer | Should -Be 'none'
        $r.blind.Count | Should -Be 5
        $r.blind[0].what | Should -BeLike 'Power Automate*'
        "$($r | ConvertTo-Json -Depth 6)" | Should -Not -Match '\bsafe\b'
    }
    It 'returns 2 and one line when it cannot run: <Arguments>' -TestCases @(
        @{ Arguments = @() }, @{ Arguments = @('-FactFile', 'missing.json') }, @{ Arguments = @('a@b.c', '-FactFile', 'x.json') }
    ) {
        $ErrorActionPreference = 'Continue'
        $text = & $Shell -NoProfile -ExecutionPolicy Bypass -File $CrabFile @Arguments 2>&1
        $LASTEXITCODE | Should -Be 2
        "$text" | Should -Match '^hermit-crab: '
    }
}
