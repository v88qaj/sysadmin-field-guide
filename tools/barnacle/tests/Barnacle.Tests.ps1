#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Run with: Invoke-Pester tests
# Microsoft Graph is replaced by a small model of a tenant: nothing leaves this computer.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:BarnFile = Join-Path $Root 'Barnacle.ps1'
    . $BarnFile
    Set-StrictMode -Version Latest                                                 # as in the real program
    $script:Shell = (Get-Process -Id $PID).Path
    $script:Now = [datetime]::SpecifyKind([datetime]'2027-01-04 08:00', 'Utc')
    $script:UserAdmin = 'fe930be7-5e62-47db-91af-98c3a49a38b1'

    function New-Id([int]$Number) { '00000000-0000-4000-8000-{0:x12}' -f $Number }
    function New-User([int]$Number, [hashtable]$With = @{}) {
        $user = @{ id = New-Id $Number; displayName = "User $Number"; userPrincipalName = "u$Number@contoso.com"; userType = 'Member'; accountEnabled = $true; createdDateTime = '2024-01-01T00:00:00Z'; passwordPolicies = $null
            signInActivity = @{ lastSignInDateTime = '2027-01-03T08:00:00Z' } }
        foreach ($k in $With.Keys) { $user[$k] = $With[$k] }
        $user
    }
    function New-Policy([int]$Number, [hashtable]$Users = @{}, [hashtable]$With = @{}, $Grant = @('mfa'), [hashtable]$Conditions = @{}) {
        $u = @{ includeUsers = @('All'); excludeUsers = @(); excludeGroups = @(); excludeRoles = @() }
        foreach ($k in $Users.Keys) { $u[$k] = $Users[$k] }
        $c = @{ users = $u; applications = @{ includeApplications = @('All'); excludeApplications = @() }; locations = $null; platforms = $null; devices = $null }
        foreach ($k in $Conditions.Keys) { $c[$k] = $Conditions[$k] }
        $policy = @{ id = New-Id $Number; displayName = "Policy $Number"; state = 'enabled'; createdDateTime = '2025-01-01T00:00:00Z'; modifiedDateTime = '2025-06-01T00:00:00Z'; conditions = $c; grantControls = @{ operator = 'OR'; builtInControls = @($Grant) } }
        foreach ($k in $With.Keys) { $policy[$k] = $With[$k] }
        $policy
    }
    function New-Role([int]$Principal, [string]$Role, [hashtable]$With = @{}) {
        $r = @{ principalId = New-Id $Principal; roleDefinitionId = $Role; directoryScopeId = '/'; assignmentType = 'Assigned'; memberType = 'Direct'; startDateTime = $null; endDateTime = $null }
        foreach ($k in $With.Keys) { $r[$k] = $With[$k] }
        $r
    }
    # Through JSON, as the real answers arrive
    function New-Data([hashtable]$Answers, [hashtable]$Failed = @{}) { ConvertFrom-Json (ConvertTo-Json @{ saved = '2027-01-04T08:00:00Z'; days = 14; answers = $Answers; failed = $Failed } -Depth 20) }
    function Get-Report($Data, $Entries, [switch]$Register) { New-BarnReport $Data $Entries $Register.IsPresent $Now }
    function Get-One($Data, [string]$Title) { @((Get-Report $Data).exceptions | Where-Object { $_.title -like $Title }) }
    function New-Entry([string]$Id, [hashtable]$With = @{}) {
        $row = @{ id = $Id; exception = 'x'; reason = 'r'; owner = 'Team'; expires = '2027-06-30'; approved = '' }
        foreach ($k in $With.Keys) { $row[$k] = $With[$k] }
        $path = Join-Path $TestDrive "entry-$([guid]::NewGuid()).csv"
        [pscustomobject]$row | Select-Object id, exception, reason, owner, expires, approved | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
        Read-BarnRegister $path
    }
}

Describe 'Demo' {
    It 'finds what the demo data was written to show' {
        $json = Join-Path $TestDrive 'demo.json'
        $null = & $Shell -NoProfile -ExecutionPolicy Bypass -File $BarnFile -GraphFile (Join-Path $Root 'samples/demo-graph.json') -Register (Join-Path $Root 'samples/register.csv') -Today 2027-01-04 -Json $json -Html (Join-Path $TestDrive 'new/r.html') -GroundhogList (Join-Path $TestDrive 'hog.csv')
        $LASTEXITCODE | Should -Be 0
        $r = [IO.File]::ReadAllText($json) | ConvertFrom-Json
        $r.headline | Should -Be '25 of 30 exceptions without anyone answering for them'
        $r.high | Should -Be 9
        $r.idle | Should -Be 6
        $status = @{}
        foreach ($i in $r.exceptions) { $status[$i.status] = 1 + $status[$i.status] }
        ($status.Keys | Sort-Object | ForEach-Object { "$_=$($status[$_])" }) -join ' ' | Should -Be 'changed=1 covered=5 expired=1 incomplete=1 ownerless=1 unregistered=21'
        @($r.gone | ForEach-Object { $_.gone }) -join ',' | Should -Be 'True,False'            # the second one belongs to a part that could not be read
        Join-Path $TestDrive 'new/r.html' | Should -Exist
        @(Import-Csv (Join-Path $TestDrive 'hog.csv')).Count | Should -Be 8
    }
}

Describe 'People left out of Conditional Access' {
    It 'high for an administrator, medium for anybody else' {
        $data = New-Data @{ users = @((New-User 1), (New-User 2), (New-User 3)); conditionalAccess = @((New-Policy 100 @{ excludeUsers = @((New-Id 1), (New-Id 2)) }), (New-Policy 101)); eligibleRoles = @((New-Role 1 $UserAdmin)); activeRoles = @() }
        (Get-One $data 'User 1 is left out*').risk | Should -Be 'high'
        (Get-One $data 'User 2 is left out*').risk | Should -Be 'medium'
        @(Get-One $data 'User 3*').Count | Should -Be 0
    }
    It 'puts all the policies of one person together' {
        $data = New-Data @{ users = @(New-User 1); conditionalAccess = @((New-Policy 100 @{ excludeUsers = @(New-Id 1) }), (New-Policy 101 @{ excludeUsers = @(New-Id 1) }), (New-Policy 102 @{ excludeUsers = @(New-Id 1) } @{ state = 'disabled' })) }
        $one = @(Get-One $data 'User 1*')
        $one.Count | Should -Be 1
        $one[0].title | Should -Be 'User 1 is left out of 2 Conditional Access policies'
    }
    It 'does not say that something is deleted when it could not be read' {
        $policy = New-Policy 100 @{ excludeUsers = @(New-Id 1); excludeGroups = @(New-Id 50) }
        @(Get-One (New-Data @{ conditionalAccess = @($policy) }) '*deleted*').Count | Should -Be 0
        @(Get-One (New-Data @{ conditionalAccess = @($policy); users = @(New-User 9); groups = @() }) '*deleted*').Count | Should -Be 2
        @(Get-One (New-Data @{ conditionalAccess = @($policy); users = @(New-User 9); groups = @() } @{ "Group $(New-Id 50)" = 'access denied' }) '*deleted*').Count | Should -Be 1
    }
    It 'does not call a group empty when its members could not be read' {
        $answers = @{ conditionalAccess = @(New-Policy 100 @{ excludeGroups = @(New-Id 50) }); users = @(New-User 1); groups = @(@{ id = New-Id 50; displayName = 'G' }) }
        $unread = Get-One (New-Data $answers) 'The group G*'
        $unread.risk | Should -Be 'medium'
        $unread.idle | Should -Be $false
        $unread.mark | Should -BeNullOrEmpty
        $answers.groupLinks = @(@{ groupId = New-Id 50; members = @() })
        $empty = Get-One (New-Data $answers) 'The group G*'
        $empty.risk | Should -Be 'low'
        $empty.idle | Should -Be $true
    }
    It 'separates nobody used it from nobody knows' {
        $answers = @{ conditionalAccess = @((New-Policy 100 @{ excludeUsers = @(New-Id 1) }), (New-Policy 101 @{ excludeUsers = @(New-Id 1) })); users = @(New-User 1) }
        $unknown = Get-One (New-Data $answers) 'User 1*'
        $unknown.idle | Should -Be $false
        $unknown.use | Should -BeLike 'Use unknown*2027-01-03*'
        $answers.exclusionUse = @(@{ userId = New-Id 1; days = 5; policies = @() })
        (Get-One (New-Data $answers) 'User 1*').idle | Should -Be $true
        $answers.exclusionUse = @(@{ userId = New-Id 1; days = 5; policies = @(@{ id = New-Id 100; count = 7; single = 4; last = '2027-01-02' }, @{ id = New-Id 101; count = 7; single = 4; last = '2027-01-02' }) })
        $used = Get-One (New-Data $answers) 'User 1*'
        $used.risk | Should -Be 'high'
        $used.use | Should -Be 'Used in 7 sign-ins in the last 14 days, the last on 2027-01-02.'     # not 14: both policies saw the same ones
        $used.signs[0] | Should -Be '4 sign-ins needed one factor only.'
    }
    It 'expects emergency accounts, but not one that is used every day' {
        $answers = @{ users = @((New-User 1), (New-User 2)); activeRoles = @((New-Role 1 $BarnGlobalAdmin), (New-Role 2 $BarnGlobalAdmin))
            conditionalAccess = @((New-Policy 100 @{ excludeUsers = @((New-Id 1), (New-Id 2)) }), (New-Policy 101 @{ excludeUsers = @(New-Id 1) } @{} @('block'))) }
        $first = Get-One (New-Data $answers) 'User 1 is left out*'
        "$($first.risk) $($first.expected)" | Should -Be 'low True'
        (Get-One (New-Data $answers) 'User 2 is left out*').risk | Should -Be 'high'                  # one policy still applies: an administrator with a hole
        $answers.exclusionUse = @(@{ userId = New-Id 1; days = 9; policies = @() })
        (Get-One (New-Data $answers) 'User 1 is left out*').risk | Should -Be 'high'
    }
    It 'says who added the exception, when the audit log knows' {
        $change = { param($Old, $New) @{ activityDateTime = '2026-12-20T10:00:00Z'; activityDisplayName = 'Update conditional access policy'; loggedByService = 'Conditional Access'; initiatedBy = @{ user = @{ userPrincipalName = 'bob@contoso.com' } }; targetResources = @(@{ id = New-Id 100; modifiedProperties = @(@{ oldValue = $Old; newValue = $New }) }) } }
        $answers = @{ users = @(New-User 1); conditionalAccess = @(New-Policy 100 @{ excludeUsers = @(New-Id 1) }); directoryAudits = @(& $change '{}' "{`"excludeUsers`":[`"$(New-Id 1)`"]}") }
        (Get-One (New-Data $answers) 'User 1*').since | Should -Be 'Added on 2026-12-20 by bob@contoso.com.'
        $answers.directoryAudits = @(& $change "$(New-Id 1)" "$(New-Id 1)")
        (Get-One (New-Data $answers) 'User 1*').since | Should -Be 'In place at least since 2025-06-01.'
    }
    It 'accepts only an MFA policy as protection for guests' {
        $out = New-Policy 100 @{ excludeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest' } }
        (Get-One (New-Data @{ conditionalAccess = @($out, (New-Policy 101 @{} @{} @('block'))) }) 'Guests*').risk | Should -Be 'high'
        (Get-One (New-Data @{ conditionalAccess = @($out, (New-Policy 101)) }) 'Guests*').risk | Should -Be 'medium'
    }
    It 'agrees with a simple definition on random tenants' {
        # An enabled person left out of an enabled MFA policy, alone or through a group, must appear under some exception
        $random = [Random]::new(7)
        foreach ($round in 1..60) {
            $users = @(foreach ($n in 1..8) { New-User $n @{ accountEnabled = $random.Next(5) -gt 0 } })
            $links = @(foreach ($g in 50..52) { @{ groupId = New-Id $g; members = @(1..8 | Where-Object { $random.Next(4) -eq 0 } | ForEach-Object { New-Id $_ }) } })
            $policies = @(foreach ($p in 100..102) {
                New-Policy $p @{ excludeUsers = @(1..8 | Where-Object { $random.Next(6) -eq 0 } | ForEach-Object { New-Id $_ }); excludeGroups = @(50..52 | Where-Object { $random.Next(3) -eq 0 } | ForEach-Object { New-Id $_ }) } @{ state = @('enabled', 'enabled', 'disabled')[$random.Next(3)] }
            })
            $expected = @{}
            foreach ($p in $policies) {
                if ($p.state -ne 'enabled') { continue }
                foreach ($u in $users) {
                    $inside = $p.conditions.users.excludeUsers -contains $u.id
                    foreach ($l in $links) { if ($p.conditions.users.excludeGroups -contains $l.groupId -and $l.members -contains $u.id) { $inside = $true } }
                    if ($inside -and $u.accountEnabled) { $expected[$u.displayName] = $true }
                }
            }
            $items = @((Get-Report (New-Data @{ users = $users; conditionalAccess = $policies; groups = @(50..52 | ForEach-Object { @{ id = New-Id $_; displayName = "G$_" } }); groupLinks = $links })).exceptions | Where-Object { $_.risk -ne 'low' })
            $found = @($items | ForEach-Object { $_.people; if ($_.title -match '^(User \d+) is left out') { $Matches[1] } } | Select-Object -Unique)
            ($found | Sort-Object) -join ',' | Should -Be (($expected.Keys | Sort-Object) -join ',') -Because "round $round"
        }
    }
}

Describe 'Conditions and policies' {
    It 'does not take "block everything except" for an exception' {
        $c = @{ locations = @{ includeLocations = @('All'); excludeLocations = @((New-Id 300)) }; applications = @{ excludeApplications = @((New-Id 400)) }; platforms = @{ excludePlatforms = @('iOS') } }
        $answers = @{ namedLocations = @(@{ id = New-Id 300; displayName = 'Office'; isTrusted = $true; ipRanges = @(@{ cidrAddress = '203.0.113.0/28' }) }) }
        $answers.conditionalAccess = @(New-Policy 100 @{} @{} @('block') $c)
        (Get-Report (New-Data $answers)).total | Should -Be 0
        $answers.conditionalAccess = @(New-Policy 100 @{} @{} @('mfa') $c)
        (Get-Report (New-Data $answers)).total | Should -Be 3
    }
    It 'measures networks: <Ranges>' -TestCases @(
        @{ Ranges = '203.0.113.0/28'; Risk = 'medium' }, @{ Ranges = '10.0.0.0/16'; Risk = 'high' }, @{ Ranges = '10.0.0.0/17 10.0.128.0/17'; Risk = 'high' }
        @{ Ranges = '2001:db8::/48'; Risk = 'medium' }, @{ Ranges = '2001::/16'; Risk = 'high' }
    ) {
        $data = New-Data @{ namedLocations = @(@{ id = New-Id 300; displayName = 'Net'; isTrusted = $true; ipRanges = @($Ranges -split ' ' | ForEach-Object { @{ cidrAddress = $_ } }) })
            conditionalAccess = @(New-Policy 100 @{} @{} @('mfa') @{ locations = @{ excludeLocations = @('AllTrusted') } }) }
        (Get-One $data 'The network Net*').risk | Should -Be $Risk
    }
    It 'reports policies that sleep, and leaves recent ones alone' {
        $report = { param($Modified) Get-Report (New-Data @{ conditionalAccess = @(New-Policy 100 @{} @{ state = 'enabledForReportingButNotEnforced'; modifiedDateTime = $Modified }) }) }
        (& $report '2026-08-01T00:00:00Z').exceptions[0].title | Should -Be 'The policy Policy 100 only reports and protects nobody'
        (& $report '2026-12-20T00:00:00Z').total | Should -Be 0
    }
}

Describe 'Roles' {
    It 'reports what is always active, not what was activated or ends' {
        $data = New-Data @{ users = @((New-User 1), (New-User 2), (New-User 3)); activeRoles = @((New-Role 1 $UserAdmin), (New-Role 2 $UserAdmin @{ assignmentType = 'Activated' }), (New-Role 3 $UserAdmin @{ endDateTime = '2027-03-01T00:00:00Z' })) }
        @((Get-Report $data).exceptions | ForEach-Object { $_.title }) | Should -Be "User 1 always holds the role $UserAdmin"
    }
    It 'without PIM reports only guests and disabled accounts' {
        $data = New-Data @{ users = @((New-User 1), (New-User 2 @{ userType = 'Guest' }), (New-User 3 @{ accountEnabled = $false })); roleAssignments = @((New-Role 1 $UserAdmin), (New-Role 2 $UserAdmin), (New-Role 3 $UserAdmin)) } @{ activeRoles = 'not available' }
        @((Get-Report $data).exceptions | ForEach-Object { "$($_.risk) $($_.title.Substring(0, 6))" }) -join ',' | Should -Be 'high User 2,low User 3'
    }
    It 'leaves out the services of Microsoft and the synchronisation account' {
        $data = New-Data @{ users = @(New-User 1); servicePrincipals = @(@{ id = New-Id 9; appId = 'a'; displayName = 'MS'; appOwnerOrganizationId = $BarnMicrosoft }); activeRoles = @((New-Role 1 $BarnSyncRole), (New-Role 9 $UserAdmin)) }
        (Get-Report $data).total | Should -Be 0
    }
    It 'shows weak activation settings of privileged roles only' {
        $policy = { param($Role, $Rules, $Time, $Context) @{ roleDefinitionId = $Role; policy = @{ rules = @(@{ id = 'Enablement_EndUser_Assignment'; enabledRules = @($Rules) }, @{ id = 'Expiration_EndUser_Assignment'; maximumDuration = $Time }, @{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $Context }) } } }
        $data = New-Data @{ rolePolicies = @((& $policy $UserAdmin 'Justification' 'PT10H' $false), (& $policy $BarnGlobalAdmin @() 'PT8H' $true), (& $policy (New-Id 1) @() 'P1D' $false)) }
        @((Get-Report $data).exceptions | ForEach-Object { $_.title } | Sort-Object) -join ',' | Should -Be '1 privileged role can be activated without MFA,1 privileged role stays active for more than 8 hours'
    }
}

Describe 'Methods, partners, accounts and applications' {
    It 'finds text messages, exclusions and partners' {
        $all = @(@{ id = 'all_users'; targetType = 'group' })
        $data = New-Data @{ users = @(New-User 1); groups = @(@{ id = New-Id 50; displayName = 'Board' }); groupLinks = @(@{ groupId = New-Id 50; members = @(New-Id 1) })
            authenticationMethods = @(@{ id = 'x'; authenticationMethodConfigurations = @(@{ id = 'Sms'; state = 'enabled'; includeTargets = $all }, @{ id = 'Voice'; state = 'disabled'; includeTargets = $all }, @{ id = 'Fido2'; state = 'enabled'; includeTargets = $all; excludeTargets = @(@{ id = New-Id 50; targetType = 'group' }) }) })
            partners = @(@{ tenantId = New-Id 77; inboundTrust = @{ isMfaAccepted = $true } }, @{ tenantId = New-Id 78; inboundTrust = $null }) }
        (Get-Report $data).total | Should -Be 3
        (Get-One $data 'The group Board*').people | Should -Be 'User 1'
    }
    It 'calls a password without expiry an exception only where the others expire' {
        $answers = @{ users = @((New-User 1 @{ passwordPolicies = 'DisablePasswordExpiration' }), (New-User 2 @{ passwordPolicies = 'DisablePasswordExpiration'; onPremisesSyncEnabled = $true })) }
        $answers.domains = @(@{ id = 'contoso.com'; authenticationType = 'Managed'; passwordValidityPeriodInDays = 2147483647 })
        (Get-Report (New-Data $answers)).total | Should -Be 0
        $answers.domains = @(@{ id = 'contoso.com'; authenticationType = 'Managed'; passwordValidityPeriodInDays = 90 })
        (Get-Report (New-Data $answers)).exceptions[0].people | Should -Be 'User 1'
    }
    It 'knows accounts that were never used only if sign-ins can be read' {
        $never = New-User 2; $never.Remove('signInActivity')
        $new = New-User 3 @{ createdDateTime = '2026-12-01T00:00:00Z' }; $new.Remove('signInActivity')
        (Get-Report (New-Data @{ users = @((New-User 1), $never, $new) })).exceptions[0].people | Should -Be 'User 2'
        (Get-Report (New-Data @{ users = @($never, $new) })).total | Should -Be 0
    }
    It 'looks at heavy permissions, and not at those Microsoft brings along' {
        $data = New-Data @{ servicePrincipals = @(@{ id = 's1'; appId = 'a1'; displayName = 'Ours'; appOwnerOrganizationId = 'x' }, @{ id = 's2'; appId = 'a2'; displayName = 'Theirs'; appOwnerOrganizationId = $BarnMicrosoft })
            permissionGrants = @(@{ clientId = 's1'; consentType = 'AllPrincipals'; scope = 'User.Read Mail.Read' }, @{ clientId = 's2'; consentType = 'AllPrincipals'; scope = 'Files.ReadWrite.All' })
            graphPermissions = @(@{ id = 'g'; appRoles = @(@{ id = 'r1'; value = 'Application.ReadWrite.All' }, @{ id = 'r2'; value = 'User.Read.All' }) })
            appAssignments = @(@{ principalId = 's1'; appRoleId = 'r1' }, @{ principalId = 's1'; appRoleId = 'r2' })
            applications = @(@{ id = 'o1'; displayName = 'Ours'; passwordCredentials = @(@{ keyId = 'k1'; startDateTime = '2024-01-01T00:00:00Z'; endDateTime = '2034-01-01T00:00:00Z' }, @{ keyId = 'k2'; startDateTime = '2026-01-01T00:00:00Z'; endDateTime = '2028-01-01T00:00:00Z' }) }) }
        $r = (Get-Report $data).exceptions
        @($r | ForEach-Object { "$($_.id.Split('-')[0]) $($_.risk) $($_.names -join '+')" }) -join ', ' | Should -Be 'APP high Application.ReadWrite.All, CONSENT medium Mail.Read, SECRET medium until 2034-01-01'
    }
}

Describe 'The register' {
    BeforeAll {
        $script:Tenant = {
            param($Members = @(1, 2))
            New-Data @{ domains = @(@{ id = 'contoso.com'; passwordValidityPeriodInDays = 2147483647 }); users = @((New-User 1), (New-User 2), (New-User 3), (New-User 4 @{ accountEnabled = $false })); groups = @(@{ id = New-Id 50; displayName = 'G' }); groupLinks = @(@{ groupId = New-Id 50; members = @($Members | ForEach-Object { New-Id $_ }) })
                conditionalAccess = @(New-Policy 100 @{ excludeGroups = @(New-Id 50) }) }
        }
        $script:Item = (Get-Report (& $Tenant)).exceptions[0]
    }
    It 'judges a row: <Case>' -TestCases @(
        @{ Case = 'complete'; With = @{}; Status = 'covered' }, @{ Case = 'no owner'; With = @{ owner = ' ' }; Status = 'incomplete' }, @{ Case = 'no date'; With = @{ expires = '' }; Status = 'incomplete' }
        @{ Case = 'yesterday'; With = @{ expires = '2027-01-03' }; Status = 'expired' }, @{ Case = 'today'; With = @{ expires = '2027-01-04' }; Status = 'covered' }
        @{ Case = 'other content'; With = @{ approved = '2-00000000' }; Status = 'changed' }, @{ Case = 'owner disabled'; With = @{ owner = 'u4@contoso.com' }; Status = 'ownerless' }
        @{ Case = 'owner deleted'; With = @{ owner = 'gone@contoso.com' }; Status = 'ownerless' }, @{ Case = 'owner elsewhere'; With = @{ owner = 'x@partner.example' }; Status = 'covered' }
    ) {
        (Get-Report (& $Tenant) (New-Entry $Item.id $With) -Register).exceptions[0].status | Should -Be $Status
    }
    It 'notices that a group grew, and that one member took the place of another' {
        $entry = New-Entry $Item.id @{ approved = $Item.mark }
        (Get-Report (& $Tenant @(2, 1)) $entry -Register).exceptions[0].status | Should -Be 'covered'
        (Get-Report (& $Tenant @(1, 2, 3)) $entry -Register).exceptions[0].statusText | Should -Be 'Changed since it was approved: 2 members then, 3 now.'
        (Get-Report (& $Tenant @(1, 3)) $entry -Register).exceptions[0].status | Should -Be 'changed'
    }
    It 'gives the same marks in every version of PowerShell' {
        # Values computed with another program
        $Item.id | Should -Be 'CA-8BFE811EF6'
        Get-BarnMark 3 @('B-1', 'a_2', 'a-1') | Should -Be '3-f1cdbf80'
    }
    It 'calls a row obsolete only when the tenant could be read' {
        $entry = New-Entry 'TRUST-0000000000'
        (Get-Report (New-Data @{ partners = @() }) $entry -Register).gone[0].gone | Should -Be $true
        (Get-Report (New-Data @{ users = @() } @{ partners = 'access denied' }) $entry -Register).gone[0].gone | Should -Be $false
    }
    It 'keeps track of a registered policy even while somebody works on it' {
        $data = New-Data @{ namedLocations = @(); conditionalAccess = @(New-Policy 100 @{} @{ state = 'disabled'; modifiedDateTime = '2027-01-02T00:00:00Z' }) }
        $id = @(Get-BarnSleeping (New-BarnModel $data))[0].id
        $r = Get-Report $data (New-Entry $id) -Register
        $r.exceptions[0].status | Should -Be 'covered'
        $r.gone.Count | Should -Be 0
    }
    It 'adds rows, keeps what people wrote, and leaves a copy' {
        $path = Join-Path $TestDrive 'mine.csv'
        [IO.File]::WriteAllText($path, "id;exception;reason;owner;expires;approved;ticket`r`n$($Item.id);G;`"caff$([char]0xE8); due`";Team;2027-06-30;;T-1`r`n")
        $data = & $Tenant
        $data.answers.conditionalAccess[0].conditions.users.excludeUsers = @(New-Id 3)
        $entries = @(Read-BarnRegister $path)
        $report = Get-Report $data $entries -Register
        Write-BarnRegister $path $report.exceptions $entries | Should -Be 1
        $rows = @(Import-Csv -LiteralPath $path -Delimiter ';' -Encoding UTF8)
        $rows.Count | Should -Be 2
        $rows[0].reason | Should -Be "caff$([char]0xE8); due"
        $rows[0].ticket | Should -Be 'T-1'
        $rows[0].approved | Should -Be $Item.mark
        $rows[1].exception | Should -Be 'User 3 is left out of the policy Policy 100'
        "$path.bak" | Should -Exist
        Write-BarnRegister $path (Get-Report $data @(Read-BarnRegister $path) -Register).exceptions @(Read-BarnRegister $path) | Should -Be 0
    }
    It 'does not let a name become a formula in Excel' {
        $path = Join-Path $TestDrive 'formula.csv'
        $data = New-Data @{ users = @(New-User 1 @{ displayName = '=HYPERLINK("http://x")' }); conditionalAccess = @(New-Policy 100 @{ excludeUsers = @(New-Id 1) }) }
        $null = Write-BarnRegister $path (Get-Report $data).exceptions @()
        @(Import-Csv -LiteralPath $path)[0].exception | Should -BeLike "'=HYPERLINK*"
    }
    It 'explains a mistake in the register: <Text>' -TestCases @(
        @{ Text = "id,reason,owner,expires`nCA-1,r,o,soon"; Like = "*Row 2*'soon' is not a date*" }, @{ Text = "id,reason,owner`nCA-1,r,o"; Like = "*no column 'expires'*" }, @{ Text = "id,reason,owner,expires`nCA-1,,,`nca-1,,,"; Like = '*Row 3*repeats CA-1*' }
    ) {
        $path = Join-Path $TestDrive 'bad.csv'
        [IO.File]::WriteAllText($path, $Text)
        { Read-BarnRegister $path } | Should -Throw $Like
    }
}

Describe 'Reading Microsoft Graph' {
    BeforeAll {
        $script:Reply = {
            param([string]$Url)
            $one = New-Id 1; $two = New-Id 2; $group = New-Id 50; $gone = New-Id 51; $locked = New-Id 52
            switch -Wildcard ($Url) {
                '*/users[?]*signInActivity*' { throw 'Response status code does not indicate success: 403 (Forbidden).' }
                '*/users[?]*page2*' { "{`"value`":[{`"id`":`"$two`",`"displayName`":`"Bob`",`"userPrincipalName`":`"bob@contoso.com`",`"userType`":`"Member`",`"accountEnabled`":true}]}"; return }
                '*/users[?]*' { "{`"@odata.nextLink`":`"https://graph.microsoft.com/v1.0/users?page2`",`"value`":[{`"id`":`"$one`",`"displayName`":`"Ann`",`"userPrincipalName`":`"ann@contoso.com`",`"userType`":`"Member`",`"accountEnabled`":true}]}"; return }
                '*/conditionalAccess/policies' { ConvertTo-Json @{ value = @(New-Policy 100 @{ excludeUsers = @($one); excludeGroups = @($group, $gone, $locked) }) } -Depth 20; return }
                "*/groups/$group/transitiveMembers*" { "{`"value`":[{`"id`":`"$two`"}]}"; return }
                "*/groups/$group[?]*" { "{`"id`":`"$group`",`"displayName`":`"Excluded`"}"; return }
                "*/groups/$gone*" { throw 'Response status code does not indicate success: 404 (Not Found).' }
                "*/groups/$locked*" { throw 'Response status code does not indicate success: 403 (Forbidden).' }
                '*roleAssignmentScheduleInstances*' { throw 'Response status code does not indicate success: 400 (Bad Request).' }
                "*signIns*$one*nonInteractive*" { '{"value":[]}'; return }
                "*signIns*$one*" {
                    $rule = '{"conditionalAccessCondition":"users","ruleSatisfied":"userId"}'
                    $applied = "[{`"id`":`"$(New-Id 100)`",`"result`":`"notApplied`",`"excludeRulesSatisfied`":[$rule]},{`"id`":`"$(New-Id 101)`",`"result`":`"notApplied`",`"excludeRulesSatisfied`":[],`"conditionsNotSatisfied`":`"application`"}]"
                    "{`"value`":[{`"createdDateTime`":`"2027-01-02T03:00:00Z`",`"authenticationRequirement`":`"singleFactorAuthentication`",`"status`":{`"errorCode`":0},`"appliedConditionalAccessPolicies`":$applied},{`"createdDateTime`":`"2027-01-03T03:00:00Z`",`"authenticationRequirement`":`"singleFactorAuthentication`",`"status`":{`"errorCode`":50126},`"appliedConditionalAccessPolicies`":$applied}]}"; return
                }
                default { '{"value":[]}' }
            }
        }
        function Invoke-BarnGraph([string]$Url) { $script:Asked.Add($Url); & $Reply $Url }
        $script:Asked = [Collections.Generic.List[string]]::new()
        $script:Read = ConvertFrom-Json (ConvertTo-Json (Read-BarnTenant 14 $Now) -Depth 30)
        $script:Report = Get-Report $Read
    }
    It 'reads every page, falls back, and says what is missing' {
        @($Read.answers.users).Count | Should -Be 2
        @($Report.missing | ForEach-Object { $_.what } | Sort-Object) -join ',' | Should -Be "Active admin roles in PIM,Group $(New-Id 52),Last sign-in of the users"
    }
    It 'counts only the sign-ins that got in thanks to the exception' {
        $use = @($Read.answers.exclusionUse | Where-Object { $_.userId -eq (New-Id 1) })[0]
        @($use.policies).Count | Should -Be 1
        "$($use.policies[0].count) $($use.policies[0].single) $($use.days)" | Should -Be '1 1 1'
        ($Report.exceptions | Where-Object { $_.title -like 'Ann*' }).use | Should -Be 'Used in 1 sign-in in the last 14 days, the last on 2027-01-02.'
    }
    It 'keeps apart the deleted group and the one it may not read' {
        @($Report.exceptions | Where-Object { $_.title -like 'A deleted group*' }).Count | Should -Be 1
        ($Report.exceptions | Where-Object { $_.title -like "The group $(New-Id 52)*" }).signs | Should -Contain 'Who is in it could not be read.'
    }
    It 'does not say unused when the sign-ins hide the policies' {
        $script:Hide = $true
        $old = $Reply
        $script:Reply = { param([string]$Url) if ($Url -like '*signIns*') { '{"value":[{"createdDateTime":"2027-01-02T03:00:00Z","status":{"errorCode":0}}]}' } else { & $old $Url } }.GetNewClosure()
        try { $hidden = ConvertFrom-Json (ConvertTo-Json (Read-BarnTenant 14 $Now) -Depth 30) } finally { $script:Reply = $old }
        $hidden.failed.'Use of the exceptions' | Should -BeLike '*Security Reader*'
        @((Get-Report $hidden).exceptions | Where-Object { $_.title -like 'Ann*' })[0].idle | Should -Be $false
    }
    It 'only reads, and only from Microsoft Graph' {
        foreach ($url in $Asked) { $url | Should -BeLike 'https://graph.microsoft.com/*' }
        foreach ($scope in $BarnScopes) { $scope | Should -Match '\.Read\.(All|Directory)$' }
        [IO.File]::ReadAllText($BarnFile) | Should -Not -Match '-Method (POST|PATCH|PUT|DELETE)'
    }
}

Describe 'The whole program' {
    It 'finishes when any part of the tenant is missing, and calls nothing gone because of it' {
        $text = [IO.File]::ReadAllText((Join-Path $Root 'samples/demo-graph.json'))
        $full = (Get-Report (ConvertFrom-Json $text)).exceptions
        $entries = @(foreach ($i in $full) { New-Entry $i.id })
        foreach ($part in @((ConvertFrom-Json $text).answers.PSObject.Properties | ForEach-Object { $_.Name })) {
            $data = ConvertFrom-Json $text
            $data.answers.PSObject.Properties.Remove($part)
            $data.failed | Add-Member $part 'access denied' -Force
            $report = Get-Report $data $entries -Register
            $html = ConvertTo-BarnHtml $report
            $html | Should -BeLike '*access denied*' -Because $part
            @($report.gone | Where-Object { $_.gone } | ForEach-Object { $_.id }) -join ',' | Should -Be '' -Because $part
        }
    }
    It 'reads a tenant from start to end, and gives the same result from the saved file' {
        # A stand-in for the module of Microsoft, which answers from the demo data
        $folder = Join-Path $TestDrive 'modules/Microsoft.Graph.Authentication'
        $null = New-Item -ItemType Directory -Path $folder -Force
        [IO.File]::WriteAllText((Join-Path $folder 'Microsoft.Graph.Authentication.psm1'), @'
$demo = ([IO.File]::ReadAllText($env:BARNACLE_DEMO) | ConvertFrom-Json).answers
function Get-MgContext { 'connected' }
function Connect-MgGraph { throw 'not expected' }
function Invoke-MgGraphRequest([string]$Method, [string]$Uri, $Headers, [string]$OutputType) {
    if ($Method -ne 'GET') { throw 'only GET is allowed' }
    $give = { param($Rows) ConvertTo-Json @{ value = @($Rows) } -Depth 30 }
    if ($Uri -match '/groups/([0-9a-f-]{36})(/transitiveMembers)?') {
        $id = $Matches[1]
        if ($Matches[2]) { return & $give (($demo.groupLinks | Where-Object { $_.groupId -eq $id }).members | ForEach-Object { @{ id = $_ } }) }
        $group = $demo.groups | Where-Object { $_.id -eq $id }
        if (-not $group) { throw 'Response status code does not indicate success: 404 (Not Found).' }
        return ConvertTo-Json $group
    }
    if ($Uri -match "loggedByService eq") { return & $give ($demo.directoryAudits | Where-Object { $_.loggedByService -eq 'Conditional Access' }) }
    if ($Uri -match "Add member to group.*t/id eq '([0-9a-f-]{36})'") { $id = $Matches[1]; return & $give ($demo.directoryAudits | Where-Object { $_.targetResources.id -contains $id -and $_.activityDisplayName -eq 'Add member to group' }) }
    if ($Uri -match 'crossTenantAccessPolicy') { throw 'Response status code does not indicate success: 403 (Forbidden).' }
    if ($Uri -match 'signIns.*nonInteractiveUser') { return & $give @() }
    if ($Uri -match "signIns.*userId eq '([0-9a-f-]{36})'") {
        $use = $demo.exclusionUse | Where-Object { $_.userId -eq $Matches[1] }
        return & $give (@(foreach ($p in $use.policies) { foreach ($n in 1..[Math]::Min(3, $p.count)) { @{ createdDateTime = '2027-01-03T10:00:00Z'; authenticationRequirement = 'singleFactorAuthentication'; status = @{ errorCode = 0 }; appliedConditionalAccessPolicies = @(@{ id = $p.id; result = 'notApplied'; conditionsNotSatisfied = 'users' }) } } }) +
            @{ createdDateTime = '2027-01-02T10:00:00Z'; status = @{ errorCode = 0 }; appliedConditionalAccessPolicies = @() })
    }
    foreach ($pair in @{ '/organization' = 'organization'; '/users[?]' = 'users'; '/domains' = 'domains'; 'conditionalAccess/policies' = 'conditionalAccess'; 'namedLocations' = 'namedLocations'; 'authenticationMethodsPolicy' = 'authenticationMethods'; 'roleDefinitions' = 'roleDefinitions'
        'directory/roleAssignments' = 'roleAssignments'; 'roleAssignmentScheduleInstances' = 'activeRoles'; 'roleEligibilityScheduleInstances' = 'eligibleRoles'; 'roleManagementPolicyAssignments' = 'rolePolicies'; '/servicePrincipals[?]' = 'servicePrincipals'; '/applications[?]' = 'applications'
        'oauth2PermissionGrants' = 'permissionGrants'; "'\)[?]" = 'graphPermissions'; 'appRoleAssignedTo' = 'appAssignments' }.GetEnumerator()) { if ($Uri -match $pair.Key) { return & $give $demo.($pair.Value) } }
    throw "unexpected request: $Uri"
}
'@)
        $before = $env:PSModulePath
        $env:PSModulePath = (Join-Path $TestDrive 'modules') + [IO.Path]::PathSeparator + $before
        $env:BARNACLE_DEMO = Join-Path $Root 'samples/demo-graph.json'
        try {
            $text = & $Shell -NoProfile -ExecutionPolicy Bypass -File $BarnFile -SaveGraph (Join-Path $TestDrive 'saved.json') -Json (Join-Path $TestDrive 'live.json') -Register (Join-Path $TestDrive 'live.csv') -UpdateRegister 2>&1
            $LASTEXITCODE | Should -Be 0 -Because "$text"
        } finally { $env:PSModulePath = $before }
        $live = [IO.File]::ReadAllText((Join-Path $TestDrive 'live.json')) | ConvertFrom-Json
        $titles = @($live.exceptions | ForEach-Object { $_.title })
        foreach ($expected in 'The group CA-Exclude-MFA (15 people) is left out of the policy Require MFA for everybody', 'A deleted group is left out of the policy Require MFA for everybody', 'The group VPN pilot 2024 is left out of the policy Require a managed device', '1 privileged role can be activated without MFA') { $titles | Should -Contain $expected }
        @($live.missing | ForEach-Object { $_.what }) | Should -Be 'Settings for partner organisations'
        ($live.exceptions | Where-Object { $_.title -like 'Megan Bowen is left*' }).use | Should -BeLike 'Used in 3 sign-ins*'
        $null = & $Shell -NoProfile -ExecutionPolicy Bypass -File $BarnFile -GraphFile (Join-Path $TestDrive 'saved.json') -Json (Join-Path $TestDrive 'again.json') -Register (Join-Path $TestDrive 'live.csv')
        $again = [IO.File]::ReadAllText((Join-Path $TestDrive 'again.json')) | ConvertFrom-Json
        @($again.exceptions | ForEach-Object { "$($_.id) $($_.mark)" }) -join ',' | Should -Be (@($live.exceptions | ForEach-Object { "$($_.id) $($_.mark)" }) -join ',')
        @($again.exceptions | ForEach-Object { $_.status } | Select-Object -Unique) | Should -Be 'incomplete'
    }
}

Describe 'Output' {
    It 'escapes everything in the HTML report' {
        $nasty = '<script>x</script>"''&'
        $data = New-Data @{ organization = @(@{ displayName = $nasty }); users = @((New-User 1 @{ displayName = $nasty }), (New-User 2)); groups = @(@{ id = New-Id 50; displayName = $nasty; membershipRule = $nasty }); groupLinks = @(@{ groupId = New-Id 50; members = @(New-Id 1) })
            conditionalAccess = @(New-Policy 100 @{ excludeUsers = @(New-Id 1); excludeGroups = @(New-Id 50) } @{ displayName = $nasty } @('mfa') @{ devices = @{ deviceFilter = @{ mode = 'exclude'; rule = $nasty } } }) } @{ $nasty = $nasty }
        $id = (Get-Report $data).exceptions[0].id
        $html = ConvertTo-BarnHtml (Get-Report $data (@(New-Entry $id @{ reason = $nasty; owner = $nasty }) + @(New-Entry 'CA-0' @{ exception = $nasty })) -Register)
        $html | Should -Not -Match '<script'
        $html | Should -Match "default-src 'none'"
    }
    It 'never says that everything is fine when something is missing' {
        (Get-Report (New-Data @{ users = @() } @{ conditionalAccess = 'access denied' })).headline | Should -Be 'No exceptions found, but not everything could be read'
        (Get-Report (New-Data @{ users = @() })).blind.Count | Should -Be 5
    }
    It 'returns 2 and one line when it cannot run: <Arguments>' -TestCases @(
        @{ Arguments = @('-GraphFile', 'missing.json') }, @{ Arguments = @('-UpdateRegister') }, @{ Arguments = @('-Register', 'missing.csv') }, @{ Arguments = @('-GraphFile', 'x.json', '-SaveGraph', 'y.json') }
    ) {
        $ErrorActionPreference = 'Continue'
        $text = & $Shell -NoProfile -ExecutionPolicy Bypass -File $BarnFile @Arguments 2>&1
        $LASTEXITCODE | Should -Be 2
        "$text" | Should -Match '^barnacle: '
    }
}
