<#
.SYNOPSIS
    Which exceptions did we forget?

.DESCRIPTION
    Every security rule collects exceptions: a user left out of MFA for a week, a role given for a migration,
    a trusted network that no longer exists. They stay attached, like barnacles to a hull.

    Barnacle finds them in Microsoft Entra ID, says what each one bypasses, since when, and whether anybody
    still uses it, and compares them with a register that you keep: reason, owner, expiry date.

    It only reads the tenant. What it could not read is listed in the report, never left out in silence.

.PARAMETER Register
    CSV file with the exceptions you know about: id, exception, reason, owner, expires, approved.
    An exception is in order when its row has a reason, an owner and a date in the future.

.PARAMETER UpdateRegister
    Add the exceptions that are not in the register yet, for you to complete. Creates the file if needed.
    Rows that are already there keep your text; a copy of the previous file is saved next to it as .bak.

.PARAMETER Days
    How many days of sign-ins to read for the people who are left out of Conditional Access. Default: 14.
    Microsoft keeps 30 days with a P1 or P2 licence, 7 without.

.PARAMETER Html
    Write an HTML report to this file.

.PARAMETER Json
    Write the results as JSON to this file.

.PARAMETER GroundhogList
    Write the expiry dates of the register to this file, as a list for Groundhog (Groundhog.ps1 -List).

.PARAMETER SaveGraph
    Save what was read from the tenant to this file, to analyse it later or elsewhere with -GraphFile.

.PARAMETER GraphFile
    Use a file written by -SaveGraph instead of connecting.

.PARAMETER Today
    Pretend that today is this date, for example to see which exceptions expire before an audit.

.PARAMETER PassThru
    Return the results as an object.

.EXAMPLE
    .\Barnacle.ps1 -Html C:\Scripts\barnacle\report.html

.EXAMPLE
    .\Barnacle.ps1 -Register C:\Scripts\barnacle\register.csv -UpdateRegister

.EXAMPLE
    .\Barnacle.ps1 -Register C:\Scripts\barnacle\register.csv -Html C:\Scripts\barnacle\report.html
#>
#Requires -Version 5.1
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Coloured text for the person at the console; -PassThru and -Json are for programs.')]
[CmdletBinding()]
param(
    [string]$Register,
    [switch]$UpdateRegister,
    [ValidateRange(1, 30)]
    [int]$Days = 14,
    [string]$Html,
    [string]$Json,
    [string]$GroundhogList,
    [string]$SaveGraph,
    [string]$GraphFile,
    [datetime]$Today,
    [switch]$PassThru
)

$BarnVersion = '0.1.1'
$BarnStale = 90                                                                    # days after which "for the moment" is no longer true
$BarnMany = 20                                                                     # people in one exclusion
$BarnReadPeople = 200                                                              # sign-ins are read for this many people at most
$BarnGlobalAdmin = '62e90394-69f5-4237-9190-012177145e10'
$BarnSyncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'                             # Directory Synchronization Accounts
$BarnMicrosoft = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'                            # owner of the applications Microsoft adds to every tenant
$BarnGraphApp = '00000003-0000-0000-c000-000000000000'
$BarnGuid = '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'

# Used only when Graph does not say which roles are privileged
$BarnPrivileged = @'
62e90394-69f5-4237-9190-012177145e10 e8611ab8-c189-46e8-94e1-60213ab1f814 7be44c8a-adaf-4e2a-84d6-ab2649e08a13 c4e39bd9-1100-46d3-8c65-fb160da0071f
0526716b-113d-4c15-b2c8-68e3c22b9f80 9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3 158c047a-c907-4556-b7ef-446551a6b5f7 b1be1c3e-b65d-4f19-8427-f6fa0d97feb9
194ae4cb-b126-40b2-bd5b-6091b380977d fe930be7-5e62-47db-91af-98c3a49a38b1 729827e3-9c14-49f7-bb1b-9608f156bbb8 966707d0-3269-4727-9be2-8c3a10f19b9d
29232cdf-9323-42fd-ade2-1d097af3e4de f28a1f50-f6e7-4571-818b-6a12f2af6b6c 3a2c62db-5318-420d-8d74-23affee5d9d5 8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2
f2ef992c-3afb-46b9-b7cf-a126ee74c451 9360feb5-f418-4baa-8175-e2a00bac4301 8329153b-31d0-4727-b945-745eb3bc5f31 7698a772-787b-4ac8-901f-60d6b08affd2
'@ -split '\s+' -ne ''

# Permissions that can end in control of the tenant, and permissions that open everybody's data
$BarnTakeover = @'
RoleManagement.ReadWrite.Directory RoleAssignmentSchedule.ReadWrite.Directory RoleEligibilitySchedule.ReadWrite.Directory RoleManagementPolicy.ReadWrite.Directory
AppRoleAssignment.ReadWrite.All Application.ReadWrite.All Directory.ReadWrite.All Domain.ReadWrite.All Organization.ReadWrite.All
Policy.ReadWrite.ConditionalAccess Policy.ReadWrite.AuthenticationMethod Policy.ReadWrite.PermissionGrant
User.ReadWrite.All User-PasswordProfile.ReadWrite.All UserAuthenticationMethod.ReadWrite.All Group.ReadWrite.All GroupMember.ReadWrite.All
DeviceManagementConfiguration.ReadWrite.All DeviceManagementScripts.ReadWrite.All
'@ -split '\s+' -ne ''
$BarnDataPattern = '^(Mail\.(Read|ReadWrite|Send)|MailboxItem\.\w+\.All|Files\.(Read|ReadWrite)\.All|Sites\.(Read|ReadWrite|Manage|FullControl)\.All|Chat\.(Read|ReadWrite)\.All|ChannelMessage\.Read\.All|Notes\.(Read|ReadWrite)\.All)$'

function Get-BarnProperty($Object, [string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name }
}
# The values of a list, without empty ones. A single object and a missing property are lists too.
function Get-BarnList($Object, [string]$Name) {
    if ($null -eq $Object -or -not $Object.PSObject.Properties[$Name]) { return }
    foreach ($one in $Object.$Name) { if ($null -ne $one -and ($one -isnot [string] -or $one -ne '')) { $one } }
}

# PowerShell 7 turns the dates of a JSON file into objects, 5.1 leaves them as text
function ConvertTo-BarnDate($Value) {
    if ($Value -is [datetime]) { $date = $Value.ToUniversalTime() }
    else {
        $date = [datetime]::MinValue
        if (-not [datetime]::TryParse("$Value", [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$date)) { return }
    }
    if ($date.Year -gt 1900) { $date }
}
function Format-BarnDate($Date) { if ($null -ne $Date) { $Date.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } }
function Format-BarnCount([int]$Count, [string]$One, [string]$Many) { if ($Count -eq 1) { "1 $One" } else { "$Count $Many" } }
function Format-BarnNames($Names, [int]$First = 8) {
    $all = @($Names)
    "$(@($all | Select-Object -First $First) -join ', ')$(if ($all.Count -gt $First) { " and $($all.Count - $First) more" })"
}

function Get-BarnHash([string]$Text, [int]$Length) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-', '').Substring(0, $Length) } finally { $sha.Dispose() }
}
# The same content gives the same mark, in any order and with any version of PowerShell
function Get-BarnMark([int]$Size, $Contents) {
    $set = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($one in $Contents) { $null = $set.Add("$one".ToLowerInvariant()) }
    $list = [string[]]::new($set.Count)
    $set.CopyTo($list)
    [Array]::Sort($list, [StringComparer]::Ordinal)
    "$Size-$((Get-BarnHash ($list -join "`n") 8).ToLowerInvariant())"
}

# --------------------------------------------------------------------------
# 1. Reading Microsoft Graph
# --------------------------------------------------------------------------

$BarnAreas = @(
    @{ name = 'organization'; label = 'Tenant name'; scope = 'User.Read.All'; path = 'v1.0/organization?$select=id,displayName' }
    @{ name = 'users'; label = 'Users'; scope = 'User.Read.All'; path = 'v1.0/users?$select=id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,onPremisesSyncEnabled,passwordPolicies,signInActivity&$top=500'
        fallback = 'v1.0/users?$select=id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,onPremisesSyncEnabled,passwordPolicies&$top=999'; lost = 'Last sign-in of the users' }
    @{ name = 'domains'; label = 'Domains'; scope = 'Domain.Read.All'; path = 'v1.0/domains' }
    @{ name = 'conditionalAccess'; label = 'Conditional Access policies'; scope = 'Policy.Read.All'; path = 'v1.0/identity/conditionalAccess/policies' }
    @{ name = 'namedLocations'; label = 'Named locations'; scope = 'Policy.Read.All'; path = 'v1.0/identity/conditionalAccess/namedLocations' }
    @{ name = 'authenticationMethods'; label = 'Authentication methods'; scope = 'Policy.Read.All'; path = 'v1.0/policies/authenticationMethodsPolicy' }
    @{ name = 'partners'; label = 'Settings for partner organisations'; scope = 'Policy.Read.All'; path = 'v1.0/policies/crossTenantAccessPolicy/partners' }
    @{ name = 'roleDefinitions'; label = 'Admin role definitions'; scope = 'RoleManagement.Read.Directory'; path = 'beta/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId,isBuiltIn,isPrivileged'
        fallback = 'v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId,isBuiltIn' }
    @{ name = 'roleAssignments'; label = 'Admin role assignments'; scope = 'RoleManagement.Read.Directory'; path = 'v1.0/roleManagement/directory/roleAssignments' }
    @{ name = 'activeRoles'; label = 'Active admin roles in PIM'; scope = 'RoleManagement.Read.Directory'; path = 'v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal' }
    @{ name = 'eligibleRoles'; label = 'Eligible admin roles in PIM'; scope = 'RoleManagement.Read.Directory'; path = 'v1.0/roleManagement/directory/roleEligibilityScheduleInstances' }
    @{ name = 'rolePolicies'; label = 'Activation settings of admin roles in PIM'; scope = 'RoleManagement.Read.Directory'; path = 'v1.0/policies/roleManagementPolicyAssignments?$filter=scopeId eq ''/'' and scopeType eq ''DirectoryRole''&$expand=policy($expand=rules)' }
    @{ name = 'servicePrincipals'; label = 'Enterprise applications'; scope = 'Application.Read.All'; path = 'v1.0/servicePrincipals?$select=id,appId,displayName,accountEnabled,appOwnerOrganizationId&$top=999' }
    @{ name = 'applications'; label = 'App registrations'; scope = 'Application.Read.All'; path = 'v1.0/applications?$select=id,appId,displayName,passwordCredentials&$top=999' }
    @{ name = 'permissionGrants'; label = 'Consent given for everybody'; scope = 'DelegatedPermissionGrant.Read.All'; path = 'v1.0/oauth2PermissionGrants?$filter=consentType eq ''AllPrincipals''' }
    @{ name = 'graphPermissions'; label = 'Names of the permissions of Microsoft Graph'; scope = 'Application.Read.All'; path = "v1.0/servicePrincipals(appId='$BarnGraphApp')?`$select=id,appRoles" }
    @{ name = 'appAssignments'; label = 'Permissions given to applications'; scope = 'Application.Read.All'; path = "v1.0/servicePrincipals(appId='$BarnGraphApp')/appRoleAssignedTo?`$top=999" }
)
$BarnScopes = @(@($BarnAreas | ForEach-Object { $_.scope }) + 'GroupMember.Read.All', 'AuditLog.Read.All' | Select-Object -Unique)

# One request, as text, so that both PowerShell versions see the same thing. Replaced in the tests.
function Invoke-BarnGraph([string]$Url) {
    Invoke-MgGraphRequest -Method GET -Uri $Url -Headers @{ ConsistencyLevel = 'eventual' } -OutputType Json -ErrorAction Stop
}

function Get-BarnGraph([string]$Path, [int]$Pages = 100000) {
    $url = "https://graph.microsoft.com/$Path"
    while ($url -and $Pages-- -gt 0) {
        $page = ConvertFrom-Json (Invoke-BarnGraph $url)
        if ($page.PSObject.Properties['value'] -and $page.value -isnot [string]) { $page.value | Where-Object { $_ } } else { $page }
        $url = Get-BarnProperty $page '@odata.nextLink'
        if ($url -and $url -notlike 'https://graph.microsoft.com/*') { throw 'Unexpected address in the response.' }
        if ($url -and $Pages -le 0) { $script:BarnCut = $true }
    }
}

function Get-BarnGraphCode($Problem) {
    $response = Get-BarnProperty $Problem.Exception 'Response'
    if ($response) { [int]$response.StatusCode }
    elseif ("$($Problem.Exception.Message)" -match '\b(40[0134]|429|50[0-4])\b') { [int]$Matches[1] } else { 0 }
}
function Get-BarnGraphError($Problem) {
    $code = Get-BarnGraphCode $Problem
    switch ($code) {
        { $_ -in 401, 403 } { 'access denied: your account lacks a role, or the permission was not granted' }
        { $_ -in 400, 404 } { 'not available in this tenant (licence or service missing)' }
        429 { 'Microsoft Graph asked to slow down: try again later' }
        default { "error$(if ($code) { " $code" }): $(("$($Problem.Exception.Message)" -split "`n")[0].Trim())" }
    }
}

# What one person did with the exceptions, summed up for each policy. The history of the person is not kept.
function Group-BarnUse([string]$UserId, $SignIns) {
    $days = @{}
    $policies = @{}
    foreach ($s in $SignIns) {
        $error1 = Get-BarnProperty (Get-BarnProperty $s 'status') 'errorCode'
        if ($error1) { continue }                                                  # it did not get in
        $day = Format-BarnDate (ConvertTo-BarnDate $s.createdDateTime)
        $days[$day] = $true
        foreach ($p in Get-BarnList $s 'appliedConditionalAccessPolicies') {
            if ("$(Get-BarnProperty $p 'result')" -ne 'notApplied') { continue }
            $rules = @(Get-BarnList $p 'excludeRulesSatisfied' | ForEach-Object { Get-BarnProperty $_ 'conditionalAccessCondition' })
            if (-not (@($rules) + @(Get-BarnProperty $p 'conditionsNotSatisfied') -match '\busers\b')) { continue }
            if (-not $policies.ContainsKey($p.id)) { $policies[$p.id] = @{ id = $p.id; count = 0; single = 0; last = $day } }
            $one = $policies[$p.id]
            $one.count++
            if ("$(Get-BarnProperty $s 'authenticationRequirement')" -eq 'singleFactorAuthentication') { $one.single++ }
            if ([string]::CompareOrdinal($day, $one.last) -gt 0) { $one.last = $day }
        }
    }
    [pscustomobject]@{ userId = $UserId; days = $days.Count; policies = @($policies.Values | ForEach-Object { [pscustomobject]$_ }) }
}

# Read everything. Each part can fail on its own: what fails is reported, never skipped in silence.
function Read-BarnTenant([int]$Days, [datetime]$Now) {
    $answers = [ordered]@{}
    $failed = [ordered]@{}
    foreach ($area in $BarnAreas) {
        Write-Verbose "Reading $($area.label)"
        try {
            try { $answers[$area.name] = @(Get-BarnGraph $area.path) }
            catch {
                if (-not $area.ContainsKey('fallback')) { throw }
                $why = Get-BarnGraphError $_
                $answers[$area.name] = @(Get-BarnGraph $area.fallback)
                if ($area.ContainsKey('lost')) { $failed[$area.lost] = $why }
            }
        } catch { $failed[$area.name] = Get-BarnGraphError $_ }
    }
    $list = { param($Name) if ($answers.Contains($Name)) { $answers[$Name] } }

    # Groups that matter: left out of something, or holding a role
    $enabled = @(& $list 'conditionalAccess' | Where-Object { $_.state -eq 'enabled' })
    $excluded = @($enabled | ForEach-Object { Get-BarnList $_.conditions.users 'excludeGroups' } | Select-Object -Unique)
    $methods = @(& $list 'authenticationMethods' | ForEach-Object { Get-BarnMethodTarget $_ } | Where-Object { $_.type -eq 'group' } | ForEach-Object { $_.id })
    $holders = @(@(& $list 'activeRoles') + @(& $list 'eligibleRoles') + @(& $list 'roleAssignments') | Where-Object { $_ } | ForEach-Object { $_.principalId } | Select-Object -Unique)
    $known = [Collections.Generic.HashSet[string]]::new([string[]]@(@(& $list 'users') + @(& $list 'servicePrincipals') | Where-Object { $_ } | ForEach-Object { $_.id }))
    $answers.groups = @()
    $answers.groupLinks = @()
    foreach ($id in @($excluded) + @($methods) + @($holders | Where-Object { -not $known.Contains($_) }) | Select-Object -Unique) {
        if ($id -notmatch $BarnGuid) { continue }
        try { $group = Get-BarnGraph "v1.0/groups/$id`?`$select=id,displayName,membershipRule,isAssignableToRole,onPremisesSyncEnabled" }
        catch { if ((Get-BarnGraphCode $_) -ne 404) { $failed["Group $id"] = Get-BarnGraphError $_ }; continue }
        $answers.groups += $group
        try { $answers.groupLinks += [pscustomobject]@{ groupId = $id; members = @(Get-BarnGraph "v1.0/groups/$id/transitiveMembers?`$select=id&`$top=999" | ForEach-Object { $_.id }) } }
        catch { $failed["Members of $($group.displayName)"] = Get-BarnGraphError $_ }
    }

    # Who made the exceptions, as far as the audit log remembers
    $trim = { param($Entry) [pscustomobject]@{ activityDateTime = $Entry.activityDateTime; activityDisplayName = $Entry.activityDisplayName; loggedByService = $Entry.loggedByService; initiatedBy = $Entry.initiatedBy; targetResources = $Entry.targetResources } }
    if ($enabled) {
        try {
            $answers.directoryAudits = @(Get-BarnGraph "v1.0/auditLogs/directoryAudits?`$filter=loggedByService eq 'Conditional Access'" | ForEach-Object { & $trim $_ }) +
                @(foreach ($id in $excluded | Where-Object { $_ -match $BarnGuid }) { Get-BarnGraph "v1.0/auditLogs/directoryAudits?`$filter=activityDisplayName eq 'Add member to group' and targetResources/any(t: t/id eq '$id')" | ForEach-Object { & $trim $_ } })
        } catch { $answers.Remove('directoryAudits'); $failed['Audit log: who made the exceptions'] = Get-BarnGraphError $_ }
    }

    # Whether the people who are left out really use the exception
    $members = @{}
    foreach ($g in $answers.groupLinks) { $members[$g.groupId] = $g.members }
    $people = @(@($enabled | ForEach-Object { Get-BarnList $_.conditions.users 'excludeUsers' }) + @($excluded | Where-Object { $members.ContainsKey($_) } | ForEach-Object { $members[$_] }) | Select-Object -Unique)
    $active = [Collections.Generic.HashSet[string]]::new([string[]]@(& $list 'users' | Where-Object { $_.accountEnabled -ne $false } | ForEach-Object { $_.id }))
    $people = @($people | Where-Object { $active.Contains($_) })
    if ($people) {
        $since = $Now.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        if ($people.Count -gt $BarnReadPeople) { $failed['Sign-ins of the people left out of Conditional Access'] = "read for the first $BarnReadPeople of $($people.Count) people" }
        $script:BarnCut = $false
        try {
            $hidden = $true
            $any = $false
            $use = @(foreach ($id in $people | Select-Object -First $BarnReadPeople) {
                $filter = "`$filter=userId eq '$id' and createdDateTime ge $since"
                $signIns = @(Get-BarnGraph "beta/auditLogs/signIns?$filter&`$top=500" 4) + @(Get-BarnGraph "beta/auditLogs/signIns?$filter and signInEventTypes/any(t: t eq 'nonInteractiveUser')&`$top=500" 4)
                if ($signIns) { $any = $true }
                if (@($signIns | Where-Object { $_.PSObject.Properties['appliedConditionalAccessPolicies'] })) { $hidden = $false }
                Group-BarnUse $id $signIns
            })
            # Without the right role Graph leaves the policies out of the sign-ins. That is not the same as "not used".
            if ($any -and $hidden) { $failed['Use of the exceptions'] = 'the sign-ins do not show the policies: your account needs a role such as Security Reader' }
            else { $answers.exclusionUse = $use }
            if ($script:BarnCut) { $failed['Older sign-ins'] = 'there are too many: only the most recent were counted' }
        } catch { $failed['Use of the exceptions'] = Get-BarnGraphError $_ }
    }
    [pscustomobject]@{ tool = 'Barnacle'; saved = $Now.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture); days = $Days; answers = [pscustomobject]$answers; failed = [pscustomobject]$failed }
}

# --------------------------------------------------------------------------
# 2. Understanding: from answers to exceptions. No network access from here on.
# --------------------------------------------------------------------------

# Look things up quickly, and remember what is not known
function New-BarnModel($Data) {
    $a = $Data.answers
    $has = { param($Name) [bool]$a.PSObject.Properties[$Name] }
    $M = @{ answers = $a; now = ConvertTo-BarnDate $Data.saved; days = 14; users = @{}; groups = @{}; members = @{}; apps = @{}; principals = @{}; roles = @{}; privileged = @{}; admins = @{}; use = @{}; emergency = @{}; failed = @{} }
    if (Get-BarnProperty $Data 'days') { $M.days = $Data.days }
    foreach ($p in $Data.failed.PSObject.Properties) { $M.failed[$p.Name] = $p.Value }
    $M.hasUsers = & $has 'users'; $M.hasGroups = & $has 'groups'; $M.hasApps = & $has 'servicePrincipals'; $M.hasUse = & $has 'exclusionUse'; $M.upn = @{}
    foreach ($u in Get-BarnList $a 'users') { $M.users[$u.id] = $u; $M.upn["$(Get-BarnProperty $u 'userPrincipalName')"] = $u }
    # The audit log, oldest first: changes of the policies, and members added to each group
    $M.changes = [Collections.Generic.List[object]]::new()
    $M.growth = @{}
    foreach ($entry in Get-BarnList $a 'directoryAudits' | Sort-Object { ConvertTo-BarnDate $_.activityDateTime }) {
        if ($entry.activityDisplayName -eq 'Add member to group') {
            foreach ($t in Get-BarnList $entry 'targetResources') { if (-not $M.growth.ContainsKey("$($t.id)")) { $M.growth["$($t.id)"] = @{ count = 0; last = $null } }; $M.growth["$($t.id)"].count++; $M.growth["$($t.id)"].last = $entry }
        } elseif ("$(Get-BarnProperty $entry 'loggedByService')" -eq 'Conditional Access') {
            foreach ($t in Get-BarnList $entry 'targetResources') {
                foreach ($c in Get-BarnList $t 'modifiedProperties') { $M.changes.Add(@{ policy = $t.id; old = "$(Get-BarnProperty $c 'oldValue')"; new = "$(Get-BarnProperty $c 'newValue')"; entry = $entry }) }
            }
        }
    }
    # Somebody has signed in, at least who runs this tool: if no user shows a date, dates are not available
    $M.lastSignIn = @{}
    foreach ($u in $M.users.Values) {                                              # tens of thousands: no function calls here
        $activity = $u.PSObject.Properties['signInActivity']
        if (-not $activity -or $null -eq $activity.Value) { continue }
        foreach ($name in 'lastSignInDateTime', 'lastNonInteractiveSignInDateTime') {
            $value = $activity.Value.PSObject.Properties[$name]
            if (-not $value -or -not $value.Value) { continue }
            $date = if ($value.Value -is [datetime]) { $value.Value.ToUniversalTime() } else { ConvertTo-BarnDate $value.Value }
            if ($date -and $date.Year -gt 1900 -and (-not $M.lastSignIn.ContainsKey($u.id) -or $M.lastSignIn[$u.id] -lt $date)) { $M.lastSignIn[$u.id] = $date }
        }
    }
    $M.hasActivity = $M.lastSignIn.Count -gt 0
    foreach ($g in Get-BarnList $a 'groups') { $M.groups[$g.id] = $g }
    foreach ($l in Get-BarnList $a 'groupLinks') { $M.members[$l.groupId] = @(Get-BarnList $l 'members') }
    foreach ($s in Get-BarnList $a 'servicePrincipals') { $M.principals[$s.id] = $s; $M.apps["$($s.appId)"] = $s }
    foreach ($u in Get-BarnList $a 'exclusionUse') { $M.use[$u.userId] = $u }
    foreach ($r in Get-BarnList $a 'roleDefinitions') {
        $M.roles[$r.id] = $r
        $flag = Get-BarnProperty $r 'isPrivileged'
        if ($flag -or ($null -eq $flag -and $r.id -in $BarnPrivileged)) { $M.privileged[$r.id] = $true }
    }
    if (-not $M.roles.Count) { foreach ($id in $BarnPrivileged) { $M.privileged[$id] = $true } }

    # Administrators, also through a group and also when only eligible
    $global = @{}
    foreach ($r in @(Get-BarnList $a 'activeRoles') + @(Get-BarnList $a 'eligibleRoles') + @(Get-BarnList $a 'roleAssignments')) {
        if (-not $M.privileged.ContainsKey($r.roleDefinitionId)) { continue }
        foreach ($id in @($r.principalId) + @(if ($M.members.ContainsKey($r.principalId)) { $M.members[$r.principalId] })) {
            $M.admins[$id] = $true
            if ($r.roleDefinitionId -eq $BarnGlobalAdmin) { $global[$id] = $true }
        }
    }
    # Emergency accounts: Global Administrators left out of every policy that blocks or restricts, or named like one.
    # One that signs in like everybody else is not an emergency account, whatever its name.
    $M.policies = @(Get-BarnList $a 'conditionalAccess')
    $M.enabled = @($M.policies | Where-Object { $_.state -eq 'enabled' })
    $strict = @($M.enabled | Where-Object { (Get-BarnStrength $_) -ne 'session' })
    $groupsOf = @{}
    foreach ($g in $M.members.Keys) { foreach ($id in $M.members[$g]) { if ($global.ContainsKey($id)) { $groupsOf["$id/$g"] = $true } } }
    foreach ($id in $global.Keys) {
        $u = $M.users[$id]
        if (-not $u -or $u.accountEnabled -eq $false) { continue }
        $outside = @($strict | Where-Object {
            $x = $_.conditions.users
            $id -in @(Get-BarnList $x 'excludeUsers') -or @(Get-BarnList $x 'excludeGroups' | Where-Object { $groupsOf.ContainsKey("$id/$_") })
        }).Count
        $named = "$($u.displayName) $("$($u.userPrincipalName)".Split('@')[0])" -match 'break.?glass|emergency|(^|[\s._-])ea[._-]'
        $busy = $M.use.ContainsKey($id) -and $M.use[$id].days -gt 3
        if (($named -or ($strict -and $outside -eq $strict.Count)) -and -not $busy) { $M.emergency[$id] = $true }
    }
    $M
}

function Get-BarnStrength($Policy) {
    $grant = Get-BarnProperty $Policy 'grantControls'
    $controls = @(Get-BarnList $grant 'builtInControls')
    if ('block' -in $controls) { 'block' }
    elseif ('mfa' -in $controls -or (Get-BarnProperty $grant 'authenticationStrength') -or 'passwordChange' -in $controls) { 'mfa' }
    elseif ($controls) { 'device' }
    else { 'session' }
}
$BarnStrengthText = @{ block = 'block'; mfa = 'MFA'; device = 'managed device'; session = 'session settings' }

# Who is left out of an authentication method, or of the campaign that asks people to register a better one
function Get-BarnMethodTarget($Policy) {
    $names = @{ Fido2 = 'passkeys (FIDO2)'; MicrosoftAuthenticator = 'Microsoft Authenticator'; X509Certificate = 'certificate-based authentication'; TemporaryAccessPass = 'Temporary Access Pass'; SoftwareOath = 'authenticator codes (OATH)' }
    foreach ($c in Get-BarnList $Policy 'authenticationMethodConfigurations') {
        if ($c.state -ne 'enabled' -or -not $names.ContainsKey("$($c.id)")) { continue }
        foreach ($t in Get-BarnList $c 'excludeTargets') { [pscustomobject]@{ method = $c.id; name = $names["$($c.id)"]; id = $t.id; type = "$(Get-BarnProperty $t 'targetType')" } }
    }
    $campaign = Get-BarnProperty (Get-BarnProperty $Policy 'registrationEnforcement') 'authenticationMethodsRegistrationCampaign'
    if ("$(Get-BarnProperty $campaign 'state')" -ne 'disabled') {
        foreach ($t in Get-BarnList $campaign 'excludeTargets') { [pscustomobject]@{ method = 'campaign'; name = 'the campaign that asks people to register a stronger method'; id = $t.id; type = "$(Get-BarnProperty $t 'targetType')" } }
    }
}

# One exception. Key never changes, so the register can follow it; contents say what exactly was approved.
function New-BarnItem {
    param([string]$Area, [string]$Key, [string]$Risk, [string]$Title, [string]$Detail, $Names, $People, $Signs, [string]$Action, $Contents, [int]$Size, [string]$Unit = 'people',
        [string]$Since, [string]$Use, [switch]$Idle, [switch]$Expected, [switch]$Quiet, [switch]$Unsure)
    [pscustomobject][ordered]@{
        id = "$Area-$(Get-BarnHash "$Area/$Key".ToLowerInvariant() 10)"; risk = $Risk; title = ("$Title" -replace '[\x00-\x1f\u0085\u2028\u2029]+', ' '); detail = $Detail
        names = @($Names | Where-Object { $_ }); people = @($People | Where-Object { $_ }); since = $Since; use = $Use; signs = @($Signs | Where-Object { $_ }); action = $Action
        idle = $Idle.IsPresent; expected = $Expected.IsPresent; size = $Size; unit = $Unit; mark = $(if (-not $Unsure) { Get-BarnMark $Size $Contents }); quiet = $Quiet.IsPresent
        status = 'unregistered'; statusText = ''; reason = ''; owner = ''; expires = ''
    }
}

function Format-BarnPolicies($Policies) { $all = @($Policies); if ($all.Count -eq 1) { "the policy $($all[0].displayName)" } else { "$($all.Count) Conditional Access policies" } }
function Get-BarnUserName($M, [string]$Id) { if ($M.users.ContainsKey($Id)) { "$($M.users[$Id].displayName)" } else { $Id } }
# When somebody was left out, and by whom: the entry of the audit log where the identifier appears for the first time
function Get-BarnSince($M, [string]$Id, $Policies) {
    $ids = @($Policies | ForEach-Object { $_.id })
    foreach ($c in $M.changes) {
        if ($c.policy -in $ids -and $c.new.Contains($Id) -and -not $c.old.Contains($Id)) { return "Added on $(Format-BarnDate (ConvertTo-BarnDate $c.entry.activityDateTime)) by $(Get-BarnActor $c.entry)." }
    }
    # A policy that has not changed since a date had the exception already on that date
    $dates = @($Policies | ForEach-Object { $d = ConvertTo-BarnDate (Get-BarnProperty $_ 'modifiedDateTime'); if ($d) { $d } else { ConvertTo-BarnDate (Get-BarnProperty $_ 'createdDateTime') } } | Sort-Object)
    if ($dates) { "In place at least since $(Format-BarnDate $dates[0])." }
}
function Get-BarnActor($Entry) {
    $by = Get-BarnProperty $Entry 'initiatedBy'
    $name = Get-BarnProperty (Get-BarnProperty $by 'user') 'userPrincipalName'
    if (-not $name) { $name = Get-BarnProperty (Get-BarnProperty $by 'app') 'displayName' }
    if ($name) { $name } else { 'an unknown account' }
}

# People or groups left out of Conditional Access
function Get-BarnExclusion($M) {
    $found = [ordered]@{}
    $add = {
        param([string]$Type, [string]$Id, $Policy)
        $key = "$Type/$Id"
        if (-not $found.Contains($key)) { $found[$key] = @{ type = $Type; id = $Id; policies = [Collections.Generic.List[object]]::new() } }
        if (-not $found[$key].policies.Contains($Policy)) { $found[$key].policies.Add($Policy) }
    }
    foreach ($p in $M.enabled) {
        $users = $p.conditions.users
        foreach ($id in Get-BarnList $users 'excludeUsers') { & $add $(if ($id -eq 'GuestsOrExternalUsers') { 'guests' } else { 'user' }) $(if ($id -eq 'GuestsOrExternalUsers') { 'all' } else { $id }) $p }
        foreach ($id in Get-BarnList $users 'excludeGroups') { & $add 'group' $id $p }
        foreach ($id in Get-BarnList $users 'excludeRoles') { & $add 'role' $id $p }
        if (Get-BarnProperty $users 'excludeGuestsOrExternalUsers') { & $add 'guests' 'all' $p }
        foreach ($id in Get-BarnList (Get-BarnProperty $p.conditions 'clientApplications') 'excludeServicePrincipals') { & $add 'workload' $id $p }
    }
    foreach ($x in $found.Values) {
        $strengths = @($x.policies | ForEach-Object { Get-BarnStrength $_ } | Select-Object -Unique)
        $hard = 'mfa' -in $strengths -or 'block' -in $strengths
        $base = if ($hard -or 'device' -in $strengths) { 'medium' } else { 'low' }
        $common = @{
            Area = 'CA'; Key = "$($x.type)/$($x.id)"; Names = @($x.policies | ForEach-Object { "$($_.displayName) ($($BarnStrengthText[(Get-BarnStrength $_)]))" }); Since = Get-BarnSince $M $x.id $x.policies
        }
        $contents = @($x.policies | ForEach-Object { "policy:$($_.id)" })
        $where = Format-BarnPolicies $x.policies
        $signs = @()

        if ($x.type -eq 'guests') {
            $types = @($x.policies | ForEach-Object { "$(Get-BarnProperty (Get-BarnProperty $_.conditions.users 'excludeGuestsOrExternalUsers') 'guestOrExternalUserTypes')" -split ',' } | Where-Object { $_ } | Select-Object -Unique)
            $cover = @($M.enabled | Where-Object {
                $u = $_.conditions.users
                (Get-BarnStrength $_) -eq 'mfa' -and $_ -notin $x.policies -and ((Get-BarnProperty $u 'includeGuestsOrExternalUsers') -or @(Get-BarnList $u 'includeUsers' | Where-Object { $_ -in 'All', 'GuestsOrExternalUsers' }))
            } | ForEach-Object { $_.displayName })
            if ($cover) { $signs += "Another policy asks guests for MFA: $(Format-BarnNames $cover 3). Check that it protects the same applications." }
            elseif ($hard) { $signs += 'No other policy asks guests for MFA.' }
            $count = @($M.users.Values | Where-Object { "$(Get-BarnProperty $_ 'userType')" -eq 'Guest' }).Count
            New-BarnItem @common -Risk $(if ($hard -and -not $cover) { 'high' } else { $base }) -Title "Guests are left out of $where" -Detail 'Accounts that another organisation manages, or nobody, skip these rules.' -Signs $signs `
                -Action 'Give guests a policy of their own that asks for MFA, or remove the exclusion.' -Contents ($contents + @($types | ForEach-Object { "type:$_" })) -Size $count -Unit 'guests'
            continue
        }
        if ($x.type -eq 'role') {
            $role = if ($M.roles.ContainsKey($x.id)) { $M.roles[$x.id].displayName } else { $x.id }
            $privileged = $M.privileged.ContainsKey($x.id)
            $holders = @(@(Get-BarnList $M.answers 'activeRoles') + @(Get-BarnList $M.answers 'eligibleRoles') | Where-Object { $_.roleDefinitionId -eq $x.id } | ForEach-Object { $_.principalId } | Select-Object -Unique)
            New-BarnItem @common -Risk $(if ($hard -and $privileged) { 'high' } else { $base }) -Title "Everybody with the role $role is left out of $where" -Detail 'Whoever receives the role skips these rules from that moment.' `
                -People ($holders | Where-Object { $M.users.ContainsKey($_) } | ForEach-Object { Get-BarnUserName $M $_ }) -Action 'Exclude the single accounts that need it, not the role.' -Contents $contents -Size $x.policies.Count -Unit 'policies'
            continue
        }
        if ($x.type -eq 'workload') {
            $gone = $M.hasApps -and -not $M.principals.ContainsKey($x.id)
            $name = if ($M.principals.ContainsKey($x.id)) { "The application $($M.principals[$x.id].displayName)" } elseif ($gone) { 'A deleted application' } else { "The application $($x.id)" }
            New-BarnItem @common -Risk $(if ($gone) { 'low' } else { $base }) -Title "$name is left out of $where" -Detail 'Its credentials work from anywhere these policies would refuse.' -Idle:$gone `
                -Action $(if ($gone) { 'Remove it from the policies.' } else { 'Check from where it signs in, and remove the exclusion if the policy would allow it.' }) -Contents $contents -Size $x.policies.Count -Unit 'policies'
            continue
        }

        # Users and groups
        $isGroup = $x.type -eq 'group'
        $unsure = $false
        $gone = $false
        $group = $null
        $ids = @($x.id)
        if ($isGroup) {
            $group = $M.groups[$x.id]
            $gone = -not $group -and $M.hasGroups -and -not $M.failed.ContainsKey("Group $($x.id)")
            $unsure = -not $gone -and -not $M.members.ContainsKey($x.id)
            $ids = @(if ($M.members.ContainsKey($x.id)) { $M.members[$x.id] })
            $contents += foreach ($id in $ids) { "member:$id" }
        } elseif (-not $M.users.ContainsKey($x.id)) { $gone = $M.hasUsers; $unsure = -not $gone }
        $all = @(foreach ($id in $ids) { if ($M.users.ContainsKey($id)) { $id } })
        $people = @(foreach ($id in $all) { if ($M.users[$id].accountEnabled -ne $false) { $id } })
        $name = if ($isGroup) { if ($group) { "The group $($group.displayName)$(if ($people) { " ($(Format-BarnCount $people.Count 'person' 'people'))" })" } elseif ($gone) { 'A deleted group' } else { "The group $($x.id)" } }
            elseif ($gone) { 'A deleted account' } else { Get-BarnUserName $M $x.id }
        $title = "$name is left out of $where"
        $common.Contents = $contents; $common.Size = if ($isGroup) { $ids.Count } else { 1 }; $common.Unit = 'members'; $common.Unsure = $unsure
        if ($isGroup -and -not $M.hasUsers) { $unsure = $true }

        if ($gone) {
            New-BarnItem @common -Risk 'low' -Title $title -Detail 'The policies still name something that no longer exists.' -Action 'Remove it from the policies.' -Idle
            continue
        }
        if (-not $unsure -and -not $people) {
            $why = if ($all) { "$(if ($isGroup) { 'All its members are' } else { 'The account is' }) disabled." } else { 'It has no people in it.' }
            New-BarnItem @common -Risk 'low' -Title $title -Detail "$why Whoever comes back, or is added, skips these rules." -Action $(if ($isGroup) { 'Remove the group from the policies, or delete it.' } else { 'Remove the account from the policies.' }) -Idle
            continue
        }
        $emergency = $people.Count -and $people.Count -le $M.emergency.Count -and -not @($people | Where-Object { -not $M.emergency.ContainsKey($_) })
        if ($emergency) {
            New-BarnItem @common -Risk 'low' -Title $title -People ($people | ForEach-Object { Get-BarnUserName $M $_ }) -Detail 'This looks like emergency access, which should be left out: it lets you in when a policy locks everybody out.' `
                -Action 'Keep it, register it, and make sure that every sign-in with it raises an alert.' -Expected
            continue
        }

        # Did anybody use it? Two policies can see the same sign-in: for each person, the policy that saw most of them counts.
        $idle = $false
        $single = 0
        $mfaIds = @($x.policies | Where-Object { (Get-BarnStrength $_) -eq 'mfa' } | ForEach-Object { $_.id })
        $read = @(foreach ($id in $people) { if ($M.use.ContainsKey($id)) { $id } })
        $used = @(foreach ($id in $read) {
            $seen = @(Get-BarnList $M.use[$id] 'policies' | Where-Object { $_.id -in $x.policies.id })
            if (-not $seen) { continue }
            $one = @($seen | Where-Object { $_.id -in $mfaIds } | ForEach-Object { [int]$_.single } | Sort-Object)
            @{ count = @($seen | ForEach-Object { [int]$_.count } | Sort-Object)[-1]; single = $(if ($one) { $one[-1] } else { 0 }); last = $seen | ForEach-Object { Format-BarnDate (ConvertTo-BarnDate $_.last) } | Sort-Object | Select-Object -Last 1 }
        })
        $use = 'Use unknown: the sign-ins could not be read.'
        if ($used) {
            $count = 0
            foreach ($one in $used) { $count += $one.count; $single += $one.single }
            $last = $used | ForEach-Object { $_.last } | Sort-Object | Select-Object -Last 1
            $use = "Used in $(Format-BarnCount $count 'sign-in' 'sign-ins')$(if ($isGroup) { " by $($used.Count) of $(Format-BarnCount $people.Count 'person' 'people')" }) in the last $($M.days) days, the last on $last."
        } elseif ($people -and $read.Count -eq $people.Count) {
            $use = "Nobody used it in the last $($M.days) days."
            $idle = $true
        } elseif ($M.hasActivity -and $people) {
            $latest = @(foreach ($id in $people) { if ($M.lastSignIn.ContainsKey($id)) { $M.lastSignIn[$id] } }) | Sort-Object
            $use = if ($latest) { "Use unknown. Last sign-in of $(if ($isGroup) { 'its members' } else { 'the account' }), for any reason: $(Format-BarnDate @($latest)[-1])." } else { 'Use unknown, but nobody in it ever signed in.' }
        }

        $admins = @(foreach ($id in $people) { if ($M.admins.ContainsKey($id) -and -not $M.emergency.ContainsKey($id)) { Get-BarnUserName $M $id } })
        if ($admins) { $signs += "$(if ($isGroup) { "It includes $(Format-BarnCount $admins.Count 'administrator' 'administrators'): $(Format-BarnNames $admins 4)." } else { 'It is an administrator.' })" }
        if ($hard -and $single) { $signs += "$(Format-BarnCount $single 'sign-in' 'sign-ins') needed one factor only." }
        if ($people.Count -ge $BarnMany) { $signs += "It covers $($people.Count) people." }
        if ($unsure) { $signs += 'Who is in it could not be read.' }
        if ($all.Count -gt $people.Count) { $signs += "$(Format-BarnCount ($all.Count - $people.Count) 'member is' 'members are') disabled." }
        if ($group) {
            $new = $M.growth[$x.id]
            if ($new) { $signs += "It is growing: $(Format-BarnCount $new.count 'member' 'members') added recently, the last on $(Format-BarnDate (ConvertTo-BarnDate $new.last.activityDateTime)) by $(Get-BarnActor $new.last)." }
            if (Get-BarnProperty $group 'onPremisesSyncEnabled') { $signs += 'The group comes from Active Directory: whoever can change it there decides who skips these rules.' }
            if (Get-BarnProperty $group 'membershipRule') { $signs += "A rule fills it: $($group.membershipRule). Whoever can edit those attributes decides who skips the policies." }
        }
        $risk = if ($hard -and ($admins -or $single -or $people.Count -ge $BarnMany)) { 'high' } else { $base }
        New-BarnItem @common -Risk $risk -Title $title -People $(if ($isGroup) { foreach ($id in $people) { $M.users[$id].displayName } }) -Use $use -Signs $signs -Idle:$idle `
            -Detail $(if ('mfa' -in $strengths) { 'A stolen password may be enough where these policies ask for more.' } elseif ('block' -in $strengths) { 'What these policies refuse to everybody else is allowed here.' } else { 'These rules do not apply here.' }) `
            -Action $(if ($idle) { 'Ask its owner, then remove it from the policies.' } elseif ($isGroup) { 'Remove who no longer needs it, and set an access review on the group.' } else { 'Find out why, fix the cause, and remove the exclusion.' })
    }
}

# How many addresses a range covers, and whether that is more than a company normally owns
function Get-BarnRange($Location) {
    $total = [double]0
    $wide = $false
    foreach ($r in Get-BarnList $Location 'ipRanges') {
        $cidr = "$(Get-BarnProperty $r 'cidrAddress')"
        $bits = 0
        if (-not [int]::TryParse(($cidr -split '/')[-1], [ref]$bits)) { continue }
        if ($cidr -like '*:*') { if ($bits -lt 32) { $wide = $true } }
        else { $total += [Math]::Pow(2, 32 - $bits); if ($bits -le 16) { $wide = $true } }
    }
    @{ addresses = $total; wide = $wide -or $total -ge 65536 }
}

# Applications, places and devices where a policy does not apply. A policy that blocks "everything except" is not
# a rule with exceptions: the list after "except" is the rule itself. Those are left alone.
function Get-BarnCondition($M) {
    $apps = [ordered]@{}
    $places = [ordered]@{}
    $locations = @(Get-BarnList $M.answers 'namedLocations')
    $trusted = @($locations | Where-Object { Get-BarnProperty $_ 'isTrusted' })
    $hasPlaces = [bool]$M.answers.PSObject.Properties['namedLocations']
    $put = { param($Table, $Id, $Policy) if (-not $Table.Contains("$Id")) { $Table["$Id"] = [Collections.Generic.List[object]]::new() }; if (-not $Table["$Id"].Contains($Policy)) { $Table["$Id"].Add($Policy) } }
    foreach ($p in $M.enabled) {
        $strength = Get-BarnStrength $p
        if ($strength -in 'block', 'session') { continue }
        $c = $p.conditions
        $label = "$($p.displayName) ($($BarnStrengthText[$strength]))"
        $since = Get-BarnSince $M 'no-identifier' @($p)
        foreach ($id in Get-BarnList (Get-BarnProperty $c 'applications') 'excludeApplications') { & $put $apps $id $p }
        foreach ($id in Get-BarnList (Get-BarnProperty $c 'locations') 'excludeLocations') {
            if ($id -eq 'AllTrusted' -and $trusted) { foreach ($t in $trusted) { & $put $places $t.id $p } } else { & $put $places $id $p }
        }
        $platforms = @(Get-BarnList (Get-BarnProperty $c 'platforms') 'excludePlatforms')
        if ($platforms) {
            New-BarnItem -Area CA -Key "platforms/$($p.id)" -Risk medium -Title "Devices that say they run $($platforms -join ', ') skip the policy $($p.displayName)" -Names $label -Since $since -Contents $platforms -Size $platforms.Count -Unit 'platforms' `
                -Detail 'The platform comes from what the browser says about itself, and anybody can change that.' -Action 'Remove the exclusion, or cover these platforms with a policy of their own.'
        }
        $filter = Get-BarnProperty (Get-BarnProperty $c 'devices') 'deviceFilter'
        if ("$(Get-BarnProperty $filter 'mode')" -eq 'exclude') {
            $managed = $filter.rule -match 'isCompliant\s+-eq\s+True|trustType\s+-eq\s+"(ServerAD|AzureAD)"'
            New-BarnItem -Area CA -Key "devices/$($p.id)" -Risk $(if ($managed) { 'low' } else { 'medium' }) -Title "Some devices skip the policy $($p.displayName)" -Names $label -Since $since -Contents $filter.rule -Size 1 -Unit 'rules' `
                -Detail "Rule: $($filter.rule)" -Action 'Check that only devices you manage match this rule.'
        }
    }
    foreach ($id in $apps.Keys) {
        $gone = $id -match $BarnGuid -and $M.hasApps -and -not $M.apps.ContainsKey($id)
        $name = if ($M.apps.ContainsKey($id)) { $M.apps[$id].displayName } else { $id }
        $admin = $id -in 'MicrosoftAdminPortals', '797f4846-ba00-4fd7-ba43-dac1f8f63013'      # the second one is Azure management
        New-BarnItem -Area CA -Key "app/$id" -Risk $(if ($gone) { 'low' } elseif ($admin) { 'high' } else { 'medium' }) -Title "The application $name is left out of $(Format-BarnPolicies $apps[$id])" `
            -Names ($apps[$id] | ForEach-Object { "$($_.displayName) ($($BarnStrengthText[(Get-BarnStrength $_)]))" }) -Since (Get-BarnSince $M $id $apps[$id]) -Idle:$gone -Contents ($apps[$id] | ForEach-Object { "policy:$($_.id)" }) -Size $apps[$id].Count -Unit 'policies' `
            -Detail $(if ($gone) { 'This application is not in the tenant.' } else { 'Everybody opens it without the protection of these policies.' }) -Action $(if ($gone) { 'Remove it from the policies.' } else { 'Protect it with a policy of its own, or remove the exclusion.' })
    }
    foreach ($id in $places.Keys) {
        if ($id -eq '3d46dbda-8382-466a-856d-eb00cbc6b910') { continue }           # compliant network of Global Secure Access
        $place = $locations | Where-Object { $_.id -eq $id } | Select-Object -First 1
        $policies = $places[$id]
        $contents = @($policies | ForEach-Object { "policy:$($_.id)" })
        $common = @{ Area = 'CA'; Key = "location/$id"; Names = @($policies | ForEach-Object { "$($_.displayName) ($($BarnStrengthText[(Get-BarnStrength $_)]))" }); Since = Get-BarnSince $M $id $policies }
        $many = Format-BarnPolicies $policies
        if (-not $place) {
            $title = if ($id -eq 'AllTrusted') { "Trusted locations skip $many$(if ($hasPlaces) { ', but no trusted location exists' })" } elseif ($hasPlaces) { "A deleted location skips $many" } else { "The location $id skips $many" }
            New-BarnItem @common -Risk $(if ($hasPlaces) { 'low' } else { 'medium' }) -Title $title -Detail $(if ($id -eq 'AllTrusted') { 'The next location that somebody marks as trusted skips these policies at once. The trusted IPs of the old MFA settings count too, and Microsoft Graph does not show them.' } else { 'The policies still name it.' }) `
                -Action 'Remove the exclusion from the policies.' -Contents $contents -Size $policies.Count -Unit 'policies' -Idle:($hasPlaces -and $id -ne 'AllTrusted') -Unsure:(-not $hasPlaces)
            continue
        }
        $countries = @(Get-BarnList $place 'countriesAndRegions')
        if ($countries) {
            New-BarnItem @common -Risk high -Title "Whoever connects from $($place.displayName) skips $many" -Detail "Countries: $($countries -join ', '). An attacker needs only an address in one of them." `
                -Action 'Do not use a country as proof of identity: remove the exclusion.' -Contents ($contents + $countries) -Size $countries.Count -Unit 'countries'
            continue
        }
        $range = Get-BarnRange $place
        $list = @(Get-BarnList $place 'ipRanges' | ForEach-Object { "$(Get-BarnProperty $_ 'cidrAddress')" })
        New-BarnItem @common -Risk $(if ($range.wide) { 'high' } else { 'medium' }) -Title "The network $($place.displayName) skips $many" -Detail "Ranges: $(Format-BarnNames $list 6). Whoever is on this network, a visitor or an infected computer too, needs less to sign in." `
            -Signs $(if ($range.wide) { "It is very wide: $($range.addresses.ToString('N0', [cultureinfo]::InvariantCulture)) IPv4 addresses. Few companies own that many." }) `
            -Action 'Check that every range is still yours, then ask for MFA inside the network too.' -Contents ($contents + $list) -Size $list.Count -Unit 'ranges'
    }
}

# Policies that were written and never switched on, or switched off and forgotten
function Get-BarnSleeping($M) {
    foreach ($p in $M.policies) {
        if ($p.state -eq 'enabled') { continue }
        $date = ConvertTo-BarnDate (Get-BarnProperty $p 'modifiedDateTime')
        if (-not $date) { $date = ConvertTo-BarnDate (Get-BarnProperty $p 'createdDateTime') }
        $age = if ($date) { [int][Math]::Floor(($M.now - $date).TotalDays) }
        $report = $p.state -eq 'enabledForReportingButNotEnforced'
        $strength = Get-BarnStrength $p
        New-BarnItem -Area CA -Key "policy/$($p.id)" -Risk $(if ($report -and $strength -ne 'session') { 'medium' } else { 'low' }) -Title "The policy $($p.displayName) $(if ($report) { 'only reports and protects nobody' } else { 'is switched off' })" `
            -Detail "It would $(@{ block = 'block access'; mfa = 'ask for MFA'; device = 'ask for a managed device'; session = 'limit the session' }[$strength])." -Since $(if ($date) { "Unchanged for $(Format-BarnCount $age 'day' 'days'), since $(Format-BarnDate $date)." }) `
            -Action $(if ($report) { 'Read what it would have done in the sign-in log, then switch it on or delete it.' } else { 'Switch it on, or delete it.' }) -Contents $p.state -Size 1 -Unit 'policies' -Quiet:($null -ne $age -and $age -lt $BarnStale)
    }
}

# Roles that are always active, instead of being asked for when needed
function Get-BarnRole($M) {
    $pim = [bool]$M.answers.PSObject.Properties['activeRoles']
    $list = if ($pim) { @(Get-BarnList $M.answers 'activeRoles' | Where-Object { $_.assignmentType -eq 'Assigned' -and -not (Get-BarnProperty $_ 'endDateTime') }) } else { @(Get-BarnList $M.answers 'roleAssignments') }
    $groups = @($list | Where-Object { $M.members.ContainsKey($_.principalId) })
    $list = @($list | Where-Object {                                               # who has a role through a group appears under the group
        $r = $_
        "$(Get-BarnProperty $r 'memberType')" -in '', 'Direct' -or -not @($groups | Where-Object { $_.roleDefinitionId -eq $r.roleDefinitionId -and $r.principalId -in $M.members[$_.principalId] })
    })
    foreach ($set in $list | Where-Object { $_.roleDefinitionId -ne $BarnSyncRole } | Group-Object principalId) {
        $id = $set.Name
        $name = { param($R) "$(if ($M.roles.ContainsKey($R.roleDefinitionId)) { $M.roles[$R.roleDefinitionId].displayName } else { $R.roleDefinitionId })$(if ("$($R.directoryScopeId)" -ne '/') { ' (limited scope)' })" }
        $privileged = @($set.Group | Where-Object { $M.privileged.ContainsKey($_.roleDefinitionId) })
        $user = $M.users[$id]
        $principal = Get-BarnProperty $set.Group[0] 'principal'
        $dates = @($set.Group | ForEach-Object { ConvertTo-BarnDate (Get-BarnProperty $_ 'startDateTime') } | Sort-Object)
        $roles = @($set.Group | Sort-Object { -not $M.privileged.ContainsKey($_.roleDefinitionId) } | ForEach-Object { & $name $_ } | Select-Object -Unique)
        $common = @{ Area = 'ROLE'; Key = $id; Names = $roles; Contents = @($set.Group | ForEach-Object { "$($_.roleDefinitionId)@$($_.directoryScopeId)" }); Size = $roles.Count; Unit = 'roles'
            Since = $(if ($dates) { "Given on $(Format-BarnDate $dates[0])$(if ($dates.Count -gt 1 -and $dates[-1].Date -ne $dates[0].Date) { " and later, the last on $(Format-BarnDate $dates[-1])" })." }) }
        $count = if ($roles.Count -eq 1) { "the role $($roles[0])" } else { "$($roles.Count) admin roles" }
        if (-not $user) {
            $sp = $M.principals[$id]
            if ($sp -and "$(Get-BarnProperty $sp 'appOwnerOrganizationId')" -eq $BarnMicrosoft) { continue }        # Microsoft gives roles to its own services
            $label = if ($sp) { "The application $($sp.displayName)" } elseif ($M.groups.ContainsKey($id)) { "The group $($M.groups[$id].displayName)" } elseif (Get-BarnProperty $principal 'displayName') { "$($principal.displayName)" } else { "The object $id" }
            if (-not $pim -or -not $privileged) { continue }
            New-BarnItem @common -Risk $(if ($sp) { 'medium' } else { 'high' }) -Title "$label always holds $count" -People $(if ($M.members.ContainsKey($id)) { $M.members[$id] | ForEach-Object { Get-BarnUserName $M $_ } }) `
                -Detail $(if ($sp) { 'An application cannot activate a role when it needs it: whoever has its secret has the role.' } else { 'Its members are administrators all day long.' }) -Action $(if ($sp) { 'Check whether single permissions on Microsoft Graph are enough.' } else { 'Make the group eligible in PIM.' })
            continue
        }
        $guest = "$(Get-BarnProperty $user 'userType')" -eq 'Guest'
        $disabled = $user.accountEnabled -eq $false
        if (-not $pim -and -not $guest -and -not $disabled) { continue }           # without PIM, a permanent role is the only kind there is
        $signs = @()
        $last = $M.lastSignIn[$id]
        if ($guest) { $signs += 'It is a guest: another organisation decides who can use this account.' }
        if ($disabled) { $signs += 'The account is disabled, but the role is waiting for it.' }
        elseif ($M.hasActivity -and -not $last) { $signs += 'It never signed in.' }
        elseif ($last -and ($M.now - $last).TotalDays -gt $BarnStale) { $signs += "It has not signed in since $(Format-BarnDate $last)." }
        if ($M.emergency.ContainsKey($id)) {
            New-BarnItem @common -Risk low -Title "$($user.displayName) always holds $count" -Detail 'This looks like an emergency account. Its role should be always active, so that nobody has to approve it in a crisis.' -Action 'Keep it, and register it.' -Expected
            continue
        }
        New-BarnItem @common -Risk $(if ($disabled) { 'low' } elseif ($guest -or $privileged) { 'high' } else { 'low' }) -Title "$($user.displayName) always holds $count" -Signs $signs -Idle:($disabled -or ($M.hasActivity -and (-not $last -or ($M.now - $last).TotalDays -gt $BarnStale))) `
            -Detail $(if ($pim) { 'The role is active day and night, without activation, approval or end date.' } else { 'The role has no end date.' }) -Action $(if ($disabled) { 'Remove the role.' } elseif ($pim) { 'Make it eligible in PIM, or give it an end date.' } else { 'Remove the role, or give it to an account of your own organisation.' })
    }
}

# Privileged roles that are too easy to activate
function Get-BarnActivation($M) {
    $weak = @{ mfa = @(); long = @() }
    foreach ($p in Get-BarnList $M.answers 'rolePolicies') {
        if (-not $M.privileged.ContainsKey($p.roleDefinitionId)) { continue }
        $rules = @{}
        foreach ($r in Get-BarnList $p.policy 'rules') { $rules[$r.id] = $r }
        if (-not $rules.ContainsKey('Enablement_EndUser_Assignment')) { continue }
        $name = if ($M.roles.ContainsKey($p.roleDefinitionId)) { $M.roles[$p.roleDefinitionId].displayName } else { $p.roleDefinitionId }
        $context = $rules['AuthenticationContext_EndUser_Assignment']
        if ('MultiFactorAuthentication' -notin @(Get-BarnList $rules['Enablement_EndUser_Assignment'] 'enabledRules') -and -not (Get-BarnProperty $context 'isEnabled')) { $weak.mfa += @{ id = $p.roleDefinitionId; name = $name } }
        $longest = "$(Get-BarnProperty $rules['Expiration_EndUser_Assignment'] 'maximumDuration')"
        if ($longest) { $time = [Xml.XmlConvert]::ToTimeSpan($longest); if ($time.TotalHours -gt 8) { $weak.long += @{ id = $p.roleDefinitionId; name = "$name ($([int]$time.TotalHours) hours)"; hours = $time.TotalHours } } }
    }
    if ($weak.mfa) {
        New-BarnItem -Area PIM -Key 'mfa' -Risk high -Title "$(Format-BarnCount $weak.mfa.Count 'privileged role' 'privileged roles') can be activated without MFA" -Names ($weak.mfa | ForEach-Object { $_.name } | Sort-Object) -Contents ($weak.mfa | ForEach-Object { $_.id }) -Size $weak.mfa.Count -Unit 'roles' `
            -Detail 'Whoever takes over the session of an eligible administrator can activate the role too.' -Action 'In PIM, ask for MFA or for an authentication context on activation.'
    }
    if ($weak.long) {
        New-BarnItem -Area PIM -Key 'duration' -Risk medium -Title "$(Format-BarnCount $weak.long.Count 'privileged role stays' 'privileged roles stay') active for more than 8 hours" -Names ($weak.long | ForEach-Object { $_.name } | Sort-Object) -Contents ($weak.long | ForEach-Object { "$($_.id)=$($_.hours)" }) -Size $weak.long.Count -Unit 'roles' `
            -Detail 'One activation lasts longer than a working day.' -Action 'In PIM, lower the maximum duration of the activation.'
    }
}

function Get-BarnMethod($M) {
    foreach ($policy in Get-BarnList $M.answers 'authenticationMethods') {
        foreach ($c in Get-BarnList $policy 'authenticationMethodConfigurations') {
            if ($c.state -ne 'enabled' -or "$($c.id)" -notin 'Sms', 'Voice') { continue }
            $targets = @(Get-BarnList $c 'includeTargets')
            $all = @($targets | Where-Object { $_.id -eq 'all_users' })
            $who = if ($all) { 'all users' } else { Format-BarnCount $targets.Count 'group' 'groups' }
            New-BarnItem -Area AUTH -Key "weak/$($c.id)" -Risk medium -Title "$(@{ Sms = 'Text messages'; Voice = 'Phone calls' }["$($c.id)"]) are still accepted for MFA, for $who" -Contents ($targets | ForEach-Object { $_.id }) -Size $targets.Count -Unit 'targets' `
                -Detail 'They can be intercepted or talked out of people. Microsoft stops delivering them on 2027-02-01; after that they need a telephone provider of your own.' -Action 'Move these people to passkeys, then disable the method.'
        }
        foreach ($set in Get-BarnMethodTarget $policy | Group-Object { "$($_.method)/$($_.id)" }) {
            $t = $set.Group[0]
            if ($t.id -eq [guid]::Empty.ToString()) { continue }
            $isUser = $t.type -eq 'user'
            $gone = if ($isUser) { $M.hasUsers -and -not $M.users.ContainsKey($t.id) } else { $M.hasGroups -and -not $M.groups.ContainsKey($t.id) -and -not $M.failed.ContainsKey("Group $($t.id)") }
            $name = if ($gone) { 'Something that was deleted' } elseif ($isUser) { Get-BarnUserName $M $t.id } elseif ($M.groups.ContainsKey($t.id)) { "The group $($M.groups[$t.id].displayName)" } else { "The group $($t.id)" }
            $members = @(if (-not $isUser -and $M.members.ContainsKey($t.id)) { $M.members[$t.id] | Where-Object { $M.users.ContainsKey($_) } })
            New-BarnItem -Area AUTH -Key $set.Name -Risk $(if ($gone -or $t.method -eq 'campaign') { 'low' } else { 'medium' }) -Title "$name is left out of $($t.name)" -People ($members | ForEach-Object { Get-BarnUserName $M $_ }) -Idle:$gone `
                -Detail 'These people stay on weaker methods.' -Action $(if ($gone) { 'Remove it from the settings.' } else { 'Ask why, and remove the exclusion.' }) -Contents $members -Size $(if ($isUser) { 1 } else { $members.Count }) -Unsure:(-not $gone -and -not $isUser -and -not $M.members.ContainsKey($t.id))
        }
    }
}

# Organisations whose word we take
function Get-BarnPartner($M) {
    foreach ($p in Get-BarnList $M.answers 'partners') {
        $trust = Get-BarnProperty $p 'inboundTrust'
        $what = @(
            if (Get-BarnProperty $trust 'isMfaAccepted') { 'its MFA' }
            if (Get-BarnProperty $trust 'isCompliantDeviceAccepted') { 'its compliant devices' }
            if (Get-BarnProperty $trust 'isHybridAzureADJoinedDeviceAccepted') { 'its joined devices' }
            if (Get-BarnProperty (Get-BarnProperty $p 'automaticUserConsentSettings') 'inboundAllowed') { 'no consent prompt' }
        )
        if (-not $what) { continue }
        New-BarnItem -Area TRUST -Key $p.tenantId -Risk medium -Title "The organisation $($p.tenantId) is trusted more than the others" -Names $what -Contents $what -Size $what.Count -Unit 'settings' `
            -Detail 'Its guests satisfy your policies with checks made over there.' -Action 'Check that the collaboration is still active, and remove the setting if it is not.'
    }
}

function Get-BarnAccount($M) {
    $enabled = @(foreach ($u in $M.users.Values) { if ($u.accountEnabled -ne $false) { $u } })
    $make = {
        param($Key, $Risk, $People, $Title, $Detail, $Action, [bool]$Idle)
        if (-not $People) { return }
        $admins = @($People | Where-Object { $M.admins.ContainsKey($_.id) } | ForEach-Object { $_.displayName })
        New-BarnItem -Area ACCT -Key $Key -Risk $(if ($admins) { @{ low = 'medium'; medium = 'high' }[$Risk] } else { $Risk }) -Title $Title -People ($People | ForEach-Object { $_.displayName } | Sort-Object) -Detail $Detail -Action $Action `
            -Signs $(if ($admins) { "Administrators among them: $(Format-BarnNames $admins 4)." }) -Contents ($People | ForEach-Object { $_.id }) -Size $People.Count -Unit 'accounts' -Idle:$Idle
    }
    $special = @(foreach ($u in $enabled) { if (Get-BarnProperty $u 'passwordPolicies') { $u } })
    $weak = @($special | Where-Object { $_.passwordPolicies -match 'DisableStrongPassword' })
    & $make 'weak-password' 'medium' $weak "$(Format-BarnCount $weak.Count 'account' 'accounts') may use a weak password" 'The rule on strong passwords is switched off for them.' 'Set passwordPolicies to None, then have the password changed.' $false

    # An exception only where the passwords of the others do expire. Accounts from Active Directory follow the rules there.
    $expiring = @(Get-BarnList $M.answers 'domains' | Where-Object { "$(Get-BarnProperty $_ 'authenticationType')" -ne 'Federated' -and (Get-BarnProperty $_ 'passwordValidityPeriodInDays') -ne [int]::MaxValue } | ForEach-Object { $_.id })
    $never = @($special | Where-Object { $_.passwordPolicies -match 'DisablePasswordExpiration' -and -not (Get-BarnProperty $_ 'onPremisesSyncEnabled') -and "$($_.userPrincipalName)".Split('@')[-1] -in $expiring })
    & $make 'never-expires' 'low' $never "$(Format-BarnCount $never.Count 'account has a password that never expires' 'accounts have a password that never expires')" 'The passwords of the others expire.' 'If they are service accounts, give the programs a managed identity or an app registration. Otherwise remove the setting.' $false

    if ($M.hasActivity) {
        $unused = @(foreach ($u in $enabled) {
            if ($M.lastSignIn.ContainsKey($u.id)) { continue }
            $created = ConvertTo-BarnDate (Get-BarnProperty $u 'createdDateTime')
            if ($created -and ($M.now - $created).TotalDays -ge $BarnStale) { $u }
        })
        & $make 'never-used' 'low' $unused "$(Format-BarnCount $unused.Count 'account was' 'accounts were') never used" "They are at least $BarnStale days old, enabled, and nobody ever signed in. Their first password may still be in an email." 'Disable them, and delete them if nobody complains.' $true
    }
}

function Get-BarnApplication($M) {
    # Consent for everybody. The applications that Microsoft adds to every tenant come with their own, and are left out.
    foreach ($set in Get-BarnList $M.answers 'permissionGrants' | Where-Object { $_.consentType -eq 'AllPrincipals' } | Group-Object clientId) {
        $sp = $M.principals[$set.Name]
        if ($sp -and "$(Get-BarnProperty $sp 'appOwnerOrganizationId')" -eq $BarnMicrosoft) { continue }
        $scopes = @($set.Group | ForEach-Object { "$($_.scope)" -split '\s+' } | Where-Object { $_ -in $BarnTakeover -or $_ -match $BarnDataPattern } | Sort-Object -Unique)
        if (-not $scopes) { continue }
        New-BarnItem -Area CONSENT -Key $set.Name -Risk medium -Title "$(if ($sp) { $sp.displayName } else { "The application $($set.Name)" }) may act for every user" -Names $scopes -Contents $scopes -Size $scopes.Count -Unit 'permissions' `
            -Detail 'An administrator gave consent for everybody. The application can do this in the name of whoever signs in to it, administrators included.' -Action 'Remove the permissions it no longer needs, and allow only the people who use it.'
    }
    # Permissions that work without any user
    $names = @{}
    foreach ($r in @(Get-BarnList $M.answers 'graphPermissions') + @(Get-BarnList $M.answers 'servicePrincipals' | Where-Object { $_.appId -eq $BarnGraphApp }) | ForEach-Object { Get-BarnList $_ 'appRoles' }) { $names["$($r.id)"] = "$($r.value)" }
    foreach ($set in Get-BarnList $M.answers 'appAssignments' | Where-Object { $names.ContainsKey("$($_.appRoleId)") } | Group-Object principalId) {
        $sp = $M.principals[$set.Name]
        if ($sp -and "$(Get-BarnProperty $sp 'appOwnerOrganizationId')" -eq $BarnMicrosoft) { continue }
        $all = @($set.Group | ForEach-Object { $names["$($_.appRoleId)"] } | Sort-Object -Unique)
        $takeover = @($all | Where-Object { $_ -in $BarnTakeover })
        $heavy = @($takeover) + @($all | Where-Object { $_ -match $BarnDataPattern })
        if (-not $heavy) { continue }
        $dates = @($set.Group | ForEach-Object { ConvertTo-BarnDate (Get-BarnProperty $_ 'createdDateTime') } | Sort-Object)
        New-BarnItem -Area APP -Key $set.Name -Risk $(if ($takeover) { 'high' } else { 'medium' }) -Title "$(if ($sp) { $sp.displayName } else { "The application $($set.Name)" }) can act on the whole tenant, without a user" -Names $heavy -Contents $heavy -Size $heavy.Count -Unit 'permissions' -Since $(if ($dates) { "Given on $(Format-BarnDate $dates[0])." }) `
            -Detail $(if ($takeover) { 'With these permissions, whoever has its secret can take over the tenant.' } else { 'Whoever has its secret can read the data of everybody.' }) `
            -Action $(if ($takeover) { 'Replace them with the narrowest permission that works, and use a managed identity or a certificate.' } else { 'Limit it to the mailboxes or sites it needs.' })
    }
    foreach ($app in Get-BarnList $M.answers 'applications') {
        $long = @(Get-BarnList $app 'passwordCredentials' | ForEach-Object {
            $from = ConvertTo-BarnDate (Get-BarnProperty $_ 'startDateTime'); $to = ConvertTo-BarnDate (Get-BarnProperty $_ 'endDateTime')
            if ($from -and $to -and $to -gt $M.now -and ($to - $from).TotalDays -gt 732) { @{ id = "$($_.keyId)"; years = [Math]::Round(($to - $from).TotalDays / 365.25); to = $to } }
        })
        if (-not $long) { continue }
        $years = ($long | ForEach-Object { $_.years } | Measure-Object -Maximum).Maximum
        New-BarnItem -Area SECRET -Key $app.id -Risk medium -Title "$($app.displayName) has a secret made to last $years years" -Names ($long | ForEach-Object { "until $(Format-BarnDate $_.to)" }) -Contents ($long | ForEach-Object { $_.id }) -Size $long.Count -Unit 'secrets' `
            -Detail 'Longer than two years, the most that the admin center offers. Copies of it stay valid all that time.' -Action 'Replace it with a managed identity, a certificate or a shorter secret.'
    }
}

# --------------------------------------------------------------------------
# 3. The register: what somebody answers for
# --------------------------------------------------------------------------

$BarnColumns = 'id', 'exception', 'reason', 'owner', 'expires', 'approved'

function Read-BarnRegister([string]$Path) {
    $first = [IO.File]::ReadAllLines($Path) | Select-Object -First 1
    $separator = if ("$first".Split(';').Count -gt "$first".Split(',').Count) { ';' } else { ',' }     # Excel uses ; in many languages
    $rows = @(Import-Csv -LiteralPath $Path -Delimiter $separator -Encoding UTF8)
    $header = @("$first".TrimStart([char]0xFEFF).Split($separator) | ForEach-Object { $_.Trim().Trim('"') })
    foreach ($column in 'id', 'reason', 'owner', 'expires') { if ($column -notin $header) { throw "The register has no column '$column'. It needs: $($BarnColumns -join ', ')." } }
    $seen = @{}
    $number = 1
    foreach ($row in $rows) {
        $number++
        foreach ($column in $BarnColumns) { if (-not $row.PSObject.Properties[$column]) { $row | Add-Member $column '' } }
        $id = "$($row.id)".Trim().ToUpperInvariant()
        if ($id -and $seen.ContainsKey($id)) { throw "Row $number of the register repeats $id." }
        $seen[$id] = $true
        $text = "$($row.expires)".Trim()
        $date = [datetime]::MinValue
        # Excel rewrites dates the way this computer shows them
        if ($text -and -not [datetime]::TryParseExact($text, [string[]]@('yyyy-MM-dd', 'yyyy-MM-ddTHH:mm:ssZ'), [cultureinfo]::InvariantCulture, 'AssumeUniversal, AdjustToUniversal', [ref]$date) -and
            -not [datetime]::TryParseExact($text, [string[]]@([cultureinfo]::CurrentCulture.DateTimeFormat.ShortDatePattern), [cultureinfo]::CurrentCulture, 'AssumeUniversal, AdjustToUniversal', [ref]$date)) {
            throw "Row $number of the register: '$text' is not a date. Write it as 2027-03-31."
        }
        [pscustomobject]@{ id = $id; row = $row; expires = $(if ($text) { $date }); separator = $separator }
    }
}

# Which answers prove that an exception is gone. Without them, a missing exception is only a missing answer.
$BarnProof = @{ CA = @('conditionalAccess', 'namedLocations'); ROLE = @('activeRoles'); PIM = @('rolePolicies', 'roleDefinitions'); AUTH = @('authenticationMethods'); TRUST = @('partners'); ACCT = @('users', 'domains'); CONSENT = @('permissionGrants', 'servicePrincipals'); APP = @('appAssignments', 'graphPermissions', 'servicePrincipals'); SECRET = @('applications') }

function Set-BarnStatus($Items, $Entries, $M, [datetime]$Now) {
    $byId = @{}
    foreach ($e in $Entries) { if ($e.id) { $byId[$e.id] = $e } }
    foreach ($i in $Items) {
        $e = $byId[$i.id]
        if (-not $e) { $i.statusText = 'Not in the register.'; continue }
        $i.reason = "$($e.row.reason)".Trim(); $i.owner = "$($e.row.owner)".Trim(); $i.expires = "$(Format-BarnDate $e.expires)"
        $missing = @(if (-not $i.reason) { 'a reason' }; if (-not $i.owner) { 'an owner' }; if (-not $e.expires) { 'an expiry date' })
        $approved = "$($e.row.approved)".Trim()
        $owner = @(if ($i.owner -and $M.upn.ContainsKey($i.owner)) { $M.upn[$i.owner] })
        $domains = @(Get-BarnList $M.answers 'domains' | ForEach-Object { $_.id })
        if ($missing) { $i.status = 'incomplete'; $i.statusText = "In the register, but without $($missing -join ' and ')." }
        elseif ($e.expires.Date -lt $Now.Date) { $i.status = 'expired'; $i.statusText = "Expired on $($i.expires)." }
        elseif ($approved -and $i.mark -and $approved -ne $i.mark) {
            $old = ($approved -split '-')[0]
            $i.status = 'changed'
            $i.statusText = if ($old -ne "$($i.size)" -and $old -match '^\d+$') { "Changed since it was approved: $old $($i.unit) then, $($i.size) now." } else { 'Changed since it was approved: the number is the same, the content is not.' }
        }
        elseif ($i.owner -like '*@*' -and $M.hasUsers -and (($owner -and $owner[0].accountEnabled -eq $false) -or (-not $owner -and $i.owner.Split('@')[-1] -in $domains))) { $i.status = 'ownerless'; $i.statusText = "Its owner, $($i.owner), $(if ($owner) { 'is disabled' } else { 'no longer exists' })." }
        else { $i.status = 'covered'; $i.statusText = "Approved until $($i.expires)." }
    }
}

function Get-BarnGone($Items, $Entries, $M) {
    $present = @{}
    foreach ($i in $Items) { $present[$i.id] = $true }
    foreach ($e in $Entries) {
        if (-not $e.id -or $present.ContainsKey($e.id)) { continue }
        $area = ($e.id -split '-')[0]
        $proof = $BarnProof[$area]
        $known = $proof -and -not @($proof | Where-Object { -not $M.answers.PSObject.Properties[$_] }) -and ($area -ne 'ACCT' -or $M.hasActivity)
        [pscustomobject]@{ id = $e.id; exception = "$($e.row.exception)"; owner = "$($e.row.owner)"; gone = [bool]$known; text = $(if ($known) { 'no longer in the tenant: delete the row' } elseif ($proof) { 'could not be checked: part of the tenant was not read' } else { 'not an identifier of Barnacle' }) }
    }
}

# Add what is missing and leave the rest alone. The previous file is kept as .bak.
function Write-BarnRegister([string]$Path, $Items, $Entries) {
    $columns = [Collections.Generic.List[string]]@($BarnColumns)
    foreach ($e in $Entries) { foreach ($p in $e.row.PSObject.Properties) { if (-not $columns.Contains($p.Name)) { $columns.Add($p.Name) } } }
    $byId = @{}
    foreach ($i in $Items) { $byId[$i.id] = $i }
    $known = @{}
    $rows = [Collections.Generic.List[object]]::new()
    foreach ($e in $Entries) {
        $known[$e.id] = $true
        if (-not "$($e.row.approved)".Trim() -and $byId.ContainsKey($e.id)) { $e.row.approved = "$($byId[$e.id].mark)" }
        $rows.Add($e.row)
    }
    $added = 0
    foreach ($i in $Items) {
        if ($known.ContainsKey($i.id) -or $i.quiet) { continue }
        $added++
        $rows.Add([pscustomobject]@{ id = $i.id; exception = ($i.title -replace '^(?=[=+@-])', "'"); reason = ''; owner = ''; expires = ''; approved = "$($i.mark)" })
    }
    $separator = if (@($Entries)) { @($Entries)[0].separator } else { ',' }
    $lines = [string[]]@($rows | Select-Object $columns | ConvertTo-Csv -NoTypeInformation -Delimiter $separator)
    if (-not $lines) { $lines = [string[]]@(($columns | ForEach-Object { "`"$_`"" }) -join $separator) }
    $new = "$Path.new"
    [IO.File]::WriteAllLines($new, $lines, [Text.UTF8Encoding]::new($true))        # with a mark, so that Excel reads accents
    if (Test-Path -LiteralPath $Path) { [IO.File]::Copy($Path, "$Path.bak", $true); [IO.File]::Copy($new, $Path, $true); [IO.File]::Delete($new) } else { [IO.File]::Move($new, $Path) }
    $added
}

function ConvertTo-BarnGroundhog($Items) {
    $rows = @($Items | Where-Object { $_.expires } | ForEach-Object { [pscustomobject]@{ Type = 'date'; Name = "Exception $($_.id): $($_.title)"; Date = $_.expires; Owner = $_.owner; NoticeDays = 30 } })
    if ($rows) { ($rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n" } else { '"Type","Name","Date","Owner","NoticeDays"' }
}

# --------------------------------------------------------------------------
# 4. The report
# --------------------------------------------------------------------------

# What Microsoft Graph does not tell. Always shown: the absence of exceptions is not proof.
$BarnBlind = [ordered]@{
    'Trusted IPs and app passwords of the old per-user MFA' = 'Entra admin center, Users, Per-user MFA, service settings'
    'Mailboxes that still accept a password (SMTP AUTH)' = 'Exchange Online PowerShell: Get-CASMailbox'
    'Exclusions of the antivirus' = 'Defender portal, Intune, or the console of your product'
    'Firewall rules called temporary, test or any' = 'the firewall itself; for FortiGate, see Termite'
    'Exceptions in Active Directory: password policies, delegation, local administrators' = 'the domain controllers and the servers'
}

function New-BarnReport($Data, $Entries, [bool]$HasRegister, [datetime]$Now) {
    $M = New-BarnModel $Data
    $order = @{ high = 0; medium = 1; low = 2 }
    $items = @(@(Get-BarnExclusion $M) + @(Get-BarnCondition $M) + @(Get-BarnSleeping $M) + @(Get-BarnRole $M) + @(Get-BarnActivation $M) + @(Get-BarnMethod $M) + @(Get-BarnPartner $M) + @(Get-BarnAccount $M) + @(Get-BarnApplication $M) | Where-Object { $_ })
    if ($HasRegister) { Set-BarnStatus $items $Entries $M $Now }
    $gone = @(if ($HasRegister) { Get-BarnGone $items $Entries $M })
    # A policy that was changed last week is work in progress, unless somebody registered it
    $items = @($items | Where-Object { -not $_.quiet -or $_.status -ne 'unregistered' } | Sort-Object { $order[$_.risk] }, { $_.expected }, { $_.id.Split('-')[0] }, { -$_.size }, title)
    $labels = @{}
    foreach ($area in $BarnAreas) { $labels[$area.name] = $area.label }
    $missing = @($Data.failed.PSObject.Properties | ForEach-Object { [pscustomobject]@{ what = $(if ($labels.ContainsKey($_.Name)) { $labels[$_.Name] } else { $_.Name }); why = "$($_.Value)" } })
    $open = @($items | Where-Object { $_.status -ne 'covered' })
    $total = Format-BarnCount $items.Count 'exception' 'exceptions'
    $headline = if (-not $items) { if ($missing) { 'No exceptions found, but not everything could be read' } else { 'No exceptions found' } }
        elseif (-not $HasRegister) { "$total, and no register that says who answers for them" }
        elseif (-not $open) { "$total, all in order" }
        else { "$($open.Count) of $total without anyone answering for $(if ($open.Count -eq 1) { 'it' } else { 'them' })" }
    [pscustomobject][ordered]@{
        tool = 'Barnacle'; version = $BarnVersion; read = Format-BarnDate $M.now; tenant = "$(Get-BarnList $Data.answers 'organization' | Select-Object -First 1 | ForEach-Object { Get-BarnProperty $_ 'displayName' })"
        headline = $headline; total = $items.Count; open = $open.Count; high = @($open | Where-Object { $_.risk -eq 'high' }).Count; idle = @($open | Where-Object { $_.idle }).Count; hasRegister = $HasRegister
        exceptions = $items; gone = $gone; missing = $missing; blind = @($BarnBlind.Keys | ForEach-Object { [pscustomobject]@{ what = $_; where = $BarnBlind[$_] } })
    }
}

$BarnLevels = @(@('high', 'High risk', 'Red'), @('medium', 'Medium risk', 'Yellow'), @('low', 'Low risk', 'Gray'))

function Get-BarnSummary($Report) {
    @(
        if ($Report.high) { "$(Format-BarnCount $Report.high 'is' 'are') high risk" }
        if ($Report.idle) { "$(Format-BarnCount $Report.idle 'looks' 'look') unused and could go first" }
    ) -join ', '
}

function Write-BarnText($Report) {
    Write-Host ''
    Write-Host "Which exceptions did we forget?$(if ($Report.tenant) { " $($Report.tenant), $($Report.read)" })"
    Write-Host "  $($Report.headline)" -ForegroundColor $(if ($Report.high) { 'Red' } elseif ($Report.open) { 'Yellow' } else { 'Green' })
    $summary = Get-BarnSummary $Report
    if ($summary) { Write-Host "  $summary" }
    foreach ($level in $BarnLevels) {
        $rows = @($Report.exceptions | Where-Object { $_.risk -eq $level[0] -and $_.status -ne 'covered' })
        if (-not $rows) { continue }
        Write-Host "`n  $($level[1])" -ForegroundColor $level[2]
        foreach ($i in $rows) {
            Write-Host "  - $($i.title)$(if ($i.idle) { ' [looks unused]' })"
            if ($i.names.Count -gt 1 -or ($i.names -and -not $i.title.Contains(($i.names[0] -replace ' \([^()]+\)$', '')))) { Write-Host "      $(Format-BarnNames $i.names)" }
            foreach ($line in @($i.signs) + @($i.use, $i.since) + @(if ($Report.hasRegister) { $i.statusText })) { if ($line) { Write-Host "      $line" } }
            Write-Host "      $($i.action)" -ForegroundColor DarkGray
        }
    }
    $covered = @($Report.exceptions | Where-Object { $_.status -eq 'covered' })
    if ($covered) { Write-Host "`n  $(Format-BarnCount $covered.Count 'exception is' 'exceptions are') registered and in order" -ForegroundColor Green }
    if ($Report.gone) { Write-Host "`n  In the register only" -ForegroundColor Yellow; foreach ($g in $Report.gone) { Write-Host "  - $($g.id) $($g.exception): $($g.text)" } }
    if ($Report.missing) { Write-Host "`n  Could not be read" -ForegroundColor Yellow; foreach ($m in $Report.missing) { Write-Host "  - $($m.what): $($m.why)" } }
    Write-Host "`n  Look yourself" -ForegroundColor Yellow
    foreach ($b in $Report.blind) { Write-Host "  - $($b.what): $($b.where)" }
    if (-not $Report.hasRegister -and $Report.total) { Write-Host "`n  To keep track of them: -Register C:\Scripts\barnacle\register.csv -UpdateRegister" }
    Write-Host ''
}

function ConvertTo-BarnHtml($Report) {
    $e = { param($Text) [Net.WebUtility]::HtmlEncode("$Text") }
    $style = @'
:root{--bg:#f6f7f8;--card:#fff;--ink:#1b2126;--soft:#5a656e;--line:#d9dee2;--high:#a3123a;--medium:#8a6100;--low:#5a656e;--good:#1f6b45}
@media(prefers-color-scheme:dark){:root{--bg:#14181b;--card:#1c2226;--ink:#e6eaed;--soft:#9ca8b0;--line:#323b41;--high:#ff7d9c;--medium:#e6b84a;--low:#9ca8b0;--good:#74c79b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}h1{font-size:30px;line-height:1.2;margin:4px 0 12px;text-wrap:balance}
h2{font-size:20px;margin:36px 0 12px}p{margin:0 0 8px;max-width:75ch;overflow-wrap:anywhere}.soft{color:var(--soft)}
.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.good{color:var(--good)}
.f{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 18px;margin:0 0 10px}.f h3{margin:0 0 4px;font-size:17px;overflow-wrap:anywhere}.f p{margin:4px 0 0}
.names{display:flex;flex-wrap:wrap;gap:6px;list-style:none;padding:0;margin:8px 0}.names li{border:1px solid var(--line);border-radius:6px;padding:2px 10px;font-size:14px;overflow-wrap:anywhere}
.foot{font-size:14px;color:var(--soft);margin-top:8px!important}.foot b{font-weight:600;color:var(--ink)}
ul.plain{padding-left:20px;margin:8px 0}ul.plain li{margin:0 0 4px;overflow-wrap:anywhere}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:15px}th,td{text-align:left;vertical-align:top;padding:8px 12px 8px 0;border-bottom:1px solid var(--line)}th{color:var(--soft);font-weight:600}
@media print{body{background:#fff}.f{break-inside:avoid}}
'@
    $out = [Collections.Generic.List[string]]::new()
    $out.Add('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">' +
        "<meta name='viewport' content='width=device-width,initial-scale=1'><title>Exceptions</title><style>$style</style></head><body><main>")
    $color = if ($Report.high) { 'high' } elseif ($Report.open) { 'medium' } else { 'good' }
    $summary = Get-BarnSummary $Report
    $out.Add("<p class='soft'>Which exceptions did we forget?$(if ($Report.tenant) { " &middot; $(& $e $Report.tenant)" }) &middot; $($Report.read)</p><h1 class='$color'>$(& $e $Report.headline)</h1>$(if ($summary) { "<p>$(& $e $summary).</p>" })")
    foreach ($level in $BarnLevels) {
        $rows = @($Report.exceptions | Where-Object { $_.risk -eq $level[0] -and $_.status -ne 'covered' })
        if (-not $rows) { continue }
        $out.Add("<h2 class='$($level[0])'>$($level[1])</h2>")
        foreach ($i in $rows) {
            $out.Add("<section class='f'><h3>$(& $e $i.title)</h3><p class='soft'>$(& $e $i.detail)</p>")
            if ($i.names) { $out.Add("<ul class='names'>$(@($i.names | Select-Object -First 30 | ForEach-Object { "<li>$(& $e $_)</li>" }) -join '')$(if ($i.names.Count -gt 30) { "<li>and $($i.names.Count - 30) more</li>" })</ul>") }
            if ($i.people) { $out.Add("<p>Who: $(& $e (Format-BarnNames $i.people 12))</p>") }
            foreach ($s in $i.signs) { $out.Add("<p>$(& $e $s)</p>") }
            $facts = @(@($i.use, $i.since) | Where-Object { $_ }) -join ' '
            if ($facts) { $out.Add("<p>$(& $e $facts)</p>") }
            $out.Add("<p><b>$(& $e $i.action)</b></p><p class='foot'>$($i.id)$(if ($i.idle) { ' &middot; <b>looks unused</b>' })$(if ($i.statusText) { " &middot; $(& $e $i.statusText)" })$(if ($i.owner -and $i.status -ne 'ownerless') { " Owner: $(& $e $i.owner)." })</p></section>")
        }
    }
    $covered = @($Report.exceptions | Where-Object { $_.status -eq 'covered' })
    if ($covered) {
        $out.Add("<h2 class='good'>Registered and in order</h2><div class='scroll'><table><tr><th>Exception</th><th>Reason</th><th>Owner</th><th>Until</th></tr>")
        foreach ($i in $covered | Sort-Object expires) { $out.Add("<tr><td>$(& $e $i.title)<br><span class='soft'>$($i.id)</span></td><td>$(& $e $i.reason)</td><td>$(& $e $i.owner)</td><td>$($i.expires)</td></tr>") }
        $out.Add('</table></div>')
    }
    $list = { param($Title, $Intro, $Rows) if ($Rows) { $out.Add("<h2>$Title</h2>$(if ($Intro) { "<p class='soft'>$Intro</p>" })<ul class='plain'>$($Rows -join '')</ul>") } }
    & $list 'In the register only' '' @($Report.gone | ForEach-Object { "<li><b>$(& $e $_.id)</b> $(& $e $_.exception): $(& $e $_.text)</li>" })
    & $list 'Could not be read' '' @($Report.missing | ForEach-Object { "<li><b>$(& $e $_.what)</b>: $(& $e $_.why)</li>" })
    & $list 'Look yourself' 'Microsoft Graph does not show these.' @($Report.blind | ForEach-Object { "<li><b>$(& $e $_.what)</b>: $(& $e $_.where)</li>" })
    $out.Add("<p class='soft' style='margin-top:40px'>Barnacle $BarnVersion. This file shows where your tenant is weak: share it with care.</p></main></body></html>")
    $out -join "`n"
}

# --------------------------------------------------------------------------
# 5. Command line
# --------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }                               # dot-sourced by the tests

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:BarnCut = $false

if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') {
    Write-Host 'Barnacle cannot run here: a security policy limits PowerShell on this computer (Constrained Language Mode).'
    exit 2
}
try {
    $resolve = { param($Path) $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
    $now = if ($PSBoundParameters.ContainsKey('Today')) { [datetime]::SpecifyKind($Today.Date, 'Utc') } else { [datetime]::UtcNow }
    if ($GraphFile -and $SaveGraph) { throw 'Use either -GraphFile or -SaveGraph.' }
    if (($UpdateRegister -or $GroundhogList) -and -not $Register) { throw '-UpdateRegister and -GroundhogList need -Register.' }
    if ($GraphFile) {
        $GraphFile = & $resolve $GraphFile
        if (-not (Test-Path -LiteralPath $GraphFile -PathType Leaf)) { throw "File not found: $GraphFile" }
    }
    $files = @{}
    $wanted = [ordered]@{ Register = $Register; Html = $Html; Json = $Json; GroundhogList = $GroundhogList; SaveGraph = $SaveGraph }
    foreach ($name in $wanted.Keys) {
        if (-not $wanted[$name]) { continue }
        $path = & $resolve $wanted[$name]
        if ($path -eq $GraphFile -or $path -in $files.Values) { throw "Two files have the same path: $path" }
        if ($name -eq 'Register' -and -not (Test-Path -LiteralPath $path -PathType Leaf) -and -not $UpdateRegister) { throw "File not found: $path. Add -UpdateRegister to create it." }
        $folder = Split-Path -Parent $path
        if ($folder -and -not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        $files[$name] = $path
    }
    # Read the register first: a mistake in it should not cost a whole reading of the tenant
    $entries = @(if ($files.ContainsKey('Register') -and (Test-Path -LiteralPath $files.Register)) { Read-BarnRegister $files.Register })

    if ($GraphFile) {
        try { $data = ConvertFrom-Json ([IO.File]::ReadAllText($GraphFile)) } catch { throw "$GraphFile is not a valid JSON file." }
        if (-not (Get-BarnProperty $data 'answers')) { throw "$GraphFile was not written by -SaveGraph." }
        if (-not $data.PSObject.Properties['failed']) { $data | Add-Member failed ([pscustomobject]@{}) }
        if (-not (ConvertTo-BarnDate (Get-BarnProperty $data 'saved'))) { throw "$GraphFile does not say when it was saved." }
    } else {
        if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) { throw 'The module Microsoft.Graph.Authentication is missing. Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' }
        Import-Module Microsoft.Graph.Authentication
        if (-not (Get-MgContext)) { Connect-MgGraph -Scopes $BarnScopes -NoWelcome }
        Write-Host 'Reading the tenant...'
        $read = Read-BarnTenant $Days ([datetime]::UtcNow)
        if (@($read.answers.PSObject.Properties | Where-Object { @($_.Value).Count }).Count -eq 0) { throw "Nothing could be read. $(@($read.failed.PSObject.Properties)[0].Value)" }
        $text = ConvertTo-Json $read -Depth 30
        if ($files.ContainsKey('SaveGraph')) { [IO.File]::WriteAllText($files.SaveGraph, $text) }
        $data = ConvertFrom-Json $text                                             # the same path for data from the tenant and from a file
    }
    $report = New-BarnReport $data $entries $files.ContainsKey('Register') $now
    Write-BarnText $report
    if ($UpdateRegister) {
        $added = Write-BarnRegister $files.Register $report.exceptions $entries
        Write-Host "  Register: $($files.Register), $(Format-BarnCount $added 'row' 'rows') added. Fill in reason, owner and expires (2027-03-31)."
    }
    if ($files.ContainsKey('Html')) { [IO.File]::WriteAllText($files.Html, (ConvertTo-BarnHtml $report)); Write-Host "  Report: $($files.Html)" }
    if ($files.ContainsKey('Json')) { [IO.File]::WriteAllText($files.Json, (ConvertTo-Json $report -Depth 8)); Write-Host "  JSON: $($files.Json)" }
    if ($files.ContainsKey('GroundhogList')) { [IO.File]::WriteAllText($files.GroundhogList, (ConvertTo-BarnGroundhog $report.exceptions)); Write-Host "  List for Groundhog: $($files.GroundhogList)" }
    if ($files.ContainsKey('SaveGraph')) { Write-Host "  Tenant data: $($files.SaveGraph). Keep it private." }
    if ($files.Count) { Write-Host '' }
    if ($PassThru) { $report }
} catch {
    [Console]::Error.WriteLine("barnacle: $($_.Exception.Message)")
    Write-Verbose "$($_.InvocationInfo.PositionMessage)"
    exit 2
}
