<#
.SYNOPSIS
    What breaks if I disable this user?

.DESCRIPTION
    Looks for everything in Microsoft Entra ID that depends on one account: programs that sign in with it,
    groups, teams and applications that would remain without an owner, admin roles nobody else holds,
    approvals and access reviews waiting for this person, and signs that it is an emergency or service account.

    Hermit Crab only reads. It never disables anything, and never says that an account is safe to disable:
    it says what it found, and what it could not check.

.PARAMETER User
    One or more accounts: user principal name or object ID.

.PARAMETER Days
    How many days of sign-ins to read. Default: 14. Microsoft keeps 30 days with a P1 or P2 licence, 7 without.

.PARAMETER Successor
    The account that takes over. The report then includes the commands to hand over ownership. They are never run.

.PARAMETER SaveFacts
    Save what was read to this file, to analyse it later or elsewhere with -FactFile.

.PARAMETER FactFile
    Use a file written by -SaveFacts instead of connecting.

.PARAMETER Html
    Write an HTML report to this file.

.PARAMETER Json
    Write the results as JSON to this file.

.PARAMETER PassThru
    Return the results as objects.

.EXAMPLE
    .\HermitCrab.ps1 megan@contoso.com

.EXAMPLE
    .\HermitCrab.ps1 megan@contoso.com -Successor alex@contoso.com -Html C:\Scripts\hermit-crab\megan.html
#>
#Requires -Version 5.1
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Coloured text for the person at the console; -PassThru and -Json are for programs.')]
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string[]]$User,
    [ValidateRange(1, 30)]
    [int]$Days = 14,
    [string]$Successor,
    [string]$SaveFacts,
    [string]$FactFile,
    [string]$Html,
    [string]$Json,
    [switch]$PassThru
)

$CrabVersion = '0.1.1'
$CrabGlobalAdmin = '62e90394-69f5-4237-9190-012177145e10'
$CrabSyncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'                             # Directory Synchronization Accounts
$CrabScopes = 'User.Read.All', 'GroupMember.Read.All', 'Application.Read.All', 'RoleManagement.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleManagementPolicy.Read.Directory',
    'Policy.Read.All', 'DelegatedPermissionGrant.Read.All', 'AccessReview.Read.All', 'EntitlementManagement.Read.All', 'AuditLog.Read.All', 'Device.Read.All'

function Get-CrabProperty($Object, [string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name }
}

# An empty list of other owners means "nobody". A missing one means "could not be read". They must not be confused.
function Test-CrabKnown($Object) { $Object.PSObject.Properties['others'] -and $null -ne $Object.PSObject.Properties['others'].Value }

# --------------------------------------------------------------------------
# 1. Reading Microsoft Graph
# --------------------------------------------------------------------------

# One request, as text, so that both PowerShell versions see the same thing. Replaced in the tests.
function Invoke-CrabGraph([string]$Url) {
    Invoke-MgGraphRequest -Method GET -Uri $Url -Headers @{ ConsistencyLevel = 'eventual' } -OutputType Json -ErrorAction Stop
}

function Get-CrabGraph([string]$Path, [int]$Pages = 100) {
    $url = "https://graph.microsoft.com/$Path"
    while ($url -and $Pages-- -gt 0) {
        $page = ConvertFrom-Json (Invoke-CrabGraph $url)
        if ($page.PSObject.Properties['value'] -and $page.value -isnot [string]) { $page.value | Where-Object { $_ } } else { $page }
        $url = Get-CrabProperty $page '@odata.nextLink'
        if ($url -and $url -notlike 'https://graph.microsoft.com/*') { throw 'Unexpected address in the response.' }
        if ($url -and $Pages -le 0) { $script:CrabCut = $true }
    }
}

function Get-CrabGraphError($Problem) {
    $response = Get-CrabProperty $Problem.Exception 'Response'
    $code = if ($response) { [int]$response.StatusCode } else { 0 }
    if (-not $code -and "$($Problem.Exception.Message)" -match '\b(40[0134]|429|50[0-4])\b') { $code = [int]$Matches[1] }
    switch ($code) {
        { $_ -in 401, 403 } { 'access denied: your account lacks a role, or the permission was not granted' }
        { $_ -in 400, 404 } { 'not available in this tenant (licence or service missing)' }
        429 { 'Microsoft Graph asked to slow down: try again later' }
        default { "error$(if ($code) { " $code" }): $(("$($Problem.Exception.Message)" -split "`n")[0].Trim())" }
    }
}

# The people behind an object, without the user in question
function Get-CrabOther([string]$Path, [string]$UserId) {
    foreach ($p in Get-CrabGraph "$Path`?`$select=id,displayName,accountEnabled") {
        if ($p.id -eq $UserId) { continue }
        $type = "$(Get-CrabProperty $p '@odata.type')".Replace('#microsoft.graph.', '')
        [pscustomobject]@{ name = "$(Get-CrabProperty $p 'displayName')"; type = $type; enabled = (Get-CrabProperty $p 'accountEnabled') -ne $false }
    }
}

# Sign-ins, summed up for each program: enough to recognise a script, without keeping the history of a person
function Group-CrabSignIn($SignIns) {
    foreach ($group in $SignIns | Group-Object { "$(Get-CrabProperty $_ 'appDisplayName')|$(Get-CrabProperty $_ 'appId')" }) {
        $times = @($group.Group | ForEach-Object {
            $t = $_.createdDateTime
            if ($t -isnot [datetime]) { $t = [datetime]::Parse($t, [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal') }
            $t.ToUniversalTime()
        } | Sort-Object)
        [pscustomobject]@{
            app = "$(Get-CrabProperty $group.Group[0] 'appDisplayName')"; count = $group.Count
            days = @($times | ForEach-Object { $_.Date } | Select-Object -Unique).Count
            hours = @($times | ForEach-Object { $_.Hour } | Select-Object -Unique).Count
            weekend = [bool]@($times | Where-Object { "$($_.DayOfWeek)" -in 'Saturday', 'Sunday' })
            last = $times[-1].ToString('yyyy-MM-dd')
            protocols = @($group.Group | ForEach-Object { Get-CrabProperty $_ 'authenticationProtocol' } | Where-Object { $_ -and $_ -ne 'none' } | Select-Object -Unique)
            clients = @($group.Group | ForEach-Object { Get-CrabProperty $_ 'clientAppUsed' } | Where-Object { $_ } | Select-Object -Unique)
            failed = @($group.Group | Where-Object { $c = Get-CrabProperty (Get-CrabProperty $_ 'status') 'errorCode'; $c -and $c -ne 0 }).Count
        }
    }
}

# Everything about one user. Each part can fail on its own: what fails is reported, never skipped in silence.
function Read-CrabUser([string]$Name, [int]$Days, [datetime]$Now) {
    $fields = 'id,displayName,userPrincipalName,accountEnabled,userType,createdDateTime,onPremisesSyncEnabled,passwordPolicies,lastPasswordChangeDateTime,jobTitle,department'
    try { $u = Get-CrabGraph "v1.0/users/$([uri]::EscapeDataString($Name))?`$select=$fields" }
    catch {
        if ("$_" -match '404') { throw "The user $Name was not found." }
        throw "The user $Name cannot be read: $(Get-CrabGraphError $_)"
    }
    $id = $u.id
    $facts = [ordered]@{ user = $u; read = $Now.ToString('yyyy-MM-ddTHH:mm:ssZ'); days = $Days }
    $failed = [ordered]@{}
    $read = {
        param($Key, $Label, $Action)
        Write-Verbose "Reading $Label"
        try { $facts[$Key] = @(& $Action) } catch { $failed[$Label] = Get-CrabGraphError $_ }
    }

    & $read 'reports' 'People who report to this user' { Get-CrabGraph "v1.0/users/$id/directReports?`$select=id,displayName" | ForEach-Object { [pscustomobject]@{ name = $_.displayName } } }
    & $read 'groups' 'Group membership' {
        Get-CrabGraph "v1.0/users/$id/transitiveMemberOf/microsoft.graph.group?`$count=true&`$select=id,displayName,groupTypes,membershipRule" | ForEach-Object { [pscustomobject]@{ id = $_.id; name = $_.displayName; rule = Get-CrabProperty $_ 'membershipRule' } }
    }
    & $read 'owned' 'Owned groups and applications' {
        foreach ($o in Get-CrabGraph "v1.0/users/$id/ownedObjects") {
            $type = "$(Get-CrabProperty $o '@odata.type')".Replace('#microsoft.graph.', '')
            $set = @{ group = 'groups'; application = 'applications'; servicePrincipal = 'servicePrincipals' }[$type]
            if (-not $set) { continue }
            $options = @(Get-CrabProperty $o 'resourceProvisioningOptions')
            $kind = if ($type -ne 'group') { @{ application = 'app registration'; servicePrincipal = 'enterprise application' }[$type] }
                elseif ('Team' -in $options) { 'team' } elseif ('Unified' -in @(Get-CrabProperty $o 'groupTypes')) { 'Microsoft 365 group' } else { 'security group' }
            # Its owners may be unreadable: then say so, rather than call it an orphan
            $others = $null
            try { $others = @(Get-CrabOther "v1.0/$set/$($o.id)/owners" $id) } catch { $failed["Owners of $($o.displayName)"] = Get-CrabGraphError $_ }
            # Viva Engage creates groups of its own, and gives them to the first administrator
            $system = $type -eq 'group' -and ("$($o.displayName)" -match 'Viva Engage.*DO NOT DELETE' -or ($o.displayName -eq 'All Company' -and 'Unified' -in @(Get-CrabProperty $o 'groupTypes')))
            [pscustomobject]@{ id = $o.id; set = $set; kind = $kind; name = $o.displayName; others = $others; system = $system }
        }
    }
    & $read 'roles' 'Admin roles' {
        $list = @(try { Get-CrabGraph "beta/roleManagement/directory/transitiveRoleAssignments?`$count=true&`$filter=principalId eq '$id'" }
            catch { Get-CrabGraph "v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$id'" })
        foreach ($r in $list) {
            $definition = Get-CrabGraph "v1.0/roleManagement/directory/roleDefinitions/$($r.roleDefinitionId)?`$select=id,displayName,isBuiltIn,templateId"
            $scope = "$(Get-CrabProperty $r 'directoryScopeId')"
            $others = $null
            if ($scope -eq '/' -and $definition.isBuiltIn) {
                $others = @(Get-CrabOther "v1.0/directoryRoles(roleTemplateId='$($definition.templateId)')/members" $id)
            }
            [pscustomobject]@{ role = $definition.displayName; template = $definition.templateId; scope = $scope; viaGroup = $r.principalId -ne $id; others = $others }
        }
    }
    & $read 'eligible' 'Eligible admin roles' {
        Get-CrabGraph "v1.0/roleManagement/directory/roleEligibilityScheduleInstances?`$filter=principalId eq '$id'&`$expand=roleDefinition" | ForEach-Object { [pscustomobject]@{ role = $_.roleDefinition.displayName } }
    }
    & $read 'roleApprovals' 'Approvers of admin roles' {
        $names = @{}
        foreach ($p in Get-CrabGraph "v1.0/policies/roleManagementPolicyAssignments?`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'&`$expand=policy(`$expand=rules)") {
            foreach ($rule in $p.policy.rules) {
                $setting = Get-CrabProperty $rule 'setting'
                if (-not (Get-CrabProperty $setting 'isApprovalRequired')) { continue }
                $approvers = @(Get-CrabProperty $setting 'approvalStages' | ForEach-Object { $_.primaryApprovers } | Where-Object { $_ })
                if (-not @($approvers | Where-Object { Test-CrabIsUser $_ $id })) { continue }
                if (-not $names.Count) { foreach ($d in Get-CrabGraph 'v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName') { $names[$d.id] = $d.displayName } }
                [pscustomobject]@{ name = $names[$p.roleDefinitionId]; alone = $approvers.Count -eq 1 }
            }
        }
    }
    & $read 'packages' 'Approvers of access packages' {
        foreach ($p in Get-CrabGraph 'v1.0/identityGovernance/entitlementManagement/assignmentPolicies?$expand=accessPackage') {
            foreach ($stage in Get-CrabProperty (Get-CrabProperty $p 'requestApprovalSettings') 'stages') {
                $approvers = @($stage.primaryApprovers | Where-Object { $_ })
                if (@($approvers | Where-Object { Test-CrabIsUser $_ $id })) {
                    [pscustomobject]@{ name = "$(Get-CrabProperty (Get-CrabProperty $p 'accessPackage') 'displayName') ($($p.displayName))"; alone = $approvers.Count -eq 1 }
                }
            }
        }
    }
    & $read 'reviews' 'Reviewers of access reviews' {
        foreach ($r in Get-CrabGraph 'v1.0/identityGovernance/accessReviews/definitions') {
            if ("$(Get-CrabProperty $r 'status')" -in 'Completed', 'AutoReviewed', 'Applied') { continue }
            $reviewers = @(@(Get-CrabProperty $r 'reviewers') + @(Get-CrabProperty $r 'stageSettings' | ForEach-Object { Get-CrabProperty $_ 'reviewers' }) | Where-Object { $_ })
            if (@($reviewers | Where-Object { "$(Get-CrabProperty $_ 'query')" -like "*$id*" })) { [pscustomobject]@{ name = $r.displayName; alone = $reviewers.Count -eq 1 } }
        }
    }
    & $read 'policies' 'Conditional Access' {
        # Emergency accounts are usually left out through a group
        $mine = @(if ($facts.Contains('groups')) { $facts.groups | ForEach-Object { $_.id } })
        foreach ($p in Get-CrabGraph 'v1.0/identity/conditionalAccess/policies') {
            $users = $p.conditions.users
            $byGroup = @(Get-CrabProperty $users 'excludeGroups' | Where-Object { $_ -in $mine }).Count -gt 0
            [pscustomobject]@{ name = $p.displayName; state = $p.state; excluded = $id -in @(Get-CrabProperty $users 'excludeUsers'); included = $id -in @(Get-CrabProperty $users 'includeUsers'); excludedByGroup = $byGroup }
        }
    }
    & $read 'grants' 'Applications that act for this user' {
        foreach ($g in Get-CrabGraph "v1.0/users/$id/oauth2PermissionGrants") {
            $app = try { (Get-CrabGraph "v1.0/servicePrincipals/$($g.clientId)?`$select=displayName").displayName } catch { $g.clientId }
            [pscustomobject]@{ name = $app; offline = " $($g.scope) " -like '* offline_access *' }
        }
    }
    & $read 'devices' 'Devices' { Get-CrabGraph "v1.0/users/$id/ownedDevices?`$select=id,displayName" | ForEach-Object { [pscustomobject]@{ name = $_.displayName } } }
    $since = $Now.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    & $read 'signIns' 'Sign-ins with a password or MFA' { Group-CrabSignIn @(Get-CrabGraph "v1.0/auditLogs/signIns?`$filter=userId eq '$id' and createdDateTime ge $since&`$top=500" 10) }
    & $read 'silentSignIns' 'Sign-ins made by programs' { Group-CrabSignIn @(Get-CrabGraph "beta/auditLogs/signIns?`$filter=userId eq '$id' and createdDateTime ge $since and signInEventTypes/any(t: t eq 'nonInteractiveUser')&`$top=500" 10) }
    $facts.failed = [pscustomobject]$failed
    [pscustomobject]$facts
}

function Test-CrabIsUser($Approver, [string]$Id) { "$(Get-CrabProperty $Approver 'userId')" -eq $Id -or "$(Get-CrabProperty $Approver 'id')" -eq $Id }

# --------------------------------------------------------------------------
# 2. Understanding: from facts to findings. No network access from here on.
# --------------------------------------------------------------------------

# Level: stop (never disable it before this is solved), break (something stops), orphan (nobody remains in charge), know
function New-CrabFinding([string]$Level, [string]$Title, [string]$Detail, [string]$Action, $Names) {
    [pscustomobject][ordered]@{ level = $Level; title = $Title; detail = $Detail; action = $Action; names = @($Names | Where-Object { $_ }) }
}

function Format-CrabCount([int]$Count, [string]$One, [string]$Many) { if ($Count -eq 1) { "1 $One" } else { "$Count $Many" } }

# Command line tools: signing in with them is a sign of scripts, or of an administrator at work
$CrabTools = 'Azure CLI|Azure PowerShell|Graph Command Line Tools|Graph PowerShell|Exchange Online PowerShell|Exchange REST API Based Powershell|SharePoint Online Management Shell|PnP Management Shell|Azure Active Directory PowerShell'
$CrabAutomation = 'Power Automate|Microsoft Flow|Logic Apps|PowerApps|Power Apps|Azure DevOps|Power BI Gateway|Data Gateway'

function Get-CrabFinding($F) {
    $u = $F.user
    $has = { param($Name) @(Get-CrabProperty $F $Name | Where-Object { $_ }) }
    $roles = @(& $has 'roles')
    $active = { param($Object) @($Object.others | Where-Object { $_ -and $_.enabled -and $_.type -ne 'servicePrincipal' }) }

    # --- Accounts that must not be touched
    if (@($roles | Where-Object { $_.template -eq $CrabSyncRole }) -or "$($u.userPrincipalName)" -like 'Sync_*') {
        New-CrabFinding 'stop' 'This account synchronises Active Directory with Entra ID' 'Without it, changes made in Active Directory stop reaching Microsoft 365: new users, passwords, group membership.' 'Leave it alone. If the synchronisation now uses another identity, confirm that on the server first.' @()
    }
    $global = @($roles | Where-Object { $_.template -eq $CrabGlobalAdmin })
    $enabled = @(& $has 'policies' | Where-Object { $_.state -eq 'enabled' })
    $excluded = @($enabled | Where-Object { $_.excluded -or (Get-CrabProperty $_ 'excludedByGroup') })
    $emergency = $global -and $enabled -and $excluded.Count -eq $enabled.Count
    if ($emergency) {
        New-CrabFinding 'stop' 'This looks like an emergency access account' "It is a Global Administrator, and every active Conditional Access policy leaves it out ($($excluded.Count))." 'Ask who looks after emergency access before you touch it.' @()
    }

    elseif ($global -and "$($u.displayName) $("$($u.userPrincipalName)".Split('@')[0])" -match 'break.?glass|emergency|(^|[\s._-])ea[._-]') {
        New-CrabFinding 'stop' 'This could be an emergency access account' 'It is a Global Administrator, and its name suggests it.' 'Ask who looks after emergency access before you touch it.' @()
    }
    elseif ($global -and $u.accountEnabled -ne $false -and $F.PSObject.Properties['signIns'] -and $F.PSObject.Properties['silentSignIns'] -and -not (& $has 'signIns') -and -not (& $has 'silentSignIns')) {
        # Without policies that leave it out, silence is the only sign of an account kept for emergencies
        New-CrabFinding 'stop' 'This could be an emergency access account' "It is a Global Administrator, and nobody signed in with it during the last $($F.days) days." 'Ask who looks after emergency access before you touch it.' @()
    }

    # --- Roles
    $sole = @()
    foreach ($r in $roles | Sort-Object role -Unique) {
        if (-not (Test-CrabKnown $r)) { continue }
        $rest = @(& $active $r)
        if ($r.template -eq $CrabGlobalAdmin -and $rest.Count -eq 1 -and $rest[0].type -ne 'group') {
            New-CrabFinding 'orphan' 'Only one Global Administrator would remain' 'If that account is locked out, nobody can manage the tenant.' 'Keep at least two, one of them for emergencies.' ($rest | ForEach-Object { $_.name })
        }
        if ($rest) { continue }
        if ($r.template -ne $CrabGlobalAdmin) { $sole += $r.role; continue }
        $detail = if (@($r.others)) { 'The other holders are disabled accounts or applications.' } else { 'Nobody else holds the role permanently.' }
        New-CrabFinding 'stop' 'This is the last active Global Administrator' $detail 'Give the role to another account, and sign in with it once, before you disable this one.' @()
    }
    if ($sole) { New-CrabFinding 'orphan' "Nobody else holds $(Format-CrabCount $sole.Count 'admin role' 'admin roles')" 'People who are only eligible for a role are not counted.' 'Decide who takes over.' $sole }

    # --- Things that stop
    if ($u.accountEnabled -ne $false) {
        $silent = @(& $has 'silentSignIns')
        $loud = @(& $has 'signIns')
        $all = @($silent) + @($loud)
        $password = @($all | Where-Object { 'ropc' -in @($_.protocols) } | ForEach-Object { $_.app } | Select-Object -Unique)
        if ($password) { New-CrabFinding 'break' 'Programs sign in with the password of this user' 'They send the user name and password directly, as scripts and old applications do.' 'Find these programs and give them an identity of their own: a managed identity or an app registration.' $password }
        $legacy = @($all | Where-Object { @($_.clients | Where-Object { $_ -match 'SMTP|IMAP|POP|MAPI|Exchange Web Services|Exchange ActiveSync|Other clients' }) } | ForEach-Object { "$($_.app) ($(@($_.clients) -join ', '))" } | Select-Object -Unique)
        if ($legacy) { New-CrabFinding 'break' 'Old mail protocols sign in as this user' 'Often a printer, a scanner or an application that sends email.' 'Find the device or application, and move it to another account or to a mail relay.' $legacy }
        $auto = @($all | Where-Object { $_.app -match $CrabAutomation } | ForEach-Object { $_.app } | Select-Object -Unique)
        if ($auto) { New-CrabFinding 'break' 'Automations may run with the connections of this user' 'Flows and apps built by this person stop when their connections do, even if colleagues use them.' 'Open the Power Platform admin center, find the flows and apps of this user, and give them a second owner and other connections.' $auto }
        $tools = @($all | Where-Object { $_.app -match $CrabTools } | ForEach-Object { $_.app } | Select-Object -Unique)
        # A person sleeps. A program is active around the clock, weekends included.
        $tireless = @($all | Where-Object { $_.hours -ge 18 -and $_.weekend -and $_.days -ge [Math]::Min(7, $F.days) -and $_.app -notin $password -and $_.app -notin $auto } | ForEach-Object { "$($_.app) ($($_.count) sign-ins on $($_.days) days)" })
        $unattended = @($silent | Where-Object { $_.app -match $CrabTools -and $_.days -ge 5 } | ForEach-Object { $_.app })
        if ($unattended) { New-CrabFinding 'break' 'Command line tools use this account day after day' 'This is how scheduled scripts look.' 'Look for scheduled tasks and pipelines that run with this account.' $unattended }
        elseif ($tools) { New-CrabFinding 'know' 'This person uses command line tools' "Scripts may exist that only this person knows.$(if ($tools -match 'Graph Command Line Tools') { ' Running Hermit Crab with this account leaves the same trace.' })" 'Ask which scripts run on a schedule, and where.' $tools }
        if ($tireless) { New-CrabFinding 'know' 'Some applications are active around the clock' 'Phones and mail programs do this too, so it proves nothing on its own.' 'If this is not a personal account, treat it as a service account.' $tireless }
        $never = "$(Get-CrabProperty $u 'passwordPolicies')" -match 'DisablePasswordExpiration'
        if ($never -and $all -and -not $loud) { New-CrabFinding 'break' 'This looks like a service account' "Its password never expires, and only programs signed in during the last $($F.days) days." 'Find what uses it before you disable it.' @() }
    }

    # --- Things left without anyone in charge
    $system = @(& $has 'owned' | Where-Object { Get-CrabProperty $_ 'system' })
    $owned = @(& $has 'owned' | Where-Object { -not (Get-CrabProperty $_ 'system') })
    if ($system) { New-CrabFinding 'know' "Viva Engage created $(Format-CrabCount $system.Count 'group that belongs' 'groups that belong') to this user" 'Microsoft 365 made them, so a missing owner does no harm.' 'Do not delete them.' ($system | ForEach-Object { $_.name }) }
    foreach ($kind in 'team', 'Microsoft 365 group', 'security group', 'app registration', 'enterprise application') {
        $alone = @($owned | Where-Object { $_.kind -eq $kind -and (Test-CrabKnown $_) -and -not (& $active $_) })
        if (-not $alone) { continue }
        $many = @{ team = 'teams'; 'Microsoft 365 group' = 'Microsoft 365 groups'; 'security group' = 'security groups'; 'app registration' = 'app registrations'; 'enterprise application' = 'enterprise applications' }[$kind]
        $detail = if ($kind -in 'team', 'Microsoft 365 group') { 'Nobody can add members, approve requests or change settings, except an administrator.' }
            elseif ($kind -eq 'security group') { 'Nobody is responsible for who is in it.' } else { 'Nobody receives the questions about it, or renews its secrets.' }
        New-CrabFinding 'orphan' "$(Format-CrabCount $alone.Count $kind $many) would have no active owner" $detail 'Add another owner first.' ($alone | ForEach-Object { $_.name })
    }
    $reports = @(& $has 'reports')
    if ($reports) { New-CrabFinding 'orphan' "$(Format-CrabCount $reports.Count 'person reports' 'people report') to this user" 'Requests, reviews and workflows that go to the manager would wait for someone who cannot sign in.' 'Set the new manager.' ($reports | ForEach-Object { $_.name }) }
    foreach ($part in @(@('roleApprovals', 'the activation of admin roles'), @('packages', 'requests for access packages'), @('reviews', 'access reviews'))) {
        $list = @(& $has $part[0])
        $verb = if ($part[0] -eq 'reviews') { 'carries out' } else { 'approves' }
        $alone = @($list | Where-Object { $_.alone })
        if ($alone) { New-CrabFinding 'orphan' "Only this user $verb $($part[1])" 'They would wait, or expire, without an answer.' 'Name another person.' ($alone | ForEach-Object { $_.name }) }
        $shared = @($list | Where-Object { -not $_.alone })
        if ($shared) { New-CrabFinding 'know' "This user is one of those who take care of $($part[1])" '' 'Remove the name, so that nobody waits for it.' ($shared | ForEach-Object { $_.name }) }
    }

    # --- Good to know
    if ($u.accountEnabled -eq $false) { New-CrabFinding 'know' 'This account is already disabled' 'What depended on its sign-ins has already stopped.' 'Look at what remains without an owner.' @() }
    if (Get-CrabProperty $u 'onPremisesSyncEnabled') { New-CrabFinding 'know' 'This user comes from Active Directory' 'Disabled only in Entra ID, the account comes back at the next synchronisation. Services, scheduled tasks and shares on the network can use it too.' 'Disable it in Active Directory, and look there for services and tasks that run with this account.' @() }
    $rule = @(& $has 'groups' | Where-Object { "$($_.rule)" -match 'user\.accountEnabled' } | ForEach-Object { $_.name })
    if ($rule) { New-CrabFinding 'know' 'Some groups drop disabled users by themselves' 'Their rule looks at the state of the account. Licences and access given by these groups go away too.' 'Check what these groups give, before you count on coming back.' $rule }
    if (-not $emergency -and @(& $has 'policies' | Where-Object { $_.excluded -or $_.included })) {
        New-CrabFinding 'know' 'Conditional Access policies name this user' '' 'Remove the name from the policies, after you disable the account.' (& $has 'policies' | Where-Object { $_.excluded -or $_.included } | ForEach-Object { "$($_.name) ($(if ($_.excluded) { 'excluded' } else { 'included' }))" })
    }
    $offline = @(& $has 'grants' | Where-Object { $_.offline } | ForEach-Object { $_.name } | Select-Object -Unique)
    if ($offline) { New-CrabFinding 'know' 'Applications may act for this user when they are away' 'The user allowed them to stay connected. They lose access when the account is disabled.' 'Check whether one of them does something that others need.' $offline }
    $held = @($roles | Where-Object { -not (Test-CrabKnown $_) -or (& $active $_) } | ForEach-Object { "$($_.role)$(if ($_.viaGroup) { ', through a group' })$(if ($_.scope -and $_.scope -ne '/') { ', limited scope' })" }) + @(& $has 'eligible' | ForEach-Object { "$($_.role), eligible" }) | Select-Object -Unique
    if ($held) { New-CrabFinding 'know' 'This user has admin roles' '' 'Remove them when you disable the account: a disabled administrator that comes back is a risk.' $held }
    $devices = @(& $has 'devices')
    if ($devices) { New-CrabFinding 'know' "$(Format-CrabCount $devices.Count 'device is' 'devices are') registered to this user" '' 'Collect or reassign them.' ($devices | ForEach-Object { $_.name }) }
}

# What Microsoft Graph does not tell. Always shown: the absence of findings is not proof.
$CrabBlind = [ordered]@{
    'Power Automate flows and Power Apps' = 'Power Platform admin center, by owner'
    'Mailbox: delegates, forwarding, rules, shared calendars' = 'Exchange admin center'
    'Azure: subscriptions and resources' = 'Azure portal, Access control (IAM)'
    'Servers: services, scheduled tasks, SQL jobs' = 'the servers themselves, and the security log of the domain controllers'
    'Other systems that use the same person' = 'their own administrators'
}

function New-CrabReport($F, [string]$SuccessorId, [string]$SuccessorName) {
    $order = @{ stop = 0; break = 1; orphan = 2; know = 3 }
    $findings = @(Get-CrabFinding $F | Sort-Object { $order[$_.level] })
    $count = { param($Level) @($findings | Where-Object { $_.level -eq $Level }).Count }
    $first = (& $count 'break') + (& $count 'orphan')
    $answer = if (& $count 'stop') { 'stop' } elseif ($first) { 'wait' } else { 'none' }
    $missing = @($F.failed.PSObject.Properties | ForEach-Object { [pscustomobject]@{ what = $_.Name; why = $_.Value } })
    $headline = switch ($answer) {
        'stop' { 'Do not disable this account' }
        'wait' { "$(Format-CrabCount $first 'thing' 'things') to settle first" }
        default { if ($missing) { 'Nothing found, but not everything could be checked' } else { 'Nothing found that depends on this account' } }
    }
    # Only object identifiers go into the commands, so that a strange name cannot become part of one
    $commands = @()
    if ($SuccessorId) {
        $guid = '^[0-9a-fA-F-]{36}$'
        if ($SuccessorId -notmatch $guid) { throw 'The identifier of the successor is not valid.' }
        $body = "@{ '@odata.id' = 'https://graph.microsoft.com/v1.0/directoryObjects/$SuccessorId' }"
        $commands = @(foreach ($o in Get-CrabProperty $F 'owned' | Where-Object { $_ }) {
            if ($o.id -notmatch $guid -or $o.set -notin 'groups', 'applications', 'servicePrincipals') { continue }
            "# $($o.kind): $("$($o.name)" -replace '[\r\n\u0085\u2028\u2029]', ' ')"
            foreach ($place in $(if ($o.kind -in 'team', 'Microsoft 365 group') { 'members', 'owners' } else { 'owners' })) {   # who owns a team must be in it
                "Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/$($o.set)/$($o.id)/$place/`$ref' -Body $body"
            }
        })
    }
    [pscustomobject][ordered]@{
        tool = 'Hermit Crab'; version = $CrabVersion; read = if ($F.read -is [datetime]) { $F.read.ToUniversalTime().ToString('yyyy-MM-dd') } else { "$($F.read)".Substring(0, 10) }; user = $F.user.displayName; account = $F.user.userPrincipalName; answer = $answer; headline = $headline
        findings = $findings; missing = $missing; blind = @($CrabBlind.Keys | ForEach-Object { [pscustomobject]@{ what = $_; where = $CrabBlind[$_] } }); successor = $SuccessorName; commands = $commands
    }
}

# --------------------------------------------------------------------------
# 3. Output
# --------------------------------------------------------------------------

$CrabLevels = @(@('stop', 'Stop', 'Red'), @('break', 'What stops working', 'Red'), @('orphan', 'What remains without anyone in charge', 'Yellow'), @('know', 'Good to know', 'Gray'))

function Write-CrabText($Report) {
    Write-Host ''
    Write-Host "What breaks if I disable $($Report.user) ($($Report.account))?"
    Write-Host "  $($Report.headline)" -ForegroundColor $(switch ($Report.answer) { 'stop' { 'Red' } 'wait' { 'Yellow' } default { 'Green' } })
    foreach ($level in $CrabLevels) {
        $rows = @($Report.findings | Where-Object { $_.level -eq $level[0] })
        if (-not $rows) { continue }
        Write-Host "`n  $($level[1])" -ForegroundColor $level[2]
        foreach ($f in $rows) {
            Write-Host "  - $($f.title)"
            if ($f.names) { Write-Host "      $(@($f.names | Select-Object -First 8) -join ', ')$(if ($f.names.Count -gt 8) { " and $($f.names.Count - 8) more" })" }
            Write-Host "      $($f.action)" -ForegroundColor DarkGray
        }
    }
    if ($Report.missing) {
        Write-Host "`n  Could not be read" -ForegroundColor Yellow
        foreach ($m in $Report.missing) { Write-Host "  - $($m.what): $($m.why)" }
    }
    Write-Host "`n  Look yourself" -ForegroundColor Yellow
    foreach ($b in $Report.blind) { Write-Host "  - $($b.what): $($b.where)" }
    if ($Report.commands) {
        Write-Host "`n  Commands to make $($Report.successor) an owner too. Read them, then run them yourself." -ForegroundColor Yellow
        foreach ($c in $Report.commands) { Write-Host "  $c" }
    }
    Write-Host ''
}

function ConvertTo-CrabHtml($Reports) {
    $e = { param($Text) [Net.WebUtility]::HtmlEncode("$Text") }
    $style = @'
:root{--bg:#f6f7f8;--card:#fff;--ink:#1b2126;--soft:#5a656e;--line:#d9dee2;--stop:#a3123a;--wait:#8a6100;--none:#1f6b45}
@media(prefers-color-scheme:dark){:root{--bg:#14181b;--card:#1c2226;--ink:#e6eaed;--soft:#9ca8b0;--line:#323b41;--stop:#ff7d9c;--wait:#e6b84a;--none:#74c79b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}h1{font-size:30px;line-height:1.2;margin:4px 0 12px;text-wrap:balance}
h2{font-size:20px;margin:36px 0 12px}p{margin:0 0 8px;max-width:75ch;overflow-wrap:anywhere}.soft{color:var(--soft)}
.stop{color:var(--stop)}.wait{color:var(--wait)}.none{color:var(--none)}
.f{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 18px;margin:0 0 10px}.f h3{margin:0 0 4px;font-size:17px;overflow-wrap:anywhere}.f p{margin:4px 0 0}
.names{display:flex;flex-wrap:wrap;gap:6px;list-style:none;padding:0;margin:8px 0}.names li{border:1px solid var(--line);border-radius:6px;padding:2px 10px;font-size:14px;overflow-wrap:anywhere}
ul.plain{padding-left:20px;margin:8px 0}ul.plain li{margin:0 0 4px;overflow-wrap:anywhere}
pre{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px;overflow-x:auto;font-size:13px}
article+article{border-top:1px solid var(--line);margin-top:56px;padding-top:32px}
@media print{body{background:#fff}.f{break-inside:avoid}}
'@
    $out = [Collections.Generic.List[string]]::new()
    $out.Add('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''">' +
        "<meta name=`"viewport`" content=`"width=device-width,initial-scale=1`"><title>Before you disable an account</title><style>$style</style></head><body><main>")
    foreach ($r in $Reports) {
        $out.Add("<article><p class=`"soft`">What breaks if I disable this account? &middot; $($r.read)</p><h1>$(& $e $r.user): <span class=`"$($r.answer)`">$(& $e $r.headline)</span></h1><p class=`"soft`">$(& $e $r.account)</p>")
        foreach ($level in $CrabLevels) {
            $rows = @($r.findings | Where-Object { $_.level -eq $level[0] })
            if (-not $rows) { continue }
            $out.Add("<h2>$($level[1])</h2>")
            foreach ($f in $rows) {
                $out.Add("<section class=`"f`"><h3>$(& $e $f.title)</h3>$(if ($f.detail) { '<p class="soft">' + (& $e $f.detail) + '</p>' })")
                if ($f.names) { $out.Add("<ul class=`"names`">$(@($f.names | ForEach-Object { "<li>$(& $e $_)</li>" }) -join '')</ul>") }
                $out.Add("<p>$(& $e $f.action)</p></section>")
            }
        }
        if ($r.missing) { $out.Add("<h2>Could not be read</h2><ul class=`"plain`">$(@($r.missing | ForEach-Object { "<li><b>$(& $e $_.what)</b>: $(& $e $_.why)</li>" }) -join '')</ul>") }
        $out.Add("<h2>Look yourself</h2><p class=`"soft`">Microsoft Graph does not show these.</p><ul class=`"plain`">$(@($r.blind | ForEach-Object { "<li><b>$(& $e $_.what)</b>: $(& $e $_.where)</li>" }) -join '')</ul>")
        if ($r.commands) { $out.Add("<h2>Hand over to $(& $e $r.successor)</h2><p class=`"soft`">These commands add an owner and remove nobody. Read them, then run them yourself.</p><pre>$(& $e ($r.commands -join "`n"))</pre>") }
        $out.Add('</article>')
    }
    $out.Add("<p class=`"soft`" style=`"margin-top:40px`">Hermit Crab $CrabVersion. This file describes a person and your tenant: share it with care.</p></main></body></html>")
    $out -join "`n"
}

# --------------------------------------------------------------------------
# 4. Command line
# --------------------------------------------------------------------------

if ($MyInvocation.InvocationName -eq '.') { return }                               # dot-sourced by the tests

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:CrabCut = $false

if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') {
    Write-Host 'Hermit Crab cannot run here: a security policy limits PowerShell on this computer (Constrained Language Mode).'
    exit 2
}
try {
    $resolve = { param($Path) $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
    $names = @($User -split '[,;\s]+' -ne '')
    if ($FactFile -and ($names -or $SaveFacts)) { throw 'With -FactFile, leave out the user and -SaveFacts.' }
    if (-not $FactFile -and -not $names) { throw 'Which user? For example: .\HermitCrab.ps1 megan@contoso.com' }
    if ($FactFile) {
        $FactFile = & $resolve $FactFile
        if (-not (Test-Path -LiteralPath $FactFile -PathType Leaf)) { throw "File not found: $FactFile" }
    }
    $files = @{}
    $wanted = [ordered]@{ Html = $Html; Json = $Json; SaveFacts = $SaveFacts }
    foreach ($name in $wanted.Keys) {
        if (-not $wanted[$name]) { continue }
        $path = & $resolve $wanted[$name]
        if ($path -eq $FactFile -or $path -in $files.Values) { throw "Two files have the same path: $path" }
        $folder = Split-Path -Parent $path
        if ($folder -and -not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        $files[$name] = $path
    }

    $next = $null
    if ($FactFile) {
        try { $data = ConvertFrom-Json ([IO.File]::ReadAllText($FactFile)) } catch { throw "$FactFile is not a valid JSON file." }
        if (-not (Get-CrabProperty $data 'users')) { throw "$FactFile was not written by -SaveFacts." }
        $all = @($data.users)
        if ($Successor) { $next = @{ id = $Successor; name = $Successor } }
    } else {
        if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) { throw 'The module Microsoft.Graph.Authentication is missing. Install it with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' }
        Import-Module Microsoft.Graph.Authentication
        if (-not (Get-MgContext)) { Connect-MgGraph -Scopes $CrabScopes -NoWelcome }
        if ($Successor) {
            try { $s = Get-CrabGraph "v1.0/users/$([uri]::EscapeDataString($Successor))?`$select=id,displayName,accountEnabled" } catch { throw "The successor $Successor cannot be read." }
            if ($s.accountEnabled -eq $false) { throw "The successor $Successor is disabled." }
            $next = @{ id = $s.id; name = $s.displayName }
        }
        $all = @(foreach ($name in $names) {
            Write-Host "Reading $name..."
            $script:CrabCut = $false
            $facts = Read-CrabUser $name $Days ([datetime]::UtcNow)
            if ($script:CrabCut) { $facts.failed | Add-Member 'Older sign-ins' 'there are too many: only the most recent were read' }
            $facts
        })
        if ($files.ContainsKey('SaveFacts')) { [IO.File]::WriteAllText($files.SaveFacts, (ConvertTo-Json ([pscustomobject]@{ tool = 'Hermit Crab'; users = $all }) -Depth 12)) }
    }
    $reports = @(foreach ($facts in $all) { New-CrabReport $facts $(if ($next) { $next.id }) $(if ($next) { $next.name }) })
    foreach ($r in $reports) { Write-CrabText $r }
    if ($files.ContainsKey('Html')) { [IO.File]::WriteAllText($files.Html, (ConvertTo-CrabHtml $reports)); Write-Host "  Report: $($files.Html)" }
    if ($files.ContainsKey('Json')) { [IO.File]::WriteAllText($files.Json, (ConvertTo-Json $reports -Depth 8)); Write-Host "  JSON: $($files.Json)" }
    if ($files.ContainsKey('SaveFacts')) { Write-Host "  Facts: $($files.SaveFacts). Keep the file private." }
    if ($files.Count) { Write-Host '' }
    if ($PassThru) { $reports }
} catch {
    [Console]::Error.WriteLine("hermit-crab: $($_.Exception.Message)")
    Write-Verbose "$($_.InvocationInfo.PositionMessage)"
    exit 2
}
