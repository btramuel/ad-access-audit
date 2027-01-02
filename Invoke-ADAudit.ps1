<#
   Purpose
     Read-only access-hygiene audit for Active Directory. Pulls every user once, then runs four check
     areas over them - stale (enabled but unused) accounts, disabled accounts still in the directory,
     who actually holds privileged group rights, and account-config weaknesses (password and Kerberos
     flags). Every finding gets a severity and an indicative MITRE ATT&CK / NIST 800-53 reference, and
     it all goes to a console summary, a CSV, and a styled HTML report. Makes no changes to AD; it only reads.

     Meant to be run from a domain-joined box with RSAT by someone doing an access review.

   Key Terms and Definitions
     stale account - still enabled but hasn't logged on in InactiveDays (default 90), or has never logged
     on at all. an enabled account nobody uses is a live credential waiting to be grabbed, so it's worth
     flagging. brand-new accounts that just haven't been used yet get skipped so they don't clutter the report.

     LastLogonDate - the timestamp we check staleness against. it's the *replicated* attribute, so it can
     lag real activity by up to ~2 weeks. fine for a hygiene review; exact times would mean querying every
     DC, which this tool doesn't bother with.

     privileged group - the high-rights groups like Domain Admins and Enterprise Admins. membership here is
     what an attacker is after, so we list everyone in them and flag any member who's disabled or stale.

     primary group - every user has one, and it does NOT show up in the normal group member list. setting a
     primary group to Domain Admins is a known trick to hide admin access, so we check primaryGroupID directly
     to catch those. the built-in S-1-5-32 groups can't be a primary group, so we skip them there.

     RID - the number on the end of a group's SID (Domain Admins is 512). it's what primaryGroupID stores, so
     we pull it off the SID to run the primary-group check.

     config weaknesses - attack-surface flags read straight off the user object: password-never-expires,
     password-not-required, no Kerberos pre-auth (AS-REP roastable), and user accounts with an SPN
     (Kerberoastable). enabled accounts only, and one account can trip more than one.

     read-only - the whole point. every call is a Get-*; nothing here sets, disables, or removes anything.

   Inputs
     - InactiveDays - days without a logon before an enabled account counts as stale. default 90
     - PrivilegedGroups - which groups to enumerate. sensible defaults provided
     - OutputPath - where the CSV goes. defaults to a timestamped file in the current folder
     - SearchBase - optional OU distinguished name to scope the user checks
     - NoHtml - skip the HTML report and only write the CSV
     - ActiveDirectory module (RSAT) - required; the script checks for it and tells you how to install it if missing
     - AD itself - read through Get-ADUser, Get-ADGroup, and Get-ADGroupMember

   Output
     - A CSV report, one row per finding, same shape across every check, sorted worst-first by severity
     - A styled, severity-colored HTML report written next to the CSV (unless -NoHtml)
     - A console summary with the counts and the high-severity findings called out
     - If there are no findings, still writes a header-only CSV so anything downstream doesn't break

   Example
     .\Invoke-ADAudit.ps1 -InactiveDays 60 -OutputPath .\audit.csv
#>

[CmdletBinding()]
param(
    [int]$InactiveDays = 90,

    [string[]]$PrivilegedGroups = @(
        'Domain Admins',
        'Enterprise Admins',
        'Schema Admins',
        'Administrators',
        'Account Operators',
        'Backup Operators',
        'Server Operators'
    ),

    [string]$OutputPath = ".\IAM-Audit-Report_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv",

    [string]$SearchBase,

    [switch]$NoHtml
)

# Check for the module first so we can give a useful message instead of a raw error.
if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error @'
The ActiveDirectory module isn't installed. Install RSAT:
  Windows 10/11:  Settings > Apps > Optional Features > "RSAT: Active Directory..."
  Windows Server: Install-WindowsFeature RSAT-AD-PowerShell
'@
    return
}
Import-Module ActiveDirectory -ErrorAction Stop

# Every check adds rows in the same shape so they all fit one CSV.
$findings   = [System.Collections.Generic.List[psobject]]::new()
$cutoffDate = (Get-Date).AddDays(-$InactiveDays)

# Per category severity + framework reference. New Finding looks each row up here so
# the call sites stay clean. References are indicative MITRE ATT&CK / NIST pointers.
$FindingMeta = @{
    'Stale-Inactive'      = @{ Severity = 'Medium'; Reference = 'MITRE T1078 (Valid Accounts); NIST AC-2(3)' }
    'Stale-NeverLoggedOn' = @{ Severity = 'Medium'; Reference = 'MITRE T1078 (Valid Accounts); NIST AC-2(3)' }
    'Disabled'            = @{ Severity = 'Low';    Reference = 'NIST AC-2 (Account Management)' }
    'PrivilegedMember'    = @{ Severity = 'Medium'; Reference = 'MITRE T1078.002 (Domain Accounts)' }
    'PwdNeverExpires'     = @{ Severity = 'Medium'; Reference = 'NIST IA-5 (Authenticator Management)' }
    'PwdNotRequired'      = @{ Severity = 'High';   Reference = 'MITRE T1078 (Valid Accounts); NIST IA-5' }
    'NoPreAuth'           = @{ Severity = 'High';   Reference = 'MITRE T1558.004 (AS-REP Roasting)' }
    'KerberoastableSPN'   = @{ Severity = 'High';   Reference = 'MITRE T1558.003 (Kerberoasting)' }
}

function New-Finding {
    param(
        [string]$Category,
        [string]$SamAccountName,
        [string]$Name,
        [object]$Enabled,
        [object]$LastLogonDate,
        [string]$Details,
        [string]$DistinguishedName
    )
    $meta      = $FindingMeta[$Category]
    $severity  = if ($meta) { $meta.Severity }  else { 'Info' }
    $reference = if ($meta) { $meta.Reference } else { '' }

    # A privileged account that's also disabled or stale is worse than a clean one.
    if ($Category -eq 'PrivilegedMember' -and $Details -match 'WARNING') { $severity = 'High' }

    [pscustomobject]@{
        Severity          = $severity
        Category          = $Category
        SamAccountName    = $SamAccountName
        Name              = $Name
        Enabled           = $Enabled
        LastLogonDate     = $LastLogonDate
        Details           = $Details
        Reference         = $reference
        DistinguishedName = $DistinguishedName
    }
}

# Plenty of accounts (service accounts especially) have no DisplayName, so fall
# back to the cn/Name instead of writing a blank into the report.
function Get-FriendlyName {
    param([object]$User)
    if ($User.DisplayName) { $User.DisplayName } else { $User.Name }
}

Write-Host "Starting AD access-hygiene audit (read-only)..." -ForegroundColor Cyan
Write-Host "Inactivity threshold: $InactiveDays days (cutoff $($cutoffDate.ToString('yyyy-MM-dd')))`n"

# Grab all users once and reuse for the stale + disabled checks.
# Note: LastLogonDate is the replicated attribute, so it can lag real activity by
# up to ~2 weeks. Fine for an access review; for exact times you'd hit every DC.
$userParams = @{
    Filter     = '*'
    Properties = @(
        'LastLogonDate', 'Enabled', 'whenCreated', 'DisplayName',
        'PasswordNeverExpires', 'PasswordNotRequired', 'DoesNotRequirePreAuth', 'ServicePrincipalName'
    )
}
if ($SearchBase) { $userParams['SearchBase'] = $SearchBase }

$allUsers = Get-ADUser @userParams

# Check 1: stale accounts 
# Only enabled ones, an enabled account nobody uses is a live credential at risk.
# A null LastLogonDate means it's never logged on, which we treat as stale too.
$staleCount = 0
foreach ($user in $allUsers | Where-Object { $_.Enabled }) {
    if ($null -eq $user.LastLogonDate) {
        # Skip accounts newer than the window — a fresh account just hasn't been
        # used yet, it's not a stale one. Avoids flagging every new hire.
        if ($user.whenCreated -ge $cutoffDate) { continue }

        $staleCount++
        $findings.Add((New-Finding -Category 'Stale-NeverLoggedOn' `
            -SamAccountName $user.SamAccountName -Name (Get-FriendlyName $user) `
            -Enabled $user.Enabled -LastLogonDate $null `
            -Details "Enabled but never logged on (created $($user.whenCreated.ToString('yyyy-MM-dd')))" `
            -DistinguishedName $user.DistinguishedName))
    }
    elseif ($user.LastLogonDate -lt $cutoffDate) {
        $staleCount++
        $daysInactive = [int]((Get-Date) - $user.LastLogonDate).TotalDays
        $findings.Add((New-Finding -Category 'Stale-Inactive' `
            -SamAccountName $user.SamAccountName -Name (Get-FriendlyName $user) `
            -Enabled $user.Enabled -LastLogonDate $user.LastLogonDate `
            -Details "Inactive ~$daysInactive days (>= $InactiveDays)" `
            -DistinguishedName $user.DistinguishedName))
    }
}

# Check 2: disabled accounts still hanging around 
# Disabled but not removed = offboarding that stopped halfway. Just list them.
$disabledCount = 0
foreach ($user in $allUsers | Where-Object { -not $_.Enabled }) {
    $disabledCount++
    $findings.Add((New-Finding -Category 'Disabled' `
        -SamAccountName $user.SamAccountName -Name (Get-FriendlyName $user) `
        -Enabled $user.Enabled -LastLogonDate $user.LastLogonDate `
        -Details 'Disabled but still in the directory' `
        -DistinguishedName $user.DistinguishedName))
}

# Check 3: privileged group membership 
# -Recursive resolves nested groups down to the actual users, so inherited admin
# rights aren't missed. For user members we pull Enabled/LastLogonDate too, so we
# can flag the worst case: a stale or disabled account that's still privileged.
$privCount = 0

# Small helper so the normal members and the primary group members below get the
# exact same risk flags and finding shape.
function Add-PrivFinding {
    param(
        [object]$AdUser,
        [string]$GroupName,
        [string]$Via   # 'member' or 'primary group'
    )
    $note = "Member of '$GroupName' (via $Via)"
    if (-not $AdUser.Enabled) {
        $note += ' [WARNING: disabled but still privileged]'
    }
    elseif ($null -eq $AdUser.LastLogonDate) {
        $note += ' [WARNING: privileged account has never logged on]'
    }
    elseif ($AdUser.LastLogonDate -lt $cutoffDate) {
        $note += ' [WARNING: privileged account is stale]'
    }

    New-Finding -Category 'PrivilegedMember' `
        -SamAccountName $AdUser.SamAccountName -Name (Get-FriendlyName $AdUser) `
        -Enabled $AdUser.Enabled -LastLogonDate $AdUser.LastLogonDate `
        -Details $note -DistinguishedName $AdUser.DistinguishedName
}

foreach ($groupName in $PrivilegedGroups) {
    # Resolve the group object once, so we can use it for the primary group check.
    try {
        $group = Get-ADGroup -Identity $groupName -ErrorAction Stop
    }
    catch {
        Write-Warning "Couldn't find group '$groupName': $($_.Exception.Message)"
        continue
    }

    # Track who we've already recorded for this group so a user who is both an
    # explicit member and has it as primary group doesn't show up twice.
    $seen = [System.Collections.Generic.HashSet[string]]::new()

    # Explicit + nested members.
    try {
        $members = Get-ADGroupMember -Identity $group -Recursive -ErrorAction Stop
    }
    catch {
        Write-Warning "Couldn't read members of '$groupName': $($_.Exception.Message)"
        $members = @()
    }

    foreach ($member in $members) {
        $privCount++
        [void]$seen.Add($member.SID.Value)

        # Only users carry the Enabled/logon info we care about; resolve them.
        # try/catch because some members (e.g. foreign principals) may not resolve.
        if ($member.objectClass -eq 'user') {
            try {
                $adUser = Get-ADUser -Identity $member.SID -Properties Enabled, LastLogonDate, DisplayName -ErrorAction Stop
                $findings.Add((Add-PrivFinding -AdUser $adUser -GroupName $groupName -Via 'member'))
            }
            catch {
                $findings.Add((New-Finding -Category 'PrivilegedMember' `
                    -SamAccountName $member.SamAccountName -Name $member.Name `
                    -Enabled $null -LastLogonDate $null `
                    -Details "Member of '$groupName' (via member) [could not resolve account details]" `
                    -DistinguishedName $member.DistinguishedName))
            }
        }
        else {
            # Computer or other object sitting in a privileged group, still worth listing.
            $findings.Add((New-Finding -Category 'PrivilegedMember' `
                -SamAccountName $member.SamAccountName -Name $member.Name `
                -Enabled $null -LastLogonDate $null `
                -Details "Member of '$groupName' (via member, $($member.objectClass))" `
                -DistinguishedName $member.DistinguishedName))
        }
    }

    # Primary group members 
    # Get-ADGroupMember does NOT return users whose *primary group* is this group.
    # Setting a primary group to Domain Admins is a known trick to hide privileged
    # access, so we check primaryGroupID directly. Only real domain groups can be a
    # primary group — the S-1-5-32 built-ins (Administrators, etc.) can't, so skip them.
    if ($group.SID.Value -notlike 'S-1-5-32-*') {
        $groupRid = ($group.SID.Value -split '-')[-1]
        try {
            $primaryMembers = Get-ADUser -LDAPFilter "(primaryGroupID=$groupRid)" `
                -Properties Enabled, LastLogonDate, DisplayName -ErrorAction Stop
        }
        catch {
            Write-Warning "Couldn't check primary-group members for '$groupName': $($_.Exception.Message)"
            $primaryMembers = @()
        }

        foreach ($pm in $primaryMembers) {
            if ($seen.Contains($pm.SID.Value)) { continue }  # already counted as a normal member
            $privCount++
            $findings.Add((Add-PrivFinding -AdUser $pm -GroupName $groupName -Via 'primary group'))
        }
    }
}

# Check 4: account-config weaknesses 
# Attack surface findings on enabled accounts. Each one is a UAC flag or an attribute
# read straight off the user object we already pulled, no extra queries. An account
# can trip more than one, and each gets its own row.
$weakCount = 0
foreach ($user in $allUsers | Where-Object { $_.Enabled }) {
    $name = Get-FriendlyName $user

    if ($user.PasswordNeverExpires) {
        $weakCount++
        $findings.Add((New-Finding -Category 'PwdNeverExpires' `
            -SamAccountName $user.SamAccountName -Name $name `
            -Enabled $user.Enabled -LastLogonDate $user.LastLogonDate `
            -Details 'Password set to never expire' `
            -DistinguishedName $user.DistinguishedName))
    }

    if ($user.PasswordNotRequired) {
        $weakCount++
        $findings.Add((New-Finding -Category 'PwdNotRequired' `
            -SamAccountName $user.SamAccountName -Name $name `
            -Enabled $user.Enabled -LastLogonDate $user.LastLogonDate `
            -Details 'Account can have an empty password (PASSWD_NOTREQD)' `
            -DistinguishedName $user.DistinguishedName))
    }

    if ($user.DoesNotRequirePreAuth) {
        $weakCount++
        $findings.Add((New-Finding -Category 'NoPreAuth' `
            -SamAccountName $user.SamAccountName -Name $name `
            -Enabled $user.Enabled -LastLogonDate $user.LastLogonDate `
            -Details 'Kerberos pre-auth disabled - AS-REP roastable' `
            -DistinguishedName $user.DistinguishedName))
    }

    # A user object (not a computer) carrying an SPN is the Kerberoasting target.
    if ($user.ServicePrincipalName -and $user.ServicePrincipalName.Count -gt 0) {
        $weakCount++
        $spns = ($user.ServicePrincipalName -join ', ')
        $findings.Add((New-Finding -Category 'KerberoastableSPN' `
            -SamAccountName $user.SamAccountName -Name $name `
            -Enabled $user.Enabled -LastLogonDate $user.LastLogonDate `
            -Details "User account has SPN(s) - crackable offline: $spns" `
            -DistinguishedName $user.DistinguishedName))
    }
}

# Sort worst-first so the CSV and console both lead with what matters.
$sevRank = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$sorted  = @($findings | Sort-Object @{ Expression = { $sevRank[$_.Severity] } }, Category, Name)

# --- CSV report ---
if ($sorted.Count -gt 0) {
    $sorted | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
}
else {
    # Still write a header-only file so anything downstream doesn't break.
    '"Severity","Category","SamAccountName","Name","Enabled","LastLogonDate","Details","Reference","DistinguishedName"' |
        Out-File -FilePath $OutputPath -Encoding UTF8
}

# --- HTML report ---
# Self-contained (inline CSS), severity-colored, with summary tiles up top. Handy for
# sharing or screenshotting without making someone open a spreadsheet.
function Write-HtmlReport {
    param(
        [object[]]$Findings,
        [string]$Path,
        [string]$Domain,
        [int]$UsersExamined,
        [int]$InactiveDays
    )

    # Minimal HTML-encode so account names / details with & < > don't break the markup.
    function Enc {
        param([string]$s)
        if ($null -eq $s) { return '' }
        $s -replace '&', '&amp;' -replace '<', '&lt;' -replace '>', '&gt;'
    }

    $sevColors = @{ High = '#c0392b'; Medium = '#d68910'; Low = '#7f8c8d'; Info = '#95a5a6' }
    $counts = @{}
    foreach ($s in 'High', 'Medium', 'Low', 'Info') {
        $counts[$s] = ($Findings | Where-Object { $_.Severity -eq $s }).Count
    }

    $rows = foreach ($f in $Findings) {
        $color = $sevColors[$f.Severity]; if (-not $color) { $color = '#95a5a6' }
        @"
      <tr>
        <td><span class="sev" style="background:$color">$(Enc $f.Severity)</span></td>
        <td>$(Enc $f.Category)</td>
        <td class="mono">$(Enc $f.SamAccountName)</td>
        <td>$(Enc $f.Name)</td>
        <td>$(Enc $f.Details)</td>
        <td class="ref">$(Enc $f.Reference)</td>
      </tr>
"@
    }

    $generated = Get-Date -Format 'yyyy-MM-dd HH:mm'
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AD Access-Hygiene Audit - $(Enc $Domain)</title>
<style>
  body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; background: #f4f6f8; color: #1c2733; }
  header { background: #1f3a5f; color: #fff; padding: 24px 32px; }
  header h1 { margin: 0 0 4px; font-size: 20px; }
  header .meta { font-size: 13px; opacity: .85; }
  .tiles { display: flex; gap: 16px; padding: 24px 32px 0; flex-wrap: wrap; }
  .tile { background: #fff; border: 1px solid #e1e6ea; border-radius: 8px; padding: 14px 18px; min-width: 110px; }
  .tile .n { font-size: 24px; font-weight: 600; }
  .tile .l { font-size: 12px; color: #6b7785; text-transform: uppercase; letter-spacing: .04em; }
  table { width: calc(100% - 64px); margin: 24px 32px 40px; border-collapse: collapse; background: #fff; box-shadow: 0 1px 3px rgba(0,0,0,.08); }
  th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid #eceff1; font-size: 13px; vertical-align: top; }
  th { background: #1f3a5f; color: #fff; }
  tr:nth-child(even) td { background: #fafbfc; }
  .sev { color: #fff; padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; }
  .mono { font-family: Consolas, monospace; }
  .ref { color: #556; font-size: 12px; }
  footer { padding: 0 32px 32px; color: #8a97a3; font-size: 12px; }
</style>
</head>
<body>
<header>
  <h1>AD Access-Hygiene Audit</h1>
  <div class="meta">Domain: $(Enc $Domain) &nbsp;|&nbsp; Generated: $generated &nbsp;|&nbsp; Inactivity threshold: $InactiveDays days &nbsp;|&nbsp; Read-only</div>
</header>
<div class="tiles">
  <div class="tile"><div class="n">$UsersExamined</div><div class="l">Users examined</div></div>
  <div class="tile"><div class="n">$($Findings.Count)</div><div class="l">Total findings</div></div>
  <div class="tile"><div class="n" style="color:#c0392b">$($counts['High'])</div><div class="l">High</div></div>
  <div class="tile"><div class="n" style="color:#d68910">$($counts['Medium'])</div><div class="l">Medium</div></div>
  <div class="tile"><div class="n" style="color:#7f8c8d">$($counts['Low'])</div><div class="l">Low</div></div>
</div>
<table>
  <thead>
    <tr><th>Severity</th><th>Category</th><th>Account</th><th>Name</th><th>Details</th><th>Reference</th></tr>
  </thead>
  <tbody>
$($rows -join "`n")
  </tbody>
</table>
<footer>Generated by Invoke-ADAudit.ps1 - read-only AD access-hygiene audit. Framework references are indicative mappings (MITRE ATT&CK / NIST 800-53), not a formal compliance assessment.</footer>
</body>
</html>
"@

    $html | Out-File -FilePath $Path -Encoding UTF8
}

if (-not $NoHtml) {
    $htmlPath = [System.IO.Path]::ChangeExtension($OutputPath, '.html')
    try { $domain = (Get-ADDomain).DNSRoot } catch { $domain = $env:USERDNSDOMAIN }
    Write-HtmlReport -Findings $sorted -Path $htmlPath -Domain $domain `
        -UsersExamined $allUsers.Count -InactiveDays $InactiveDays
}

# --- Console summary ---
Write-Host ("=" * 60)
Write-Host "  AD Access-Hygiene Audit Summary" -ForegroundColor Cyan
Write-Host ("=" * 60)
Write-Host ("  Users examined            : {0}" -f $allUsers.Count)
Write-Host ("  Stale (enabled, inactive) : {0}" -f $staleCount) -ForegroundColor Yellow
Write-Host ("  Disabled accounts         : {0}" -f $disabledCount) -ForegroundColor Yellow
Write-Host ("  Privileged memberships    : {0}" -f $privCount) -ForegroundColor Yellow
Write-Host ("  Config weaknesses         : {0}" -f $weakCount) -ForegroundColor Yellow
# Wrap in @() so a zero match result counts as 0, not 1 ($null/.Count trap).
$highList = @($sorted | Where-Object { $_.Severity -eq 'High' })
Write-Host ("  High-severity findings    : {0}" -f $highList.Count) -ForegroundColor Red

# Lead the reader straight to the high-severity stuff.
if ($highList) {
    Write-Host "`n  High-severity findings:" -ForegroundColor Red
    foreach ($h in $highList) {
        Write-Host ("    - [{0}] {1}: {2}" -f $h.Category, $h.SamAccountName, $h.Details)
    }
}

Write-Host ("`n  CSV report : {0}" -f (Resolve-Path $OutputPath))
if (-not $NoHtml) { Write-Host ("  HTML report: {0}" -f (Resolve-Path $htmlPath)) }
Write-Host ("=" * 60)