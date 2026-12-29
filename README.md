# AD Access-Hygiene Audit — PowerShell

A read-only audit of Active Directory for the accounts an access review cares about. It runs from a domain-joined machine, reads every user once, and reports the stale, disabled, and privileged accounts to a CSV and a console summary. It never changes the directory — every call is a `Get-*`, so nothing gets set, disabled, or removed.

I built it to practice the identity hygiene checks that show up in real access reviews, and to have one repeatable pass over my lab domain instead of clicking through Users and Computers by hand.

## How to run it

```
.\Invoke-IAMAudit.ps1                                                  # 90-day threshold, timestamped CSV in the current folder
.\Invoke-IAMAudit.ps1 -InactiveDays 60                                 # tighter staleness threshold
.\Invoke-IAMAudit.ps1 -OutputPath .\audit.csv                          # name the output file
.\Invoke-IAMAudit.ps1 -SearchBase "OU=Finance,DC=studentlab,DC=local"  # scope to one OU
```

It needs the ActiveDirectory module (RSAT) and rights to read AD; a normal domain user can read most of what it looks at. The script checks for the module on startup and prints the install command if it's missing.

The parameters, in full:

| Parameter | Default | What it does |
| --- | --- | --- |
| `InactiveDays` | 90 | days without a logon before an enabled account counts as stale |
| `PrivilegedGroups` | the seven high-rights groups | which groups to enumerate |
| `OutputPath` | timestamped file in the current folder | where the CSV goes |
| `SearchBase` | whole domain | optional OU to scope the user checks to |

## What it checks

| # | Check | What it flags | Category |
| --- | --- | --- | --- |
| 1 | Stale accounts | enabled but no logon in InactiveDays, or never logged on at all | `Stale-Inactive`, `Stale-NeverLoggedOn` |
| 2 | Disabled accounts | disabled but still sitting in the directory | `Disabled` |
| 3 | Privileged membership | everyone in the admin groups, resolved through nesting, with disabled or stale members flagged | `PrivilegedMember` |
| 4 | Primary-group members | privileged users that standard enumeration misses | `PrivilegedMember` |

Brand-new accounts that simply haven't been used yet are skipped from the stale check, so a new hire doesn't show up as a finding on their first day.

### How the primary-group check works

`Get-ADGroupMember` does not return a user whose *primary group* is set to the group you're asking about. Primary group membership is stored as a RID on the user, not as a member entry on the group, so an account can sit in Domain Admins without ever appearing in its member list. It's a known way to hide privileged access. After reading each group's normal members, the tool pulls the group's RID off its SID and queries `primaryGroupID` directly to catch anyone hiding there, skipping the built-in `S-1-5-32` groups since those can't be a primary group anyway. Anyone found this way is deduped against the normal members so no account is counted twice.

## Output

One CSV, one row per finding, the same columns across every check:

```
Category, SamAccountName, Name, Enabled, LastLogonDate, Details, DistinguishedName
```

Then a console summary with the counts and a short list of the privileged accounts that are disabled or stale — the findings worth looking at first. If a run turns up nothing, it still writes a header-only CSV so anything reading the file downstream doesn't break on empty input.

## A note on timing

Staleness is measured against `LastLogonDate`, the replicated attribute, which can lag real activity by up to about two weeks. That's fine for a hygiene review. Exact logon times would mean querying every domain controller and taking the latest, which this tool doesn't do on purpose — it keeps the run to a single pass.

## Roadmap

| Next | What it adds |
| --- | --- |
| On-prem hardening checks | password-never-expires, password-not-required, Kerberos pre-auth disabled (AS-REP roastable), SPNs on user accounts (Kerberoastable) — attack-surface findings, all local attribute reads |
| JSON output and severity | a `-Format JSON` switch and a severity per finding, so it can feed a pipeline instead of just a spreadsheet |
| Remediation notes | a short "what to do about it" per finding, not just the flag |
| Entra ID (Microsoft Graph) | stale and guest accounts, accounts without MFA registered, and risky sign-ins in the cloud directory — the main next milestone |

## Status

Runs clean against a single domain lab. it reads AD, writes a CSV, and prints a summary, and that's all it does.