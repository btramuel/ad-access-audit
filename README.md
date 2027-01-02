# AD Access-Hygiene Audit — PowerShell

A read-only audit of Active Directory for the accounts an access review cares about. It runs from a domain-joined machine, reads every user once, and reports the stale, disabled, over-privileged, and misconfigured accounts three ways: a console summary, a CSV, and a styled HTML report. Every finding is scored by severity and tagged with a MITRE ATT&CK technique and/or NIST 800-53 control. It never changes the directory — every call is a `Get-*`, so nothing gets set, disabled, or removed.

I built it to practice the identity-hygiene and attack-surface checks that show up in real access reviews, and to have one repeatable pass over my lab domain instead of clicking through Users and Computers by hand.

## How to run it

```
.\Invoke-ADAudit.ps1                                                  # 90-day threshold; CSV + HTML in the current folder
.\Invoke-ADAudit.ps1 -InactiveDays 60                                 # tighter staleness threshold
.\Invoke-ADAudit.ps1 -OutputPath .\audit.csv                         # name the output file (the HTML gets the same name)
.\Invoke-ADAudit.ps1 -SearchBase "OU=Finance,DC=studentlab,DC=local"  # scope to one OU
.\Invoke-ADAudit.ps1 -NoHtml                                          # skip the HTML report, CSV only
```

It needs the ActiveDirectory module (RSAT) and rights to read AD; a normal domain user can read most of what it looks at. The script checks for the module on startup and prints the install command if it's missing.

The parameters, in full:

| Parameter | Default | What it does |
| --- | --- | --- |
| `InactiveDays` | 90 | days without a logon before an enabled account counts as stale |
| `PrivilegedGroups` | the seven high-rights groups | which groups to enumerate |
| `OutputPath` | timestamped file in the current folder | where the CSV goes; the HTML report is written next to it |
| `SearchBase` | whole domain | optional OU to scope the user checks to |
| `NoHtml` | off | skip the HTML report and only write the CSV |

## What it checks

| # | Check | What it flags | Severity | Category |
| --- | --- | --- | --- | --- |
| 1 | Stale accounts | enabled but no logon in `InactiveDays`, or never logged on at all | Medium | `Stale-Inactive`, `Stale-NeverLoggedOn` |
| 2 | Disabled accounts | disabled but still sitting in the directory | Low | `Disabled` |
| 3 | Privileged membership | everyone in the admin groups, resolved through nesting **and** primary-group; disabled or stale members bumped to High | Medium / High | `PrivilegedMember` |
| 4 | Password never expires | account password set to never expire | Medium | `PwdNeverExpires` |
| 5 | Password not required | account can have an empty password | High | `PwdNotRequired` |
| 6 | No Kerberos pre-auth | AS-REP roastable — hash crackable offline | High | `NoPreAuth` |
| 7 | Kerberoastable SPN | user account carrying an SPN — ticket crackable offline | High | `KerberoastableSPN` |

Brand-new accounts that simply haven't been used yet are skipped from the stale check, so a new hire doesn't show up as a finding on their first day. Checks 4–7 run against enabled accounts only, and an account can trip more than one (each gets its own row).

### How the primary-group check works

`Get-ADGroupMember` does not return a user whose *primary group* is set to the group you're asking about. Primary group membership is stored as a RID on the user, not as a member entry on the group, so an account can sit in Domain Admins without ever appearing in its member list. It's a known way to hide privileged access. After reading each group's normal members, the tool pulls the group's RID off its SID and queries `primaryGroupID` directly to catch anyone hiding there, skipping the built-in `S-1-5-32` groups since those can't be a primary group anyway. Anyone found this way is deduped against the normal members so no account is counted twice.

## Severity and framework mapping

Every finding carries a severity — High, Medium, or Low — and an indicative reference: a MITRE ATT&CK technique and/or NIST 800-53 control. Output is sorted worst-first so all three formats lead with what matters, and a privileged account that's also disabled or stale is bumped to High. The references are pointers to help a reviewer place each finding — they're indicative mappings, not a formal compliance assessment.

## Output

Three outputs, all from a single read-only pass:

- **Console summary** — counts per check, with the high-severity findings called out in red.
- **CSV** — one row per finding, same columns across every check:
  ```
  Severity, Category, SamAccountName, Name, Enabled, LastLogonDate, Details, Reference, DistinguishedName
  ```
  A run that turns up nothing still writes a header-only CSV so anything reading it downstream doesn't break on empty input.
- **HTML report** — a self-contained, severity-colored page written next to the CSV (same name, `.html` extension). Summary tiles at the top and a findings table with the framework column. `-NoHtml` skips it.

## A note on timing

Staleness is measured against `LastLogonDate`, the replicated attribute, which can lag real activity by up to about two weeks. That's fine for a hygiene review. Exact logon times would mean querying every domain controller and taking the latest, which this tool doesn't do on purpose — it keeps the run to a single pass.

## Roadmap

| Next | What it adds |
| --- | --- |
| Exclusion / allowlist | tag expected built-ins and service accounts so the real signal isn't drowned by known-good noise |
| JSON output | a `-Format JSON` switch so findings can feed a SOC pipeline, not just a spreadsheet |
| Remediation notes | a short "what to do about it" per finding, not just the flag |
| Entra ID (Microsoft Graph) | stale and guest accounts, accounts without MFA, and risky sign-ins in the cloud directory — the main cloud milestone |

## Status

Runs clean against a single-domain lab. Four check areas (stale, disabled, privileged membership, account-config weaknesses) across seven checks, with severity scoring and MITRE ATT&CK / NIST 800-53 mapping, and console, CSV, and HTML output. Read-only by design: it reads AD, writes the reports, and prints a summary, and that's all it does.
