# IRP-DependencyCVE-OnCall: Software Dependency Vulnerability (CVE) in a Container Image

**Status:** 
**Full technical playbook:** IRP-DependencyCVE (link) - use it when this doc's simple path doesn't cover your case
**Audience:** Product / on-call responders, no security background assumed

---

## Overview

A third-party library packaged into one of your service's container images has a known security vulnerability (a CVE). Amazon Inspector finds it by scanning images in ECR and reports the affected package, its installed version, and the version that fixes it (if one exists).

The library is almost always a **transitive dependency** - something pulled in by a framework or SDK you use, not declared directly by your app. That's why the fix is usually a version bump somewhere upstream of what you wrote, not a code change.

### Out of scope
- **OS/base-image CVEs** (e.g. `glibc`, `openssl` from the Linux layer) - fixed by updating the base image, not the dependency tree.
- **Misconfigurations** (open S3 bucket, open security group) - different finding source, different playbook.
- **First-party code issues** (hardcoded secrets, injection flaws) - fixed in your own source directly.

### Key fields on the finding
- **Affected package** - installed version vs. fixed version (`None available` if no fix exists yet)
- **Fix Available** - YES / NO / PARTIAL
- **Exploit Available** - YES / NO
- **CVSS** and **EPSS**, score
- **Whether the image is actually deployed** (running ECS tasks / EKS pods) and whether that service is internet-facing

---

## Severity: Track / Attend / Act

| Label | Criteria | What it means for you |
|---|---|---|
**Act** | High CVSS, known exploit exists (or high EPSS), and the image is **deployed and internet-facing**. | Real, current risk. Apply the remediation immediately - don't let it sit. |
| **Attend** | Deployed service, no known exploit yet, but the vulnerable code path is plausibly reachable. | Real risk. Apply the remediation on an urgent basis - prioritize above normal backlog work. |
| **Track** | Image is internal-only, the vulnerable path isn't reachable, or the image isn't deployed anywhere at all. | Low risk right now. Apply the fix as part of your normal working cadence. |

A high CVSS score alone doesn't make something Act - a critical CVE on an image nobody runs is genuinely less urgent than a high CVE on something internet-facing. Exposure is what moves it between these three, not the raw score.

If `Fix Available` is `NO` or `PARTIAL` - skip straight to Escalate vs. Resolve below. There may be no simple fix path available yet, regardless of label.

---

## Read the Ticket

Before doing anything, confirm you understand what's been handed to you:

- [ ] Read all the fields on the ticket — CVE, Scope, Impact, Version, Exploitable, Source, Remediation.
- [ ] Note the Track/Attend/Act label.
- [ ] If the Remediation section gives specific steps (a file to change, a version to set), that's what you'll follow in Eradicate & Recover below.
- [ ] If anything is marked open/unconfirmed by Security (like an exploitability check still pending), don't treat it as resolved — proceed based on the label as given.

> If there's any sign of **active** exploitation beyond what's in the ticket, stop — this is no longer routine remediation. Escalate as an incident immediately.

---

## Eradicate & Recover (apply the remediation)

**Reading the remediation instructions.** Security's fix instructions usually take one of a few forms - here's what each looks like in practice, using the Jetty example ("Force it via a `resolutionStrategy` override in `build.gradle.kts`, then rebuild and redeploy"):

- **"Bump the version"** - a direct dependency declaration exists; change the version number where it's declared.
- **"Override a framework property"** - a framework (e.g. Spring Boot) manages the version via a named property; set that property to the required version.
- **"Force it via a resolutionStrategy override"** (the Jetty case) - no direct dependency line exists to edit, because it's transitive; add a rule in your build file that forces every resolution of that library to the required version, regardless of which upstream dependency requests an older one.
- **"Regenerate the lockfile"** - after any version change, if your project uses a lockfile, it must be regenerated or the build keeps resolving the old, locked version. If the ticket doesn't mention this but you know your repo has a lockfile, do it anyway.

If the remediation field doesn't clearly match one of these, or references something (a file, a config block) that doesn't exist in your repo, escalate - don't guess.

**Steps:**

1. Implement exactly what the Remediation field describes.
2. Open a PR, tag your normal reviewers - don't push directly to a service you don't own.
3. Push it through your team's normal release process.
4. Confirm the finding clears on Inspector's next scan.
---

## Post-fix

- Note what changed and the new version somewhere visible (ticket, changelog - whatever your team already uses).
- If you suspect the same CVE affects other services (shared base image, common internal library), flag it to Platform - fixing your own instance doesn't fix theirs.
- If anything in this playbook was unclear or didn't match what you actually encountered, that's useful feedback for revising it - real triage friction is exactly what Security needs to hear to improve this doc.

---

## Revision History

| Version | Date | Author | Change Summary |
|---|---|---|---|
| 1.0 | 2026-08-26 | *(Author)* | Initial on-call triage template for Software Dependency CVE findings, condensed from the full IRP-DependencyCVE playbook for a non-security audience. |