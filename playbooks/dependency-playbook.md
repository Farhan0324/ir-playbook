# IRP-DependencyCVE-OnCall: Software Dependency Vulnerability (CVE) in a Container Image

**Status:** Draft - pending Security review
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
| **Act** | High CVSS, known exploit exists (or high EPSS), and the image is **deployed and internet-facing**. | Real, current risk. Fix on priority - don't let this sit. |
| **Attend** | Deployed service, no known exploit yet, but the vulnerable code path is plausibly reachable. | Real risk, not urgent yet. Fix in your normal working cadence. |
| **Track** | Image is internal-only, the vulnerable path isn't reachable, or the image isn't deployed anywhere at all. | Low risk right now. No action needed - just be aware it's there. |

A high CVSS score alone doesn't make something Act - a critical CVE on an image nobody runs is genuinely less urgent than a high CVE on something internet-facing. Exposure is what moves it between these three, not the raw score.

If `Fix Available` is `NO` or `PARTIAL` - skip straight to Escalate vs. Resolve below. There may be no simple fix path available yet, regardless of label.

---

## Detect & Analyze (triage the finding)

- [ ] Read the finding: CVE ID, affected package, installed vs. fixed version, Fix Available, Exploit Available, CVSS/EPSS.
- [ ] Confirm exposure: is the image actually deployed, and if so, is the service internet-facing or internal?
- [ ] Set the label using the table above.

> If there's any sign of **active** exploitation (not just a theoretical exploit existing, but actual anomalous activity), stop - this is no longer routine triage. Escalate as an incident immediately, don't work it as a normal finding.

You don't need to trace the full dependency tree or read a lockfile at this stage - that level of detail only matters if you're doing the fix yourself and it turns out not to be a simple version bump.

---

## Escalate vs. Resolve

**Resolve it yourself if:**
- Fix Available is `YES`,
- You own the repository that builds the image, and
- The fix is contained to your own build (a version override, a forced version, or a lockfile regeneration) - see Eradicate & Recover below for how to work through each case.

**Escalate/hand off if:**
- The finding is **Act**-level, or there's any sign of active exploitation
- Fix Available is `NO` or `PARTIAL` - there may need to be an interim mitigation instead of a patch
- The vulnerable library comes from a **shared base image or a common internal library** used by other services - fix it once, centrally, rather than patching your service alone
- You can't identify which repository builds the image, or it's archived
- The dependency needs credentials to resolve (e.g. a private internal package registry) and you don't have them set up

In any of these cases, this is the correct outcome - not a failure of triage. Hand it off to the right team (below) rather than trying to force it through yourself.

---

## Escalation Path

| Trigger | Escalate to | How | Expected response |
|---|---|---|---|
| **Act**-level finding, or any sign of active exploitation | Security Team | - | - |
| Fix Available is `NO` or `PARTIAL` | Security Team | - | - |
| Same CVE affects multiple services / traces to a shared base image or common library | Team | - | - |
| Can't identify the build repo, or it's archived | Security Team | - | - |
| Fix requires credentials for a private/internal package registry you don't have, or the dependency tree doesn't resolve as expected | Platform Team | - | - |


---

## Contain (only if actively exploitable)

Only relevant if the finding is Act-level **and** there's a real, current path for exploitation (internet-facing, reachable code, exploit exists):

- Consider whether a temporary mitigation is warranted while the fix is prepared - e.g. restricting network access to the affected service, disabling the specific vulnerable feature/endpoint, or a WAF rule blocking the exploit pattern.
- Don't apply this lightly - it can affect production traffic. Get sign-off from whoever owns that call before you do it.
- If it's not actively exploitable right now, skip this - go straight to fixing it (below) on the appropriate track.

---

## Eradicate & Recover (finding and applying the fix)

This is where the actual security-specific work happens: finding out *why* the vulnerable version is there, and fixing it at the right layer. How you deploy the fix afterward is just your team's normal release process - push it through however you already ship changes. This section covers what's specific to dependency CVEs, not deployment mechanics.

### Step 1 - Find the repository that builds the image

The image name in the finding usually matches your GitHub repo name. Confirm it by checking for a `Dockerfile` and a CI workflow that builds and pushes to that image path.

### Step 2 - Find out where the vulnerable library actually comes from

The library is almost always **transitive** - nothing in your project declares it directly - so you need your build tool to show you the dependency tree, not just search your own code for it.

**If your project uses Gradle:**
```bash
./gradlew dependencies --configuration runtimeClasspath | grep -i <library-name>
./gradlew dependencyInsight --dependency <library-name> --configuration runtimeClasspath
```
The first command finds it in the tree. The second shows **every path** it comes in through - a library can be pulled in by more than one parent (e.g. an AWS SDK client *and* a web framework), and the fix needs to cover all of them, not just the first one you spot.

**If your project uses Maven:**
```bash
mvn dependency:tree -Dincludes=<group>:<artifact>
```

**If your project uses pip/Python:**
```bash
pip show <package>              # confirms installed version, and immediate parents (Required-by)
pip install pipdeptree
pipdeptree -r -p <package>      # full reverse chain - every path to this package
```

Read the output bottom-up: the library itself, then each parent above it, up to something you actually declared. Note two things: the **currently resolved version**, and **what's controlling it** - a hard version pin, a lockfile, or a framework setting it for you.

> If the library doesn't show up in your language's dependency tree at all, don't assume it's a false positive yet - it may be installed as an OS-level package (e.g. via `apt`/`apk` in the Dockerfile) rather than a language package. Check inside the built image (`docker run --rm <image> dpkg -l | grep <package>`) before ruling it out. If it's genuinely present at the OS layer, this isn't a dependency-CVE fix anymore - route it to the base-image update process instead.

### Step 3 - Pick the target version

Check the fixed version on the finding against NVD. If several CVEs affect the same library at once, upgrade once to the single **highest** fixed version that clears all of them, rather than patching one CVE at a time.

### Step 4 - Apply the fix at the right layer

Which approach applies depends on what Step 2 showed was controlling the version:

- **A framework is managing the version for you** (e.g. Spring Boot pinning Netty via a `netty.version` property): override that property to the patched version, or upgrade the framework itself to a release that already ships the fix.
- **No single owner - it's just transitive:** force the version for the whole dependency, so every path that pulls it in gets the patched version, not just one.
- **A lockfile is present** (e.g. `gradle.lockfile`): changing the version alone does nothing until you regenerate the lockfile too - this step is easy to miss and silently leaves the old version in place if skipped.
- **It comes from a shared base image or an internal library used by several services:** fix it once at that shared source rather than patching every consuming service individually - flag this to Platform (see Escalation Path) so it's fixed centrally.

### Step 5 - Ship it and verify

- Open a PR, tag your normal reviewers - don't push directly to a service you don't own.
- Push it through your team's normal release process.
- Confirm the resolved version updated (re-run the Step 2 command - every affected path should now show the patched version).
- Confirm the finding clears on Inspector's next scan.

If at any point the fix isn't a clean version change - the dependency won't resolve, credentials are needed for a private package registry, or you're unsure which of the above patterns applies - that's the signal to escalate to Platform (see Escalation Path) rather than guess. The full technical playbook covers these cases in more depth.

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