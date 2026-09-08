---
description: Incident response playbook for software dependency vulnerabilities (CVEs) in container images. Use this skill when responding to an Amazon Inspector or AWS Security Hub finding that reports a vulnerable third-party library (a CVE) in an Amazon ECR container image, a package vulnerability finding, a transitive dependency vulnerability, a Dependabot dependency alert, an outdated library flagged CRITICAL or HIGH, or any scenario involving patching a vulnerable software dependency (for example Netty, Log4j, Jackson, Spring, or an AWS SDK component) in a built application image. Covers tracing the vulnerable library to its source repository, applying the version fix (property override, force resolution, or lockfile regeneration), and confirming the finding clears.
---

# Playbook: Software Dependency CVE in a Container Image

## Incident Type
Software Dependency Vulnerability - When a third-party library packaged inside a container image is reported as vulnerable (a CVE) by Amazon Inspector and surfaced in AWS Security Hub. The vulnerable library is commonly a transitive dependency pulled in by an upstream framework, SDK, or shared internal library, so its version is controlled by a build-tool dependency manager rather than declared directly. This requires tracing the library to the build repository and pinning a patched version.

## Action gates

Part 1 and Part 5 are read-only: reading findings, locating the image, searching for the build repository, resolving the dependency tree, sweeping for the same CVE elsewhere. Execute those freely.

**Parts 2, 3 and 4 change something** — a repository, an image, a running service, or live traffic. Before each: state what you are about to do, show the exact command or diff, say what it may break and whether it is reversible, then ask and wait. Silence is not consent, and one approval covers one action, not a batch.

Two things here are never yours to decide, regardless of how clear the fix looks: **pushing into a service you do not own** (open a PR, let the owning team release it) and **a change at a shared layer** — a shared base image, a common internal library, a framework BOM — which patches every consumer at once and forces every consumer to rebuild. Name that blast radius when you ask.

## Quick Reference

| Phase | Key Action | Verification |
|-------|------------|--------------|
| Evidence | Read the finding; find the image, build repo, and the library's source | CVE, installed vs fixed version, image digest, build repo, and dependency parent(s) documented |
| Contain | Assess exposure; apply interim mitigation only if actively exploitable | Blast radius scoped; mitigation in place only if needed; image preserved |
| Eradicate | Pin the library to a patched version at its source | Resolved dependency tree shows the patched version everywhere |
| Recover | Rebuild, redeploy, rescan | New image deployed; Inspector finding transitions to resolved |
| Post-Incident | Document, check for systemic spread, improve defenses | Shared source addressed; CI scanning / auto-updates in place; playbook updated |

---

## Part 1: Acquire, Preserve, Document Evidence

### 1.1 Identify the Alert Source

Common sources for a dependency CVE:
- **Amazon Inspector** package vulnerability finding on an `AwsEcrContainerImage` resource
- **AWS Security Hub** aggregated Inspector finding (ProductName `Inspector`)
- **GitHub Dependabot** dependency alert for the same CVE (independent of AWS; useful for cross-checking)
- **External notification** (upstream advisory, security release)

> Security Hub aggregates findings; a dependency CVE almost always originates in **Amazon Inspector**. Confirm the originating product first. Inspector Code Security (source-repository SAST/SCA) findings do **not** flow to Security Hub - only the ECR image package-vulnerability findings do.

### 1.2 Read the Finding

Record the fields that drive every later decision:
- **CVE ID** (`Id`) - the vulnerability identifier.
- **Affected package** with **Installed version** and **Fixed version** (`FixedInVersion`); `None available` means no fix is published yet.
- **Fix Available** (`FixAvailable`) - `YES` / `NO` / `PARTIAL`.
- **Exploit Available** (`ExploitAvailable`) - `YES` / `NO` (known public exploit exists; not a statement that it is being used against you).
- **CVSS** (`Cvss`) and **EPSS** (`EpssScore`) - impact and likelihood.
- **Affected resource** - ECR repository, image **digest**, account, Region.

**Identify which AWS account the finding belongs to before going further.** The account ID on the finding is not always the account you're viewing it from - Security Hub commonly aggregates findings from member accounts into a delegated admin account, so the account shown is the *owning* account, not the one you're logged into. Cross-check it against your account inventory to identify the environment and owning team - this determines which credentials/role to use, and whether this is a cross-account finding, which changes the approach in 1.4 below.

Cross-check the fixed version against NVD, which lists vulnerable version *ranges*. If several CVEs affect the same library, select the single **highest** fixed version that clears all of them.

> **Warning:** If there is any sign of active exploitation (a correlated GuardDuty finding, anomalous activity on the resource), stop treating this as routine patching and escalate to the incident-response process. Return here only once the incident is contained.

### 1.3 Identify the Image

In ECR, locate the image by its **digest** (`sha256:…` - exact, whereas a tag can move). Record:
- The image **tag(s)** - often a version or a Git commit SHA.
- The **pushed date** and, from Inspector's runtime mapping, how many **ECS tasks / EKS pods** run the image - i.e. whether it is actually deployed or just sitting in the registry.

### 1.4 Find the Build Repository

The image's repository name often maps directly to the service, so search for it by name first. Name search fails or is ambiguous often enough for **Lambda functions and cross-account findings** that you should treat the fallbacks below as expected, not exotic.

**For an orchestration/workflow-platform image reported as vulnerable, determine which component this is before searching for a repo.** These platforms have two categories of image: the **platform instance itself** (owned and upgraded by the platform team) and **pipeline/job images** built and deployed on top of the platform by an individual team. Answer this first - it decides the owning team, the build repository, and the remediation path below.

- [ ] Is the image referenced by a pinned digest, or by a mutable tag (e.g. `latest`)?
- [ ] Is this image actually running as a deployed service, or only sitting in the registry unused?
- [ ] When was this pipeline/image last rebuilt?

- **Search by name** for the service/repository name from the ECR path in the finding.
- **Confirm** the repository builds the image - check for a `Dockerfile` and a CI workflow that pushes to the ECR path from the finding. Also confirm the repo is not archived - if it is, see 3.4 before proceeding.
- **Fallback for a container-image resource:** OCI labels `org.opencontainers.image.source` (repo URL) and `org.opencontainers.image.revision` (Git commit), or search the image tag as a Git SHA across the org.
- **Fallback for a Lambda function or any resource without a container image:** the methods above don't apply since there's no image to read a label or tag from - trace it via its CloudFormation stack instead (the deploying stack's template/resources typically reference the source repo or pipeline).

Document the **owning team** and the **build repository**.

### 1.5 Trace the Vulnerable Dependency

The library is almost always a *transitive* dependency, so resolve the tree locally to see the installed version and every parent that pulls it in.

```bash
# Clone the build repo
git clone https://github.com/<org>/<repo>.git
cd <repo>

# Confirm the JDK (typically 17 or 21 for Kotlin/Java)
java -version

# List modules (multi-module projects); no prefix needed if single-module
grep include settings.gradle.kts

# Print the tree and filter for the library
./gradlew dependencies --configuration runtimeClasspath | grep -i <artifact>

# Show every path to the library and which version wins
./gradlew dependencyInsight --dependency <artifact> --configuration runtimeClasspath
```

> **Warning:** Let the build finish - do not interrupt it. The first run downloads dependencies and can take a few minutes.

Reading the `dependencyInsight` output (bottom-up: the library first, then its parents), note three things:
1. **Resolved version** - the number after the artifact, plus any `-> x.y.z` override arrow. This is the current version to compare against the fix.
2. **Parent(s)** - the library can enter through more than one parent (for example, a web framework *and* an SDK). `dependencyInsight` shows all paths; a grep of the tree can hide a second path.
3. **How the version is controlled** - a `strictly <version>` constraint (hard pin), a `dependency was locked to version` note (a **lockfile** is in use), or a framework's dependency management. This determines the fix method.

**(Optional) Private-registry credentials.** If the build fails fetching an internal library (`Could not resolve <internal-package> … maven.pkg.github.com … Username must not be null!`), provide read-only credentials:

```bash
# Find the credential property names the build expects
grep -rn "maven.pkg.github" .
grep -rn "credentials" .

# Create a token with ONLY read:packages scope (no write/admin), short expiry,
# authorized for the org if SSO is enforced. Store it OUTSIDE the repo:
mkdir -p ~/.gradle
# add to ~/.gradle/gradle.properties (property names vary; commonly pkguser / pkgpat):
#   pkguser=<github-username>
#   pkgpat=<personal-access-token>
```

> **Warning:** Treat the token as a password - `read:packages` only, org-scoped, short expiry, kept in `~/.gradle/gradle.properties` outside the repo so it is never committed.

**Python/pip equivalent** (if the build repo is a Python service rather than JVM):

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt   # or the project's actual install method

pip show <package>                        # installed version
pip show <package> | grep Required-by     # immediate parents only

pip install pipdeptree
pipdeptree -r -p <package>                # full reverse dependency chain
```

**Before concluding a package is absent (either ecosystem), check the OS layer.** A package manager showing nothing installed does not mean false positive - the library may be installed as an OS package instead (for example, a Python wrapper depending on a system library pulled in via `apt`/`apk` in the Dockerfile). Reproduce the image build and check:

```bash
docker run --rm <image> dpkg -l | grep -i <package>    # Debian/Ubuntu base
docker run --rm <image> apk info | grep -i <package>   # Alpine base
```

If it's present at the OS layer, this is now an OS/base-image finding - see the playbook's Out of Scope section and route it to the base-image update process instead of closing it here. Only call it a false positive once both layers show the package absent.

### 1.6 Document and Determine Severity

Combine the finding data with the exposure from 1.3 to set a priority. CVSS (impact), EPSS (likelihood), and Exploit Available, weighted by whether the image is actually deployed and internet-facing.

- [ ] **P1** - Critical CVSS, exploit available (or high EPSS), deployed and internet-facing, untrusted input.
- [ ] **P2** - Critical/High CVSS, deployed, reachable code path, no known exploit yet.
- [ ] **P3** - High/Medium CVSS, internal/non-exposed, or code path not reachable.
- [ ] **P4** - Present in ECR but not deployed anywhere, low EPSS.

Record the CVE, installed vs fixed version, image digest, build repo, dependency parent(s), priority, and rationale on the ticket.

---

## Part 2: Contain the Incident

**Goal:** Limit exposure while the fix is prepared. For a dependency CVE, containment is usually scoping and prioritization, not shutdown.

### 2.1 Confirm the Blast Radius

- [ ] **Is it deployed?** Use Inspector's runtime mapping (ECS tasks / EKS pods) to confirm the image is actually running, not just stored.
- [ ] **Where is it exposed?** Internet-facing or internal? Is the vulnerable code path reachable by outside input?
- [ ] **How widespread?** Check whether the same CVE appears on other images or accounts - the same library often lands in several services.

### 2.2 Apply Interim Mitigation (only if actively exploitable)

> ⚠️ **Requires operator confirmation.** A WAF rule, a disabled endpoint or a network restriction affects live traffic and legitimate users.

Apply a temporary guard only when the service is exposed, the vulnerable path is reachable, and an exploit exists. Otherwise, prioritize and go straight to Eradication.

```
Is the service actively exploitable right now?
│
├── YES (internet-facing + reachable vulnerable path + exploit exists)
│     └── Apply interim mitigation AND fast-track the fix
│
└── NO
      └── Skip mitigation; prioritize and proceed to Eradication
```

Options: a WAF rule blocking the exploit pattern, disabling the affected endpoint/feature, or restricting network access.

> **Warning:** Interim mitigations can affect legitimate traffic. Note business impact and get the owning team's sign-off before applying one - it is a stopgap, not the fix.

### 2.3 Preserve Evidence

- [ ] Record the affected image **digest(s)** and **tag(s)** before any rebuild.
- [ ] Export the finding JSON from Inspector / Security Hub.
- [ ] Keep the resolved dependency output (tree and `dependencyInsight`).

> ⚠️ **Never delete the flagged image.** It is the reference for building and verifying the fix, and the record of the state at detection. It is superseded by the new image in Recovery, never removed now. Capture the digest, the tags and the finding JSON *before* anything is rebuilt.

---

## Part 3: Eradicate the Incident

**Goal:** Move the vulnerable library to a patched version at its source.

### 3.1 Root Cause Identification

Identify why the vulnerable version was present (from the trace in Part 1):
- A **transitive dependency** pulled in by a framework, SDK, or shared library.
- A **framework BOM** setting the version (e.g. Spring Boot's `netty.version`) at an old patch level.
- A **lockfile** (`gradle.lockfile`) freezing the version until regenerated.
- A **shared base image or common library** carrying the version into many services.
- **An unpinned image reference in a pipeline/build definition** - a mutable tag (e.g. `latest`) gives no signal when the upstream image changes, so nothing ever triggers a rebuild; the image only updates incidentally, when unrelated code changes happen to trigger a new deployment.
- **A rebuilt image that was never redeployed** - pushing a new image to the registry doesn't by itself update a running service. Confirm the service actually picked it up.

### 3.2 Choose the Target Version

Pick the version from the finding and NVD cross-check. If several CVEs affect the library, choose the single **highest** fixed version that clears all of them.

### 3.3 Apply the Fix

> ⚠️ **Requires operator confirmation before you edit any build file.** Show the diff. A `resolutionStrategy` force applies to every module in the project, and a shared-layer fix reaches every consumer of that layer.

Use the approach that matches how the version is controlled (from 1.5):

**Framework dependency management (e.g. Spring Boot)** - override the managed property in the service module's `build.gradle.kts`, after the `plugins { }` block:

```kotlin
extra["<library>.version"] = "<patched-version>"
```

A Spring Boot project pins Netty through `netty.version`, so `extra["netty.version"] = "<patched-version>"` moves every Netty module at once. Alternatively, bump the framework to a newer patch release that already ships the fixed library.

**Transitive with no single owner** - force the whole group:

```kotlin
configurations.all {
    resolutionStrategy {
        eachDependency {
            if (requested.group == "<group>") useVersion("<patched-version>")
        }
    }
}
```

**Frozen by a lockfile** - change the version, then regenerate the lockfile:

```bash
./gradlew dependencies --write-locks
```

Commit the updated `gradle.lockfile` alongside the build-file change.

> **Warning:** If a `gradle.lockfile` exists and you do not run `--write-locks`, the fix silently does nothing - the build stays on the locked version. Always check for a lockfile before assuming a version bump took effect.

**Shared base image or common library** - fix it at that shared layer so every consumer picks up the patch at once.

**Unpinned image tag in a pipeline/build definition** - pin the image to its digest instead of a mutable tag. Each team manually updates their own pipeline's build definition and triggers a rebuild - this is a per-pipeline fix, not a global one: applying it to one team's pipeline doesn't fix another team's, so the owning team must apply the same change themselves.

### 3.4 Open the Change

> ⚠️ **Requires operator confirmation before you open the PR.** Opening a PR notifies the owning team and puts your change in their queue.

- [ ] Open a pull request on the build repository.
- [ ] Tag the owning team's CODEOWNERS for review.
- [ ] If the repository is **archived**, the PR flow above isn't possible - GitHub blocks it outright. Escalate to the repository owner or org admin: either unarchive it to land the fix, or confirm the service is deprecated and decommission the image/function instead of patching it. Document which path was taken.

> **Warning:** Do not push directly into a service you do not own. Open a PR and let the owning team review and release it.

---

## Part 4: Recover from the Incident

**Goal:** Rebuild, redeploy, and confirm the finding clears.

### 4.1 Rebuild and Redeploy

> ⚠️ **Requires operator confirmation.** A redeploy is the owning team's release, run through their process, not something you trigger.

- [ ] CI builds and pushes a new image from the merged change.
- [ ] The service is redeployed so the new image supersedes the vulnerable one.

### 4.2 Verify the Fix

- [ ] Confirm the resolved version locally - every affected module reads the patched version:

```bash
./gradlew dependencies --configuration runtimeClasspath | grep -i <artifact>
```

- [ ] Confirm the old vulnerable image digest is no longer running (check ECS tasks / EKS pods).
- [ ] Confirm the finding transitions to **resolved** on Inspector's next scan / in Security Hub. Findings are tied to the image digest, so they clear once the new image replaces the old one and the scanner re-runs.
- [ ] Confirm no regression in service health after deployment.

---

## Part 5: Post-Incident Activity

**Goal:** Reduce the likelihood and impact of future dependency CVEs.

### 5.1 Document Lessons Learned

- **Timeline** - finding raised → triaged → dependency traced → fix PR → deployed → resolved.
- **Root cause** - which parent pulled the library in, and why the version was outdated.
- **Impact** - which services, images, and accounts were affected, and whether any were exposed.
- **Response effectiveness** - was the image→repo mapping quick, the dependency easy to trace, the fix mechanism as expected.

### 5.2 Check Whether It Is Systemic

- [ ] Search Security Hub / Inspector for the same CVE across all accounts and images.
- [ ] For each affected service, confirm the installed version and its source - these can differ per service (different parent, version, or fix mechanism), so do not assume they are identical.
- [ ] If the library comes from a **shared base image or common internal library**, fix it once at that layer so every consumer is covered.

### 5.3 Improve the Defenses

- [ ] **Dependency scanning in CI** - add or verify software composition analysis so vulnerable dependencies are caught before an image ships.
- [ ] **Automated dependency updates** - enable Dependabot or Renovate to open version-bump PRs (including regenerating lockfiles where used).
- [ ] **Base-image and shared-library hygiene** - keep shared base images and common internal libraries current.
- [ ] **Upstream upgrade** - if the library keeps arriving through the same parent, upgrading that parent org-wide may prevent repeat findings.
- [ ] **Update this skill** - fold in anything learned from the response.

---

## References

- [NVD - National Vulnerability Database](https://nvd.nist.gov/)
- [Amazon Inspector - Scanning Amazon ECR container images](https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html)
- [Amazon Inspector - findings in AWS Security Hub (ASFF)](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html)
- [Gradle - Dependency Locking](https://docs.gradle.org/current/userguide/dependency_locking.html)
- [Spring Boot - Managing Dependencies with Gradle](https://docs.spring.io/spring-boot/gradle-plugin/managing-dependencies.html)
- [NIST SP 800-61r3 - Computer Security Incident Handling Guide](https://csrc.nist.gov/pubs/sp/800/61/r3/final)