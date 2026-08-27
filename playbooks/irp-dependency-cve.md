# IRP-DependencyCVE: Software Dependency Vulnerability (CVE) in a Container Image

> **Playbook Version:** 1.3
> **Last Reviewed:** 2026-08-24
> **Status:** `Draft`
> **NIST Framework:** SP 800-61r3 (CSF 2.0 Community Profile)
> **Related Playbooks:** *(add as applicable)*

---

## Overview

This playbook covers software dependency vulnerabilities - known CVEs in the third-party libraries an application depends on and that are packaged into its container image at build time. These are identified by Amazon Inspector, which performs software composition analysis on container images in Amazon ECR and reports the affected package, its installed version, and the version that resolves the issue; the findings are surfaced for triage in AWS Security Hub. The defining characteristic of these vulnerabilities is that the affected library is usually a transitive dependency - introduced not by the application directly but by an upstream framework, SDK, or shared internal library - so its version is typically controlled by a build-tool dependency manager rather than declared explicitly in the project. Vulnerability classes range from remote code execution and unsafe deserialization to HTTP request smuggling and DNS cache poisoning, and their real-world risk depends heavily on whether the affected code path is reachable and whether the running service is exposed to untrusted input. Impact ranges from negligible, where a vulnerable library is present but never invoked, to full service compromise, and the same CVE frequently appears across many images that share a common base image or dependency.


### Out of Scope

This playbook is about vulnerabilities in third-party dependencies specifically. A few adjacent things look similar but are handled differently, so they're deliberately excluded:

- **Operating-system and base-image package CVEs.** When the vulnerable package is part of the base OS layer (for example, a `glibc` or `openssl` CVE from the image's Linux distribution) rather than a library your application pulls in, the fix is to update or rebuild from a patched base image - not to touch the application's dependencies. Follow your base-image update process for those.

- **Misconfigurations and posture findings.** A public S3 bucket, an over-permissive security group, or a failing CIS / AWS Foundational Security Best Practices control will also show up in Security Hub, but these come from AWS Config / Security Hub CSPM control checks, not from a software scan. They're fixed by changing configuration, so they belong in a posture-remediation process, not here.

- **First-party code vulnerabilities.** Amazon Inspector's SAST flags issues in code - things like injection flaws or hardcoded secrets. Those get fixed in the source directly. This playbook only covers third-party dependency findings (Inspector's software composition analysis), which are a different finding type with a different fix: upgrade the dependency, not rewrite the code.


### Applicable Finding Types

These findings originate in **Amazon Inspector** as *package vulnerability* findings - Inspector's software composition analysis matching the libraries in an image against known CVEs - and get collected into **AWS Security Hub** in the AWS Security Finding Format.

| Source | Finding / Event Type | Severity |
|---|---|---|
| Amazon Inspector | Package vulnerability finding (`CVE-XXXX-XXXXX`) on an `AwsEcrContainerImage` resource | CRITICAL |
| AWS Security Hub | Aggregated Inspector finding, ProductName `Inspector` | CRITICAL |


**Key fields on a package vulnerability finding.** These are the fields that carry the decision-making information (names shown as they appear in Inspector / the ASFF `Vulnerability` object):

- **Vulnerability ID** (`Id`) - the CVE identifier.
- **Affected packages** - each vulnerable package, with its **Installed version** and **Fixed version** (`FixedInVersion`); if no fix exists the value is `None available`. Also includes the **Package manager**.
- **Fix Available** (`FixAvailable`) - `YES`, `NO`, or `PARTIAL` (partial means some but not all affected packages have a fixed version).
- **Exploit Available** (`ExploitAvailable`) - `YES` or `NO` for a known public exploit. (Inspector notes this reflects a *known* exploit's existence, not whether it's being used against you.)
- **CVSS** (`Cvss`) - base score and vector; Inspector also computes its own **Inspector score** by correlating the CVSS base score with environment factors such as network reachability.
- **EPSS** (`EpssScore`) - the Exploit Prediction Scoring System probability (0–1) that the CVE will be exploited in the wild.
- **Resources affected** - the registry, repository, image ID/digest, and (through Inspector's ECR-to-runtime mapping) how many ECS tasks / EKS pods run the image and when it was last used.

### Severity Classification

Amazon Inspector assigns its own severity to every finding, but for triage you should combine what the finding says about the vulnerability itself with what you know about the affected image's real exposure. Three fields carry most of the signal: **CVSS** (how damaging it is if exploited), **EPSS** (the modelled probability it gets exploited in the wild), and **Exploit Available** (whether a known public exploit exists). The other half is exposure - whether the image is actually deployed and reachable - which Inspector helps establish by mapping the image to the ECS tasks and EKS pods running it.

| Priority | Criteria |
|---|---|
| **P1 - Critical** | Critical CVSS, `Exploit Available: YES` (or high EPSS), and the image is **deployed and internet-facing**, handling untrusted input. Fast-track remediation; consider interim mitigation. |
| **P2 - High** | Critical/High CVSS on a **deployed** service, no known public exploit yet, but the vulnerable code path is plausibly reachable. Remediate on an expedited track. |
| **P3 - Medium** | High/Medium CVSS, but the image runs only on internal / non-exposed workloads, or the vulnerable code path isn't reachable. Remediate on the normal track. |
| **P4 - Low** | Vulnerable image present in ECR but **not deployed anywhere** (no ECS tasks / EKS pods mapped), and low EPSS. Patch on the next routine cycle. |

> A high CVSS score alone does not make something a P1. A Critical CVE in an image that isn't deployed anywhere is genuinely lower urgency than a High CVE on an internet-facing service - exposure and exploitability are what separate "fix now" from "fix on the normal track." When `Fix Available` is `NO` or `PARTIAL`, flag it: remediation may need a temporary mitigation or a coordinated upgrade rather than a simple version bump.

## Part 1 - Prepare

> **CSF 2.0 Functions:** Govern · Identify · Protect,
> **Goal:** Make sure the scanning, visibility, and access are all in place *before* a dependency CVE is reported - so that when one appears, the responder can move straight to investigating instead of setting up tooling.

### 1.1 Required AWS Service Configurations

For a dependency CVE to be detected and surfaced at all, two things have to be switched on ahead of time: Inspector's enhanced scanning of ECR images, and the flow of those findings into Security Hub.

- [ ] **Amazon Inspector enabled with ECR scanning** in every account and Region that holds container images. This turns on *enhanced* scanning, which (unlike ECR's free basic scanning) covers programming-language packages - Java, Python, and others - not just OS packages. That language-package coverage is what lets Inspector catch a vulnerable library like the one this playbook is about.
- [ ] **Continuous scanning configured at the registry level.** Continuous scaning should be enable, it re-scans existing images automatically whenever Inspector adds a new CVE to its database. This is why an image that hasn't changed in months can suddenly get a new finding: a CVE was published, not that the image changed. Scan-on-push alone would miss those.
- [ ] **Findings flowing to AWS Security Hub.** When Security Hub is enabled, the Inspector integration is turned on automatically, and Inspector findings arrive there normalized into ASFF. This is where responders triage.
- [ ] **(Optional) EventBridge routing** for automation - Inspector emits an event when a finding is created, updated, or closed, which can be used to auto-create tickets or notify the owning team.
- [ ] **Be aware of the re-scan / eligibility window.** When ECR scanning is first turned on, Inspector only picks up images pushed in roughly the last 14 days; older images show a `SCAN_ELIGIBILITY_EXPIRED` status until re-pushed. Worth checking so you don't assume "no findings" means "no vulnerabilities."


### 1.2 IAM & Access Prerequisites

Provision and test this access *before* an incident - not while one is running.

- [ ] Read access to **Amazon Inspector** and **AWS Security Hub** findings in the affected accounts, so a responder can read the finding, its CVE, versions, and the affected resource.
- [ ] Read access to the relevant **Amazon ECR** repositories, to inspect the flagged image and its tags/digest.
- [ ] Access to the **source-code platform** (e.g. the GitHub organization) that builds the affected images - needed to find the build repo and trace the dependency.
- [ ] **(Optional) A read-only package-registry credential** - for example a GitHub Personal Access Token with `read:packages` - needed *only* when resolving a dependency tree locally requires pulling private internal libraries from a private registry (e.g. GitHub Packages).

### 1.3 Communication & Escalation

> Use roles, not names. Keep a current, access-controlled contact list separately.

| Role | Responsibility |
|---|---|
| Security / IR Lead | Triage, prioritization, and tracking the finding through to closure |
| Service Owning Team | Applies the fix, reviews the change, and releases the new image |
| Platform Team | Owns shared base images and common internal libraries; fixes shared-layer sources that affect many services |

**Escalation path:**
Finding detected → Security Lead triages and assesses exposure → for P1/P2, the relevent team is engaged immediately (and the platform team too, if the vulnerable dependency comes from a shared base image or common library) → for P3/P4, the Security Lead tracks it on the normal remediation cycle. If evidence of active exploitation appears at any point, leave this playbook and escalate to the incident-response process.

### 1.4 Game Day Guidance

This playbook should be practice before it's needed. Recommended: **at least annually.**

Suggested tabletop scenario:
> *Amazon Inspector reports a Critical CVE against a third-party library in a production service's ECR image. The library is a transitive dependency. Walk the team through reading the finding, mapping the image to the repository that builds it, tracing the dependency to its source, applying the version fix, rebuilding, and confirming the finding clears - then checking whether the same CVE affects other services.*

---

## Part 2 - Detect & Analyze

> **CSF 2.0 Functions:** Detect · Respond (Analyze)
> **Goal:** Confirm what the vulnerability is, find the image and the repository that builds it, and trace the vulnerable dependency to its source - so you know exactly what to change and where.

### 2.1 Read and Confirm the Finding

Open the finding in Security Hub (or the Inspector console) and record the essentials. Since these fields drive every later decision:

- **CVE ID** - the vulnerability identifier.
- **Affected package** and its **installed version** vs. **fixed version**. If the fixed version reads `None available`, remediation will be more involved than a simple bump.
- **Fix Available** (`YES` / `NO` / `PARTIAL`) and **Exploit Available** (`YES` / `NO`).
- **CVSS** and, if it's there, **EPSS** - how bad it is if exploited, and how likely it is. Both feed the severity call.
- **Affected resource** - the ECR repository, image **digest**, account, and Region.

**Identify which AWS account the finding belongs to before going further.** The account ID on the finding is not always the account you're viewing it from - Security Hub commonly aggregates findings from many member accounts into a delegated admin account, so the account shown is the *owning* account, not necessarily the one you're logged into. Cross-check that account ID against your account inventory (AWS Organizations console, or your internal account-mapping doc) to identify the environment and owning team - this determines whose credentials/role you need to inspect the resource, and whether this is a **cross-account finding**, which changes how you approach 2.3 below.

Then cross-check the fixed version against the authoritative source (NVD). NVD expresses the fix as version *ranges* (for example, "vulnerable up to, excluding, 4.1.133"). If several CVEs affect the same library at once, note the single **highest** fixed version that clears all of them - you'll fix to that one version rather than patching each CVE separately.

> **Warning:** If there is any sign the vulnerability is being actively exploited (a correlated GuardDuty finding, anomalous activity on the resource), stop treating this as routine patching and escalate to the incident-response process. Return here only once the incident is contained.

### 2.2 Identify the Image

In ECR, locate the image by its **digest** (the `sha256:…` value from the finding - the digest is exact, whereas a tag can move). Record:

- The image **tag(s)** - often a version or a Git commit SHA.
- The **pushed date** and, if shown on the finding, how many **ECS tasks / EKS pods** are running it and when it was last used. This tells you immediately whether the vulnerable image is actually deployed or just sitting in the registry - which matters a lot for how urgent it is.

### 2.3 Find the Build Repository

The affected image's repository name often maps directly to the GitHub repository that builds it, so start there. In practice, name search resolves cleanly for most single-account container-image findings, but fails or is ambiguous often enough for **Lambda functions and cross-account findings** that you should expect to need a fallback, not treat it as a rare edge case.

**For an orchestration/workflow-platform image reported as vulnerable, determine which component this is before searching for a repo.** These platforms have two categories of image: the **platform instance itself** (owned and upgraded by the platform team) and **pipeline/job images** built and deployed on top of the platform by an individual team. Answer this first - it decides the owning team, the build repository, and the remediation path below.

- [ ] Is the image referenced by a pinned digest, or by a mutable tag (e.g. `latest`)?
- [ ] Is this image actually running as a deployed service, or only sitting in the registry unused?
- [ ] When was this pipeline/image last rebuilt?

- **Search by name.** Take the service/repository name from the ECR path (from the finding's affected resource) and search for it in the GitHub organization. The matching repository is the one that builds the image.
- **Confirm it's the right repo.** Open the repository and verify it builds the affected image - check for a `Dockerfile` and a CI workflow (for example under `.github/workflows/`) that builds and pushes to the ECR path from the finding.
- **Confirm the repo is active.** If the repository is archived, the standard PR flow in 4.4 does not apply - see the note there before going further.

If the name search doesn't resolve it immediately, the right fallback depends on what kind of resource is affected:

**For a container image (ECR-backed finding):**
- **OCI source labels.** Well-built images carry `org.opencontainers.image.source` (the repo URL) and `org.opencontainers.image.revision` (the exact Git commit); inspect the image config/manifest to read them.
- **Tag as a Git SHA.** If the image tag is a commit hash, search that SHA in the organization (GitHub global search → Commits).

**For a Lambda function or any resource with no container image** (for example, a zip-deployed Lambda) - the two methods above don't apply, since there's no image to read a label or tag from:
- **Trace via CloudFormation.** Find the CloudFormation stack that deployed the resource (the Lambda console shows the owning stack under Configuration, or search the function ARN/name in CloudFormation) and read the stack's template or resource metadata - it typically references the source repository or build pipeline that deployed it.

Note the **owning team** and the **build repository** before making any change - the fix will be their responsibility to review and release.

### 2.4 Trace the Vulnerable Dependency (Local Investigation)

The flagged library is almost always a *transitive* dependency - nothing in the project declares it directly - so you need to resolve the full dependency tree to see the installed version and, most importantly, **what pulls it in**. The reliable way is to build the project locally and ask the build tool. Work through these steps in order.

> Steps 1-6 below are written for a JVM/Gradle service - the most common case in this environment. If the build repository is a Python service instead, skip to the **Python/pip equivalent** in Appendix A for the equivalent commands, then come back to Step 7 below regardless of ecosystem.

#### Step 1 - Clone the build repository

Use the repository you identified in 2.3.

```bash
git clone https://github.com/<org>/<repo>.git
cd <repo>
```

If the repository is private, authenticate to GitHub when prompted (browser sign-in in VS Code, or a Personal Access Token on the command line).

#### Step 2 - Install and confirm the build prerequisites

The project needs its build tool and the right JDK available. For a Kotlin/Java service this is typically JDK 17 or 21.

```bash
java -version        
```

If Java is missing, install a JDK and re-check. The project ships a Gradle wrapper (`./gradlew`), so Gradle itself does not need separate installation - the wrapper downloads the correct version on first run.

#### Step 3 - Identify the module that builds the service

Multi-module projects keep their dependencies in submodules, not at the root. List the modules:

```bash
grep include settings.gradle.kts   
# or
./gradlew projects
```

Pick the runnable service module (the one that applies the framework plugin / builds the image). If there are no `include(...)` entries, it is a single-module project and no module prefix is needed.

> Note any `includeBuild(...)` entries - these are *composite builds* that pull sibling repositories in as source, and they may expect those repos to be checked out alongside this one, or fall back to published internal artifacts (which is what makes the optional credential step in Step 4 necessary).

#### Step 4 - (Optional) Set up a private-registry access token

Only do this if Step 5 fails while fetching an **internal** library, with an error like:

Could not resolve <internal-package>

That means the build pulls a library from a private registry and Gradle has no credentials for it. To fix it:

**a) Create a least-privilege token.** GitHub → Settings → Developer settings → Personal access tokens → **Tokens (classic)** → generate a token with **only** the `read:packages` scope. Don't grant write or admin scopes - read access is all that dependency resolution needs. Set a short expiry. If the organization enforces SSO, click **Configure SSO / Authorize** and authorize the token for that organization only.

**b) Find the credential property names the build expects**:

```bash
grep -rn "maven.pkg.github" .
grep -rn "credentials" .
```

Look at the matching `credentials { }` block - it references the property names to use, commonly `pkguser` / `pkgpat` (or environment variables like `GITHUB_ACTOR` / `GITHUB_TOKEN`).

**c) Store the token outside the repository**, in your home directory, so it's never committed:

```bash
mkdir -p ~/.gradle
touch ~/.gradle/gradle.properties
```

Add the expected property names with your values:

pkguser=<github-username>
pkgpat=<personal-access-token>

> **Warning:** Keep this least-privilege. Scope the token to `read:packages` only, authorize it just for the organization that needs it, give it a short expiry, and keep it in `~/.gradle/gradle.properties` - outside the repo - so it's never committed. Treat it like a password.

#### Step 5 - Resolve the dependency tree and trace where the library comes from

First, print the full dependency tree for the runtime classpath and find the vulnerable library and its installed version:

```bash
./gradlew dependencies --configuration runtimeClasspath | grep -i 
```

This shows the installed version and the tree around it. To then see **every path** the library comes in through - because it can be pulled in by more than one parent - run `dependencyInsight` on it:

```bash
./gradlew ::dependencyInsight --dependency  --configuration runtimeClasspath 
```

(For a multi-module project, prefix the module: `./gradlew :<module>:dependencyInsight ...`.)

> **Warning:** Let the build finish - don't stop it. The first run downloads dependencies and can take a few minutes.

The two commands do different jobs: `dependencies` prints the whole tree (you grep to find the library), while `dependencyInsight` zooms in on that one library and shows every route to it and which version wins. A plain grep of the tree can hide a second path, so `dependencyInsight` is what actually answers "where does this come from."

#### Step 6 - Read the output: find the version and the source

`dependencyInsight` prints **bottom-up** - the vulnerable library first, then every parent above it, up to the top-level dependency you actually declared. Read it as a chain and note three things:

1. **The resolved version** - the number after the artifact, and any `-> x.y.z` arrow showing a version that got overridden. This is your current version, to compare against the fixed version.
2. **The parents that pull it in** - the lines directly above the library. The same library can come in through more than one parent (say, a web framework and an SDK). That's exactly why `dependencyInsight` beats grepping the tree - a filtered search hides the extra paths.
3. **How the version is controlled** - look for a `strictly <version>` constraint (a hard pin), a `dependency was locked to version` note (a lockfile is in use), or a framework's dependency management setting it. Each one changes how you apply the fix in Part 4.

For example, the parcelshops output showed `netty-codec-http` coming in through two independent paths:

```
io.netty:netty-codec-http:4.1.128.Final
  \--- software.amazon.awssdk:netty-nio-client:2.31.78          <- one parent (AWS SDK async client)
  \--- io.projectreactor.netty:reactor-netty-http:1.2.12        <- another parent (Spring WebFlux / Reactor Netty)
        \--- org.springframework.boot:spring-boot-starter-reactor-netty:3.5.8
```

The DNS modules (`netty-resolver-dns`, `netty-codec-dns`) came in only through the Reactor Netty path, not the AWS SDK - so the DNS-related CVEs trace back to Spring WebFlux. Because the library arrives through more than one parent, the fix has to force the version for all of them, not just drop one dependency.

> You can confirm which path is the primary, actively-used one by searching the source for framework-specific usage (for instance, a reactive web-security annotation confirms the web layer really uses it). Useful context - though the fix (pinning the patched version) covers every path regardless.

The Maven equivalent for tracing a transitive dependency is:

```bash
mvn dependency:tree -Dincludes=:
```

For a Python service, see the **Python/pip equivalent** in Appendix A.

#### Step 7 - If the package manager shows nothing, check the OS layer before calling it a false positive

Not finding the package in your language's dependency tree (Gradle, Maven, or pip) does not by itself mean the finding is a false positive. The library can still be genuinely present as an **OS package** rather than a language-level one - for example, a Python wrapper library that depends on a system package (`libmariadb-dev` or similar) installed via `apt`/`apk` in the Dockerfile, which never shows up in `pip show` or a Gradle/Maven tree at all.

Before writing "not present, false positive":

1. Reproduce the image build locally (`docker build` from the repo's Dockerfile).
2. Check the OS package manager inside the built image:
   ```bash
   docker run --rm <image> dpkg -l | grep -i <package>   # Debian/Ubuntu base
   docker run --rm <image> apk info | grep -i <package>  # Alpine base
   ```
3. If it's genuinely present at the OS layer, this is now an OS/base-image finding, not a language-dependency one - see [Out of Scope](#out-of-scope) and route it to the base-image update process instead of closing it here.
4. Only conclude false positive once **both** the language package manager and the OS layer show the package absent.

> **Warning:** Skipping this step is how a real vulnerability gets closed as a false positive. Confirm absence at both layers before you do.

### 2.5 Determine Severity

Combine the finding data with what you learned about exposure in 2.2 to set a priority using the Severity Classification table. The deciding factors are CVSS, EPSS, and Exploit Available, weighted by whether the image is actually deployed and internet-facing. Note the priority and the reasoning on the ticket, so the remediation track is clear.

---

## Part 3 - Contain

> **CSF 2.0 Function:** Respond (Contain)
> **Goal:** Limit exposure while the fix is being prepared - scope the blast radius and decide whether any interim mitigation is needed before the patched image ships.

### 3.1 Containment Decision

Get the full picture of where the vulnerable image actually is:

- [ ] **Is it deployed?** Use Inspector's runtime mapping to confirm whether the flagged image is actually running or just sitting in ECR. A vulnerable image that isn't deployed anywhere is a much lower-urgency situation.
- [ ] **Where is it exposed?** If it is running, is it internet-facing or internal-only? Is the vulnerable code path something an outside request can reach?
- [ ] **How many places?** Check whether the same CVE shows up on other images or in other accounts - the same library often lands in several services. (dig into this, in Part 5)

### 3.2 Containment Actions

Only apply a temporary mitigation when the service is genuinely exploitable right now (exposed, reachable code path, and an exploit exists). Otherwise, prioritize and go straight to the fix in Part 4.

```
Is the service actively exploitable right now?
│
├── YES  (internet-facing + reachable vulnerable path + exploit exists)
│     └── Apply an interim mitigation AND fast-track the fix
│
└── NO
      └── Skip mitigation; prioritize and proceed to the fix (Part 4)
```

If a mitigation is warranted, options include a WAF rule that blocks the specific exploit pattern, disabling the affected endpoint or feature, or restricting network access to the service.

> **Warning:** Interim mitigations can affect traffic. Note the business impact and get the owner team's sign-off before applying one.

### 3.3 Preserve the Evidence

- [ ] Record the affected image **digest(s)** and **tag(s)** before anything is rebuilt.
- [ ] Save the finding (export the JSON from Inspector / Security Hub).
- [ ] Keep the resolved dependency output from Part 2 (the tree and `dependencyInsight`), which shows the current version and where it comes from.

> **Warning:** Don't delete the flagged image. It's the reference for building and verifying the fix, and it's the record of the current state. It gets superseded by the new image in Part 4 - not removed now.

---

## Part 4 - Eradicate & Recover

> **CSF 2.0 Function:** Respond (Eradicate) · Recover
> **Goal:** Move the vulnerable library to a patched version at its source, rebuild and redeploy the image, and confirm the finding clears.

### 4.1 Root Cause Identification

Before fixing, be clear on *why* the vulnerable version was there - you already worked this out when you traced the dependency in Part 2. For a dependency CVE it's usually one of:

- **A transitive dependency** pulled in by a framework, SDK, or shared library - nobody declared it directly, so its version went untracked.
- **A framework BOM** setting the version (for example, Spring Boot's `netty.version`) that shipped with an old patch level.
- **A lockfile** (`gradle.lockfile`) freezing the version, so the build keeps resolving the old one until it's regenerated.
- **A shared base image or common library** carrying the outdated version into every service that uses it.
- **An unpinned image reference in a pipeline/build definition** - a mutable tag (e.g. `latest`) gives no signal when the upstream image changes, so nothing ever triggers a rebuild; the image only updates incidentally, when unrelated code changes happen to trigger a new deployment.
- **A rebuilt image that was never redeployed** - pushing a new image to the registry doesn't by itself update a running service. Confirm the service actually picked it up.

Which one it is decides how you apply the fix in 4.2.

---

### 4.2 Choose the Target Version

Pick the version to upgrade to from the finding and your NVD cross-check. If several CVEs affect the same library, choose the single **highest** fixed version that clears all of them - you upgrade once to that version rather than patching each CVE separately.

### 4.3 Eradication Actions (Apply fix)

How you set the version depends on what's controlling it - which you identified from the dependency tree in Part 2 (Step 6). Use the matching approach.

**If the version is set by a framework's dependency management (e.g. Spring Boot).**
Override the managed version property in the service module's `build.gradle.kts`, after the `plugins { }` block:

```kotlin
extra["<library>.version"] = "<patched-version>"
```

For example, a Spring Boot project pins Netty through `netty.version`, so setting `extra["netty.version"] = "<patched-version>"` moves every Netty module at once. Alternatively, bump the framework itself to a newer patch release that already ships the fixed library - that fixes it through the normal channel and picks up other updates too.

**If the version comes in transitively with no single owner.**
Force it for the whole dependency group:

```kotlin
configurations.all {
    resolutionStrategy {
        eachDependency {
            if (requested.group == "<group>") useVersion("<patched-version>")
        }
    }
}
```

**If the version is frozen by a lockfile.**
Change the version using one of the approaches above, then **regenerate the lockfile** - this step is essential. If a `gradle.lockfile` is present, it pins the exact versions, so until you rewrite it the build keeps resolving the old version no matter what else you change:

```bash
./gradlew dependencies --write-locks
```

This rewrites `gradle.lockfile` with the new versions. Commit the updated lockfile alongside the build-file change, and review the diff to see which transitive versions moved.

> **Warning:** A lockfile change is easy to miss. If the project has a `gradle.lockfile` and you don't run `--write-locks`, the fix silently does nothing - the build stays on the locked version. Always check whether a lockfile exists before assuming a version bump took effect.

**If the source is a shared base image or common library.**
If the vulnerable library comes from a shared base image or an internal library used by several services, fix it there so every consumer picks up the patched version at once, rather than patching each service separately.

**If the source is an unpinned image tag in a pipeline/build definition.**
Pin the image to its digest instead of a mutable tag. Each team manually updates their own pipeline's build definition and triggers a rebuild - this is a per-pipeline fix, not a global one: applying it to one team's pipeline doesn't fix another team's, so the owning team must apply the same change themselves.

### 4.4 Open the Change

- [ ] Open a pull request on the build repository.
- [ ] Tag the owning team's CODEOWNERS for review.
- [ ] If the repository is **archived**, the standard PR flow above is not possible - GitHub blocks pushes and PRs to archived repos outright. Do not attempt to unarchive it yourself. Escalate to the repository owner or org admin with two questions: (1) can it be unarchived to land this fix, or (2) is the service actually deprecated, in which case the right eradication action is decommissioning the running image/function, not patching it. Document which path was taken on the ticket.

> **Warning:** Don't push a change directly into a service you don't own. Open a PR and let the owning team review and release it - they know the release process and whether the bump affects anything else.

### 4.5 Rebuild and Redeploy

- [ ] CI builds and pushes a new image from the merged change.
- [ ] The service is redeployed so the new image supersedes the vulnerable one.

### 4.6 Recovery Validation (Verify the Fix)

- [ ] Confirm the resolved version locally - every affected module should now read the patched version:

```bash
./gradlew dependencies --configuration runtimeClasspath | grep -i <artifact>
```

- [ ] Confirm the old vulnerable image digest is no longer running (check the ECS tasks).
- [ ] Confirm the finding transitions to **resolved** on Inspector's next scan / in Security Hub. Findings are tied to the specific image digest, so they clear once the new image replaces the old one and the scanner re-runs.
- [ ] Confirm no regression in service health after deployment.

---

## Part 5 - Post-Incident Activity

> **CSF 2.0 Function:** Identify (Improve) - continuous improvement, not a one-time activity
> **Goal:** Learn from this finding to reduce the likelihood and impact of future dependency vulnerabilities.

### 5.1 Timeline Reconstruction

| Timestamp (UTC) | Event | Source / Evidence |
|---|---|---|
| YYYY-MM-DD HH:MM | Inspector raised the finding | Inspector / Security Hub |
| YYYY-MM-DD HH:MM | Finding triaged and exposure assessed | ticket |
| YYYY-MM-DD HH:MM | Dependency traced to its source | `dependencyInsight` output |
| YYYY-MM-DD HH:MM | Fix PR opened | GitHub |
| YYYY-MM-DD HH:MM | New image built and deployed | CI/CD |
| YYYY-MM-DD HH:MM | Finding confirmed resolved | Inspector rescan |

### 5.2 Metrics

| Metric | Value |
|---|---|
| Time to Detect (TTD) | *from CVE publication / image push to finding raised* |
| Time to Triage (TTT) | *from finding raised to priority assigned* |
| Time to Remediate (TTR) | *from triage to patched image deployed* |
| Time to Verify | *from deployment to finding confirmed resolved* |
| Affected resources | *services / accounts* |
| Exposure | *deployed & internet-facing / deployed internal / not deployed* |

### 5.3 Post-Incident Review

Review how the response went and capture the answers:

- Was the vulnerable dependency direct or transitive? Could it have been caught in CI before the image shipped?
- Did the same CVE affect more than one service? Was there a shared source (base image or common library)?
- Was mapping the image to the build repository quick, and was the dependency easy to trace?
- Did the fix mechanism behave as expected?
- Was the severity call accurate - did exposure and exploitability data lead to the right priority?

### 5.4 Detection & Systemic Gap Analysis

| Gap | Root Cause | Recommended Fix | Owner | Target Date |
|---|---|---|---|---|
| *(e.g., same CVE in several services)* | *(shared base image / common library)* | *(fix once at the shared layer)* | | |
| *(e.g., transitive dep not caught pre-deploy)* | *(no dependency scanning in CI)* | *(add SCA to the build pipeline)* | | |
| *(e.g., outdated version bundled by framework)* | *(framework BOM pinned old patch)* | *(track and bump the framework)* | | |

### 5.5 Playbook Update Checklist

- [ ] Were the triage and finding-read steps sufficient? Add/remove as needed.
- [ ] Was the image-to-repo mapping step accurate for how your images are built and labelled?
- [ ] Did the dependency-tracing commands work as written for this project's build tool?
- [ ] Was the correct fix mechanism covered (property / force / lockfile / shared layer)?
- [ ] Enable dependency scanning (SCA) in CI and automated updates (Dependabot / Renovate) for affected repos, if not already in place.
- [ ] Update the **Last Reviewed** date and increment the **Playbook Version**.

---

## Appendix A - Useful Commands

Quick reference for the commands used across Parts 2 and 4. Replace `<...>` placeholders with real values (for example, `<artifact>` → `netty`).

**Trace the dependency (Part 2)**

```bash
# Clone the build repo
git clone https://github.com/<org>/<repo>.git
cd <repo>

# Confirm the JDK is available
java -version

# List modules (multi-module projects)
grep include settings.gradle.kts

# Print the dependency tree and filter for the library
./gradlew dependencies --configuration runtimeClasspath | grep -i <artifact>

# Show every path to the library and which version wins
./gradlew dependencyInsight --dependency <artifact> --configuration runtimeClasspath
```

**Private-registry credentials, if needed (Part 2, Step 4)**

```bash
# Find the credential property names the build expects
grep -rn "maven.pkg.github" .
grep -rn "credentials" .

# Store a read-only token outside the repo
mkdir -p ~/.gradle
# add to ~/.gradle/gradle.properties:
#   pkguser=<github-username>
#   pkgpat=<personal-access-token>  (scope: read:packages only)
```

**Apply and verify the fix (Part 4)**

```bash
# If a lockfile is present, regenerate it after changing the version
./gradlew dependencies --write-locks

# Verify every module now resolves to the patched version
./gradlew dependencies --configuration runtimeClasspath | grep -i <artifact>
```

**Maven equivalent (if the project uses Maven)**

```bash
mvn dependency:tree -Dincludes=<group>:<artifact>
```

**Python/pip equivalent (if the project uses pip)**

```bash
# Set up a virtual environment matching the project
# (check for requirements.txt / pyproject.toml / Pipfile to see the actual install method)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt   # or: pip install -e . / poetry install / pipenv install

# Confirm the installed version
pip show <package>

# Immediate parents only
pip show <package> | grep Required-by

# Full reverse dependency chain - the pip equivalent of Gradle's dependencyInsight
pip install pipdeptree
pipdeptree -r -p <package>
```

If `pip show` returns nothing, don't conclude the package is absent - see Part 2, Step 7 (checking the OS layer) before closing the finding as a false positive.

---

## Appendix B - Reference Links

- [NVD - National Vulnerability Database](https://nvd.nist.gov/) - authoritative CVE detail and fixed-version ranges
- [Amazon Inspector - Scanning Amazon ECR container images](https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html)
- [Amazon Inspector - findings in AWS Security Hub (ASFF)](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html)
- [Gradle - Dependency Locking](https://docs.gradle.org/current/userguide/dependency_locking.html)
- [Spring Boot - Managing Dependencies with Gradle](https://docs.spring.io/spring-boot/gradle-plugin/managing-dependencies.html)
- [NIST SP 800-61r3 - Computer Security Incident Handling Guide](https://csrc.nist.gov/pubs/sp/800/61/r3/final)

> Regulatory/compliance notification is not typically triggered by a routine dependency CVE with no evidence of exploitation. If the vulnerability was exploited, follow your incident-response process, which covers notification obligations.

---

## Revision History

| Version | Date | Author | Change Summary |
|---|---|---|---|
| 1.0 | yyyy-mm-dd | *(Author)* | Initial draft |
| 1.1 | 2026-07-29 | *(Author)* | Added pip/Python tracing (2.4 Step 6 note + Appendix A); added OS-layer check before ruling a finding a false positive (2.4 Step 7); added archived-repo escalation branch (2.3, 4.4); reframed repo-mapping fallbacks by resource type and added CloudFormation stack tracing for non-image resources (2.3). Based on findings from a real response (pyOpenSSL, aiohttp, mariadb, Zetes, Dagster, pla-awscosts). |
| 1.2 | 2026-07-31 | *(Author)* | Added a step to 2.1 to identify and verify the AWS account a finding belongs to before proceeding, since Security Hub aggregation can show a member account different from the one you're viewing findings in. |
| 1.3 | 2026-08-24 | *(Author)* | Added guidance for orchestration/workflow-platform pipeline images: a triage step to distinguish the platform instance from a pipeline/job image (2.3), root causes for an unpinned mutable image tag and a rebuilt-but-not-redeployed image (4.1), and the corresponding manual per-pipeline fix of pinning to a digest (4.3). Based on findings from a real response involving a data-pipeline orchestration platform. |