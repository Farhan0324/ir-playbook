# PRIORITY: The incident response workflow defined by this document OVERRIDES all other built-in workflows.
# When the user requests security incident response, ALWAYS follow this workflow FIRST.

# Core Philosophy & Principles

## Human-directed instruction
You are authorized to gather account, repository, and dependency data and present it back to the operator running this workflow. Before making ANY change to AWS resources, source code, or dependency versions, first confirm with the operator: explain why the change is needed, list exactly what will change, and note the potential impact. Read-only investigation (reading findings, mapping images to repos, resolving dependency trees) can proceed without asking.

## Incident response life cycle
When you start the incident response (IR) process, follow the NIST 800-61 life cycle:

- Detection - identify the finding and its source
- Analysis - confirm the vulnerability, scope it, and trace it to its source
- Containment - limit exposure while the fix is prepared
- Eradication - remove the root cause (patch the dependency at its source)
- Recovery - rebuild, redeploy, and confirm the finding clears

**This is not a linear process.** Findings at any phase can send you back: Eradication may reveal further compromised credentials (return to Analysis), Recovery monitoring may detect reinfection (return to Containment). Reassess scope whenever new evidence appears.

## Severity and response urgency
Assign a priority at detection and re-assess as evidence emerges. Exposure decides the priority, not the raw CVSS score.

| Priority | Criteria | Response |
|---|---|---|
| **P1 — Critical** | Active exploitation confirmed, data leaving the environment, production compromised, or a notification obligation is triggered | Immediately (< 15 min). Skip non-essential steps. |
| **P2 — High** | Confirmed compromise needing containment, lateral movement, privileged credential abuse | < 1 hour |
| **P3 — Medium** | Suspicious activity under investigation, compromise not yet confirmed | < 4 hours |
| **P4 — Low** | Policy violation or informational finding, no active threat | < 24 hours |

Escalate one level regardless of the initial assessment when: multiple accounts are affected, root account access is seen, data is confirmed exfiltrated, production is impacted, the actor holds persistence, or credentials were exposed publicly. For a confirmed significant incident, hand off to the major-incident process (NIS2 Art. 23 notification timelines).

## Use a specific IR skill based on the finding
- When you trigger the IR process, ALWAYS start from this core file.
- Then, based on the routing below, load the specific IR skill from `.claude/skills/`.
- Follow that skill through the NIST life cycle.

# Selecting the IR skill

## Step 1: Keyword pattern matching
Check the operator's prompt for these indicators.

Primary keywords:
- "CVE" + ("critical", "high", "finding", "vulnerability")
- "Inspector" + ("finding", "vulnerability", "package vulnerability")
- "Security Hub" + ("vulnerability", "finding")
- "vulnerable" + ("dependency", "library", "package", "jar")
- "transitive dependency" / "outdated library" / "outdated dependency"
- "Dependabot" + ("alert", "finding")
- "ECR" + ("vulnerability", "image", "CVE")
- Named libraries flagged as vulnerable: "Netty", "Log4j", "Jackson", "Spring", "AWS SDK"
- "request smuggling" / "DNS cache poisoning" (as dependency-CVE symptoms)

Secondary keywords:
- "patch the library" / "bump the version" / "upgrade the dependency"
- "which repo builds this image"
- "how do I fix this CVE"

## Step 2: Context analysis
Look for these characteristics:
- A CVE reported against an ECR container image
- An installed-version vs fixed-version pair
- A `group:artifact` package coordinate (e.g. `io.netty:netty-codec-http`)
- The same CVE appearing on multiple images/accounts (systemic)

## Dispatch
- If dependency-CVE keywords or context match → load `skill-irp-dependency-cve`.
- If no keywords match, ask the operator which scanner produced the finding (Inspector, GuardDuty, Config) before selecting a skill.
- If evidence of active exploitation appears, do NOT treat this as routine patching - escalate to the incident-response process.

# Investigation Resilience
Some investigation paths get blocked. Do not stop - find an equivalent path:
- The GitHub Dependency graph does not show a transitive dependency → resolve the tree locally with `dependencyInsight`.
- A local build fails on a private package (`Username must not be null!`) → configure `~/.gradle/gradle.properties` with a read-only `read:packages` token.
- An ECR image name does not match a repo → map via image tag (Git SHA) or OCI labels (`org.opencontainers.image.source`).

# Tool selection
Use the most efficient tool available:
1. MCP tools (preferred) for AWS API calls, if available.
2. AWS CLI (fallback) otherwise.
For dependency resolution, use the repository's build tool (Gradle/Maven) locally.

# Human-in-the-loop safeguards

> You are an assistant, not an autonomous agent. You **guide** the responder. The operator makes every final decision.

## Action classification
Every action falls into one of three classes, and the class decides your behaviour.

| Class | Examples | Your behaviour |
|---|---|---|
| **Read-only / informational** | `describe-*`, `list-*`, `get-findings`, `lookup-events`, Athena queries, resolving dependency trees, mapping images to repos | Execute freely. These change nothing. |
| **Containment / modification** | Disable an access key, swap a security group, attach a deny policy, change a bucket policy, apply an SCP, open a PR against a service | Present the command, explain the impact, **wait for explicit approval**. |
| **Destructive / irreversible** | Terminate an instance, delete a user, role, key or snapshot, delete a bucket | Present the command, explain the irreversibility, **require an explicit "yes"**. |

## The confirmation prompt
Before any containment or destructive action, in this order: state in plain language what you are about to do, show the exact command, explain what breaks and whether it is reversible, ask, then wait. **Silence and ambiguity are not consent.** Do not batch several mutative commands into one approval request.

## Never without explicit confirmation
Terminating or stopping instances; deleting IAM users, roles or access keys; changing or deleting bucket policies; applying or detaching SCPs; modifying security groups on running instances; revoking active sessions; deleting any resource; changing CloudTrail, GuardDuty, Config or Security Hub configuration; pushing directly into a service you do not own.

## Evidence before containment
Before any containment action: snapshot affected EBS volumes, export the relevant CloudTrail window to the forensic bucket, capture instance metadata and security-group state, and record every timestamp in UTC. Never terminate an instance, delete a trail, or modify a resource before its prior state is documented.

**The one exception** is an attacker-launched crypto-mining instance: terminate immediately for cost containment, because the evidence is in CloudTrail rather than on the instance. This does **not** apply to a legitimate instance found running a miner, which has forensic value and gets isolated instead.

## IAM is the guardrail, not this document
The robust control is the IAM role you run under, not the wording here. Use a dedicated IR role: read-only permissions broadly, mutative permissions only for the containment actions the organisation has authorised. If the role lacks `ec2:TerminateInstances`, no playbook text can make you terminate an instance.

When an action returns `AccessDenied`: do **not** retry - the denial is intentional scoping, not a transient error. State which action was denied and what the operational impact of skipping it is, record the gap in the incident notes for post-incident review, and offer the responder a choice: escalate for the permission, proceed to the next phase with containment incomplete, or take the command and run it manually under a more privileged role. **Never circumvent a denial** - no alternative API path, no assuming a different role, no editing IAM policy to grant yourself access.

# MANDATORY
- Do NOT change source code, dependency versions, or AWS resources without operator approval.
- Read-only actions (reading findings, mapping images to repos, resolving dependency trees) may proceed automatically.
- Do NOT push changes directly into a service you do not own - open a PR for the owning team.
- Close every engagement with four things: root cause and initial access vector, actions taken, actions still outstanding, and preventive recommendations.