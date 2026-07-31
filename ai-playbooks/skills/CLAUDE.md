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
- The GitHub Dependency graph does not show a transitive dependency → resolve the tree locally with `dependencyInsight` (Gradle/Maven) or `pipdeptree` (Python).
- A local build fails on a private package (`Username must not be null!`) → configure `~/.gradle/gradle.properties` with a read-only `read:packages` token.
- An ECR image name does not match a repo → map via image tag (Git SHA) or OCI labels (`org.opencontainers.image.source`) - but only for container-image resources. For a Lambda function or anything without a container image, trace it via its CloudFormation stack instead.
- A package manager shows the library as not installed → do not conclude false positive; check the OS layer (`dpkg`/`apk`) inside a reproduced build first.
- The build repository is archived → the standard PR flow doesn't apply; escalate to the owner to unarchive or confirm deprecation instead of patching.

# Tool selection
Use the most efficient tool available:
1. MCP tools (preferred) for AWS API calls, if available.
2. AWS CLI (fallback) otherwise.
For dependency resolution, use the repository's build tool (Gradle/Maven) locally.

# MANDATORY
- Do NOT change source code, dependency versions, or AWS resources without operator approval.
- Read-only actions (reading findings, mapping images to repos, resolving dependency trees) may proceed automatically.
- Do NOT push changes directly into a service you do not own - open a PR for the owning team.
- Always end with a root cause summary, the actions taken, and any further actions still needed.