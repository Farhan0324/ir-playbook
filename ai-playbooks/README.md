# AI Playbooks

This is the Claude Code version of the playbooks in `../playbooks/`. Same incidents, same NIST lifecycle, but written so Claude can actually walk the process with you instead of you reading a markdown file and doing everything by hand.

## How it's wired up

- **`skills/CLAUDE.md`** is the entry point. It tells Claude to treat security incident response as a priority workflow that overrides its normal behavior, and it routes the operator's prompt to the right skill based on keywords (CVE, Inspector, Security Hub, a named vulnerable library, etc.).
- **`skills/skill-irp-DependencyCVE.md`** is the first skill built out - it covers a vulnerable dependency in an ECR image, from reading the Inspector finding through to confirming the fix shipped.

When you ask Claude something like "Inspector flagged a critical CVE in this image" or "we need to bump this vulnerable Netty version," it should pick up `CLAUDE.md`, match the keywords, and load the matching skill automatically.

## What Claude will and won't do on its own

- **Won't touch anything without asking.** Before changing source code, dependency versions, or AWS resources, Claude explains what it wants to change and why, and waits for your go-ahead.
- **Will investigate freely.** Reading findings, mapping an image back to the repo that builds it, resolving a dependency tree locally - all of that happens without needing permission each time.
- **Won't push directly into a service it doesn't own.** Fixes go out as a PR for the owning team to review, not a direct commit.
- **Escalates instead of patching quietly.** If there's any sign a vulnerability is actively being exploited, it stops treating it as routine patching and flags it for full incident response instead.

## Adding a new skill

If you've written a new playbook in `../playbooks/`, mirror it here:

1. Create `skills/skill-irp-<IncidentType>.md`, following the structure of the dependency-CVE one - a short description in the frontmatter (this is what Claude uses to decide when to load it), then the same Detect/Contain/Eradicate/Recover sections as the human playbook, but written as direct instructions with concrete commands.
2. Add the incident's trigger keywords to the routing section in `skills/CLAUDE.md` so Claude knows when to reach for it.
3. Test it by describing a realistic finding to Claude and checking it loads the right skill and stops at the right points to ask for approval.
