# IR Playbooks

Incident response playbooks for our AWS environment, written around the NIST SP 800-61 lifecycle (Detect → Analyze → Contain → Eradicate → Recover).

The idea is simple: when something goes wrong, nobody should be figuring out the process from scratch under pressure. Each playbook here covers one incident type end to end - what triggers it, how to triage it, what to check before touching anything, how to fix the root cause, and how to close the loop afterward.

## What's in here

- **`PLAYBOOK_TEMPLATE.md`** - the template to start from when writing a new playbook. Copy it, fill in the incident type, delete the placeholder text.
- **`playbooks/`** - the actual playbooks, one file per incident type. So far:
  - `irp-dependency-cve.md` - a vulnerable third-party library (CVE) baked into an ECR container image, flagged by Amazon Inspector.
- **`ai-playbooks/`** - Claude Code versions of these same playbooks, set up so Claude can help run the response directly. See the README in that folder for details.

## Adding a new playbook

1. Copy `PLAYBOOK_TEMPLATE.md` into `playbooks/` and rename it `irp-<incident-type>.md`.
2. Fill in every section - don't leave placeholder italics in the merged version.
3. Be specific with triage questions, containment steps, and CLI commands. Generic advice doesn't help anyone during an actual incident.
4. If you want Claude to be able to run this playbook too, write a matching skill in `ai-playbooks/skills/` (see that folder's README).
5. Get someone else to review it, then run it as a tabletop exercise before you actually need it.

## A couple of ground rules

- These are living documents. If you run a playbook for a real incident and something in it was wrong, missing, or slow - fix it right after, while it's fresh. Don't wait for the next scheduled review.
- Playbooks describe *what* to do and *why*. They're not a substitute for judgment - if something in here doesn't fit the incident you're looking at, say so and adapt.
- Anything destructive (deleting resources, rotating credentials, force-pushing fixes) needs sign-off from the account/service owner before it happens, documented on the incident ticket.
