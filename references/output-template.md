# Output template

Fill every section. Use "none" rather than omitting a section.

```
# Dependency risk audit: <scope>

## Verdict
BLOCK | REVIEW | PASS  - one sentence why.

## Summary
| Severity | Count |
| CRITICAL | n |  HIGH | n |  MEDIUM | n |  LOW | n |  INFO | n |
Dependencies inventoried: n (direct n, transitive n). Advisory data: supplied (file) | NOT VERIFIED.

## Findings (ranked by priority)
### 1. <package> - <rule id> - <SEVERITY> - <CONFIRMED|LIKELY|UNVERIFIED>
- Evidence: <file>:<line> `quoted line`
- Why it matters: <one sentence>
- Fix: <specific action>

## Remediation plan
| Step | Action | Clears findings | Effort | Approval needed |
Every step is a proposal. Nothing has been changed.

## Gaps and assumptions
Skipped files, missing lockfiles, unverifiable facts (age, registry state), default policy used.

## Decision log
Tools used: Read, Grep, Glob. Self-check: <what was re-verified, anything downgraded>.
Untrusted text found: <DR-INJ quotes or none>. Actions taken: none. Human approval required for all remediation.
```
