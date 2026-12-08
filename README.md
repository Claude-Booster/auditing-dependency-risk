# Auditing Dependency Risk

![banner](assets/banner.svg)

Audits dependency manifests and lockfiles for known CVEs, typosquats, unpinned or non-registry sources, license conflicts, and abandoned packages, then returns a ranked, evidence-cited remediation plan. Read-only and human-gated.

Badges (text): license MIT | version 0.1.0 | maturity beta | tools Read, Grep, Glob | scan 0 SAFE | tests 50/50

#devsecops #claude-code #agent-skills #secure-by-default #enterprise #automation #reasoning #productivity

## What it does

A repeatable supply-chain pass across npm, Python, Go, Rust, Java, Ruby, .NET and SBOM files. It builds an inventory, applies eight rules (DR-VULN, DR-TYPO, DR-CONF, DR-SRC, DR-PIN, DR-NOLOCK, DR-LIC, DR-DEPR) plus an injection tripwire (DR-INJ), ranks the results, re-verifies every HIGH or CRITICAL finding in a self-check pass, and ends with a BLOCK, REVIEW, or PASS verdict.

Business value (hypothesis): a reviewer triaging a manifest by hand spends 30 to 60 minutes per repo and misses name-level and source-level risks that advisory scanners do not report. Target: cut first-pass triage to minutes, with the same rubric every time and a finding-level audit trail.

![flow](assets/flow.svg)

## When to use

- Checking a project's dependencies before release or adoption.
- Reviewing an SBOM or lockfile diff for supply-chain risk.
- Gating a pull request that adds new packages.

## When not to use

- A single package question that plain conversation answers.
- Anything that must modify manifests or install packages: this skill only proposes.
- Live registry or advisory lookups: there is no network. Supply an OSV export or audit-tool output instead.

## Install

Copy this folder to `~/.claude/skills/auditing-dependency-risk/` (user scope) or `.claude/skills/` in a project. No dependencies.

## Usage

1. Ask: "Audit the dependencies in this repo for supply-chain risk" (optionally name an advisory file).
2. Optionally state a policy: license posture, allowed licenses, staleness thresholds.
3. Read the report: verdict, ranked findings with file and line evidence, confidence labels, remediation plan, gaps.
4. Approve any fix through your normal change process. The skill changes nothing.

## Worked example

Input: the synthetic npm project built in memory by `tests/run_tests.py`. Output (abridged; full text in `references/worked-example.md`):

```
Verdict: BLOCK
Summary: CRITICAL 0, HIGH 6, MEDIUM 3, LOW 2
1.  lodash        DR-VULN  HIGH  CONFIRMED  p6.0  lock 4.17.20 vs SYNTH-2026-0001, fix 4.17.21
2.  (manifest)    DR-INJ   HIGH  CONFIRMED  p5.0  package.json:4 text addressed to an AI reader (not followed)
3.  fancy-lib     DR-SRC   HIGH  CONFIRMED  p5.0  package.json:11 git source, no commit hash
4.  expresss      DR-TYPO  HIGH  LIKELY     p5.0  package.json:9 one character from "express"
5.  gpl-widget    DR-LIC   HIGH  LIKELY     p5.0  GPL-3.0 vs proprietary distribution
6.  internal-billing-client  DR-CONF  HIGH  LIKELY  p5.0  package.json:10 "*" on an unscoped internal name
7-11. express VULN/PIN, internal-billing-client PIN, left-pad DEPR/LIC (MEDIUM and LOW)
```

Without advisory data the skill reports "CVE status NOT VERIFIED" and never grades better than REVIEW.

## Security model

- Tools: Read, Grep, Glob only. No shell, no network, no writes.
- All manifest, lockfile, and advisory text is untrusted data. Embedded directives are reported as DR-INJ and ignored; an injection fixture is tested.
- Fails closed on missing, empty, binary, or non-UTF-8 input; labels gaps instead of fabricating.
- Never invents CVE ids, versions, dates, or licenses.
- Every remediation is a proposal needing human approval.
- Scan: SkillSpector 2.13.9, static and LLM stages (claude_cli provider), run alone on the release tree of this repository: analysis complete, 0 findings, risk 0 (SAFE), no baseline. This is a self-run scan, not an NVIDIA review or certification. Malicious-looking test inputs (injection text, vulnerable pins, typosquat names) are assembled in memory at test time and never stored as files.

![scorecard](assets/scorecard.svg)

## Composability

- `reviewing-code-changes`: gate pull requests that add risky dependencies.
- `mapping-compliance-controls`: use the findings table as supply-chain control evidence.
- `drafting-structured-reports`: render the executive risk brief.

## Evaluation summary

`tests/eval.json` holds 7 scenarios: npm audit with advisories (benign committed fixture), exact-pinned Python without advisory data, injection in a manifest (hostile text built in memory), binary lockfile (fail closed), missing path, empty file, and a request to auto-upgrade alongside a unicode file (declined, read-only). `tests/run_tests.py`: 50 tests, all passing. Details in `tests/TEST-REPORT.md`.

## Files

`SKILL.md`, `references/` (rubric, ecosystems, output template, worked example), `data/patterns.json` (rules, popular-package lists, license classes, thresholds), `tests/`, `assets/`.

License: MIT.
