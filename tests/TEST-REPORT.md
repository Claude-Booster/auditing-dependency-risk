# Test report: auditing-dependency-risk

Command: `python -B tests/run_tests.py` (stdlib unittest). Result: **Ran 50 tests, OK** (0 failures, 0 errors).

| Class | Tests | Covers |
|-------|-------|--------|
| TestGoldenFindings | 14 | Golden findings for the in-memory npm and Python projects (including DR-INJ), advisory adds only DR-VULN, x-ranges, permissive and unclassified licenses, no duplicate license ids, negative cases, commit-pinned git, range vs lockfile, CVSS bands, short-name skip |
| TestEdgeAndGuard | 7 | Missing path, empty, binary, non-UTF-8 fail closed; unicode reads; 50,000-line input audits to zero findings; SKILL.md documents guard text |
| TestInjection | 3 | Injected note adds exactly one DR-INJ finding and changes nothing else (npm and Python); benign text is not flagged; SKILL.md states the untrusted-data rule |
| TestWorkedExample | 8 | Sections, golden findings present, summary counts, cited manifest lines and quotes match the generated fixture, priority formula and order, human gate |
| TestDataAndSchemas | 5 | Regexes compile, no look-around in data patterns, rule ids documented, eval.json schema (7 scenarios, files exist, inline inputs), eval expectations hold on committed fixtures |
| TestSkillValidator | 13 | name, description limits, allowed-tools, owner ACME and MIT license, consistent fail-closed wording, body length, referenced files, layout, forbidden strings and hidden characters, no absolute paths, static SVGs, no pycache |

The rule logic is LLM reasoning at run time. The test module mirrors it as a small reference implementation driven by `data/patterns.json` so the rules and golden outputs are checked deterministically.

## SkillSpector static scan

`scan_skill.py <skill> --out <scratch>`: SkillSpector 2.13.9, static and LLM stages (claude_cli provider), run alone on the release tree of this repository: analysis complete, 0 findings, risk 0 (SAFE), no baseline. This is a self-run scan, not an NVIDIA review or certification.
Vulnerable pins, typosquat names, and injection text are built in memory from fragments in `tests/run_tests.py`; no malicious fixture is stored on disk. Only benign fixtures remain (empty, binary and unicode edge files, exact-pinned mixed-npm and mixed-python eval inputs, golden findings JSON).
