# Ecosystems: manifests, lockfiles, what to read

| Ecosystem | Manifest | Lockfile | Notes |
|-----------|----------|----------|-------|
| npm / Node | package.json | package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml | Dependencies, devDependencies, optionalDependencies, peerDependencies. In package-lock v2/v3 each entry under "packages" has version, license, deprecated, resolved, dev. |
| Python | requirements*.txt, pyproject.toml, Pipfile, setup.cfg | poetry.lock, Pipfile.lock, pinned requirements with hashes | A requirements file with exact pins (double equals) acts as its own lock. A bare name or lower-bound only is unpinned. A git+ line or an editable path is a non-registry source. |
| Go | go.mod | go.sum | Pseudo-versions pointing at commits are commit-pinned. A replace directive to a path or other module is a source change: flag it. |
| Rust | Cargo.toml | Cargo.lock | A caret requirement is the Cargo default; LOW when Cargo.lock is committed. Git dependencies without rev are DR-SRC HIGH. |
| Java | pom.xml, build.gradle | gradle.lockfile | Dynamic versions (plus sign, LATEST, RELEASE, version ranges) are DR-PIN. |
| Ruby | Gemfile | Gemfile.lock | git and path sources are DR-SRC. |
| .NET | *.csproj, packages.config | packages.lock.json | Floating versions (asterisk) are DR-PIN. |
| SBOM | CycloneDX or SPDX JSON | n/a | Treat components as the inventory; licenses come from the license fields. |

## Reading procedure

1. Glob for the manifest names above under the scope path (skip vendored directories such as node_modules and virtual environments, and say so under Gaps).
2. Read each manifest in full if small; for large lockfiles Grep for `"deprecated"`, `"license"`, `"resolved"` patterns and the specific packages of interest.
3. Map each dependency to a row: declared spec, locked version, direct or transitive, license, source.
4. Line numbers: use Grep with line numbers to cite evidence.

## Source classification

- Registry: default. Fine.
- git or URL: use `nonregistry_prefixes` and `commit_pin_regex` from `data/patterns.json`.
- Local file or path: LOW in dev tooling; HIGH if it is a runtime dependency of a published package (it will not resolve elsewhere).
- A lockfile `resolved` host that differs from the project's registry is a DR-SRC finding, confidence LIKELY.

## Applying the pinning patterns

The pinning patterns in `data/patterns.json` (range, open, commit-pin, exact) are anchored to a bare version string, for example `^4.17.1` or `1.2.x`. Apply them to the extracted version value of each dependency, not to raw manifest lines: they will not match a raw line through Grep. To find candidate raw lines with Grep, use an unanchored recipe such as `"[^"]+": "(\^|~|\*|latest|[0-9]+\.[xX*])` for JSON manifests, or lines in a requirements file that lack a double-equals sign. Then read each hit, extract the version value, and apply the data patterns to it.

## Hybrid advisory data

The skill has no network. For CVE matching the user may supply an OSV JSON export, or output from an audit tool run by the user. Accepted shape (minimum): list of entries with id, ecosystem, package, affected range or fixed version, and a CVSS score. Anything else: ask once, or label NOT VERIFIED.
