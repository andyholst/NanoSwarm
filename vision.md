# NanoSwarm vision

NanoSwarm should intelligently scan installed Omarchy and Arch packages, Docker images, and common Omarchy, Arch, and other Linux configuration files for CVE vulnerabilities and hardening gaps.

## Scan scope and evidence

- Scan Omarchy packages first, then Arch packages.
- Use pinned Arch Security Tracker/OSV data and package-manager metadata; report uncovered package sources explicitly instead of treating them as safe.
- Inspect Docker images read-only without starting or modifying containers.
- Parse common Omarchy, Arch, and other Linux configuration files read-only for open listening ports and missing hardening controls.
- Produce a report grouped as Critical, High, Medium, and Low, including package/image/configuration, version, CVE/advisory, severity, evidence, source, and fixed version when known.
- Report when the Docker daemon or another required data source is unavailable instead of silently ignoring it.

## Default agent and remediation

- Integrate with the Omarchy default agent so it can analyze a user-selected package, image, or configuration read-only and produce an analysis and remediation report.
- Search the proper maintainer channel for an existing report before filing anything.
- Patch directly only when safe and approved; otherwise create a maintainer issue, PR patch, or comment only after explicit user confirmation.
- Test the patch and update the package to the hotfix version, then rescan the shipped package or image and record before/after evidence. A merged PR alone is not proof of closure.
- Never file maintainer issues, PRs, or comments automatically or publicly without approval.

## Implementation constraints

- The Omarchy shell UI remains QML.
- The Rust backend performs scanning, analysis, and reporting.
- Use pinned data sources and read-only inspection wherever possible; never execute untrusted package content.

## Supply-chain and scanner implementation

- Every Dagger engine stage runs in a digest-pinned Wolfi image with pinned CLIs.
- Use Rust libraries for parsing and reporting when available.
- Pin direct Rust dependencies exactly and pin `RUST_IMAGE` by `sha256` digest.
- Write CVE reports to the NanoSwarm plugin storage folder.
- Cover Omarchy packages, Arch packages, Docker images, Linux configuration, and the installed kernel.
- Prefer headless, distroless, Wolfi, or Chainguard Docker images pinned by digest to minimize attack vector; Alpine is only a local test fallback.
- Fully test Rust code and CLI binaries with made-up vulnerable packages and older images, including an older slim Arch base image, to verify CVE detection.
