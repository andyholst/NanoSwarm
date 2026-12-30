# NanoSwarm vision

NanoSwarm should intelligently scan installed Omarchy and Arch packages, Docker images, and configuration files for CVE vulnerabilities and hardening gaps.

## Scanning and reporting

- Scan Omarchy packages first, then Arch packages.
- Inspect Docker images read-only without starting or modifying containers.
- Parse configuration files read-only and check for open listening ports and missing hardening controls.
- Match package/version data against pinned CVE data.
- Produce a report grouped as Critical, High, Medium, and Low, including package, version, CVE, severity, evidence, and source.
- Report when the Docker daemon or another required data source is unavailable instead of silently ignoring it.

## Omarchy agent integration

- Integrate with the Omarchy default agent so it can analyze a user-selected package and produce an analysis and remediation report.
- Search the proper maintainer channel for an existing report before filing anything.
- If no equivalent issue exists, file an issue to the proper maintainer channel only after explicit user confirmation.
- Never file maintainer issues automatically or publicly without approval.

## Implementation constraints

- The Omarchy shell UI remains QML.
- The Rust backend performs scanning, analysis, and reporting.
- Use pinned data sources and read-only inspection wherever possible.
