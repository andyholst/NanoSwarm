# NanoSwarm vision

NanoSwarm should make installed-artifact vulnerability triage readable and actionable inside Omarchy, while keeping scanning read-only and external submissions under explicit user control.

## Purpose and necessity

The plugin connects the Omarchy QML dashboard to a pinned Rust backend. It is necessary because vulnerability evidence is most useful when it appears in the user's shell workflow, with provenance, coverage, and remediation guidance attached to the artifact.

### Why the Omarchy plugin is necessary

- `BarWidget.qml` and `Panel.qml` provide the accessible guard icon, package views, scan buttons, and detail actions.
- `rust/src/main.rs` exposes the direct `nanoswarm` CLI; `rust/src/packages.rs` and `rust/src/kernel.rs` implement package and kernel scanning.
- The dashboard and backend share the same reports instead of requiring users to interpret separate tools.

### Safe, evidence-based operation

The vision is readable installed-artifact triage, explicit provenance and remediation guidance, safe read-only operation, and user-controlled external submissions. Missing, uncovered, stale, or unavailable evidence remains unknown rather than safe.

## Scan scope and evidence

### Package, image, configuration, and kernel coverage

- Scan Omarchy/AUR and Arch packages through `scan-omarchy-packages` and `scan-arch-packages`; use the per-view buttons in `Panel.qml` and the `scanner_buttons_gherkin` scenarios for issue #38.
- Inspect local Docker images with `scan-local-images` and `docker-cve-report.json`; aggregate them in `rust/src/guard.rs` with `nanoswarm guard-status` and `guard_icon_gherkin` for the aggregated icon in issue #39.
- Read common Omarchy, Arch, and Linux configuration files with `scan-hardening`; report open ports and missing hardening controls without modifying them. Configuration and ports share the hardening report for issue #46.
- Scan all six views from the global **Scan all views** button with `nanoswarm scan-all-views`; see `rust/src/all_views.rs` and `all_view_scanning_gherkin` for issue #46.
- Aggregate normalized package, image, configuration, kernel, and port reports with `nanoswarm dashboard-status` and `rust/src/dashboard.rs` for the unified dashboard in issue #21 and `triage_dashboard_gherkin`.
- Collect running and installed kernel metadata with `kernel-inventory` and `kernel-view-scan`; see `rust/src/kernel.rs` and `kernel_scanning_gherkin`.

### Explicit unknown states and provenance

- Use pinned Arch Security Tracker, OSV, and NVD data where available; packages without a matching advisory are `uncovered`, and unavailable sources are `unavailable`.
- `package-status` distinguishes `vulnerable`, `uncovered`, `unavailable`, and `no-known-vulnerability` in `rust/src/view_status.rs`.
- Preserve package, image, configuration, and kernel provenance in `rust/src/provenance.rs`; see `provenance_links_gherkin` and issue #23.
- Report grouped Critical, High, Medium, Low, and Unknown findings with artifact, version, CVE/advisory, severity, evidence, source, and fixed version when known.

## Default agent and remediation

### User-controlled submissions

- Integrate with the Omarchy default agent only for read-only analysis of a user-selected artifact.
- Search the proper maintainer channel before filing anything; patch only when safe and approved.
- Test a hotfix and rescan before/after evidence; a merged PR alone is not proof of closure.
- Never file maintainer issues, PRs, or comments automatically or publicly without per-report confirmation, as required by issue #9.
- Generate finding-specific agent prompts with `nanoswarm agent-finding-prompt` and invoke them only through explicit user action with `nanoswarm agent-finding`; see `rust/src/agent.rs` and `agent_assistance_gherkin` for issue #22. Hotfix closure remains subject to before/after rescan evidence under #14.

## Implementation and documentation map

### QML and Rust boundaries

- The Omarchy shell UI remains QML; Rust provides scanning, analysis, reporting, and tests.
- Runtime actions invoke the installed pinned `nanoswarm` CLI directly. Make and Dagger are validation-only, never application runtime.
- Pin direct Rust dependencies exactly and pin Dagger images by `sha256` digest; do not execute untrusted package content.

### Commands, issues, and tests

- `README.md` links package views (#38), per-view and global scanning (#46), the guard icon (#39), the unified dashboard (#21), agent-assisted findings (#22), provenance (#23), and validation (#5) to source files, CLI commands, and test targets.
- `hooks/pr-preflight.sh` runs the complete Rust, QML, plugin, packaging, installation, and hook validation suite.
- GitHub Actions runners and workflows are never run.

### Continuous documentation maintenance

When behavior or validation changes, update `README.md` and this file together with the OpenSpec change under `openspec/changes/`, its `features/` scenario, and its dedicated Rust test target. Register the target in `rust/Cargo.toml` and `rust/dagger-pipeline/src/main.rs`, then run `hooks/pr-preflight.sh`. This keeps documentation synchronized rather than treating it as a one-time update.
