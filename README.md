# NanoSwarm

NanoSwarm is an Omarchy 4.5/4.6+ bar widget with a Rust vulnerability-triage backend. The Omarchy shell UI requires QML; Rust provides the backend CLI and tests. The plugin icon is a plain-text shield guard icon.

## Vision and purpose

NanoSwarm makes installed-artifact vulnerability triage visible directly in Omarchy: packages, images, configuration, ports, and kernel metadata are inspected read-only, with explicit evidence and unknown states.

### Why the plugin is necessary

The QML bar and panel put that evidence where the user works, while the Rust backend provides reusable scanning, parsing, and reporting. This combines an accessible dashboard with a testable, pinned CLI rather than hiding results in a separate tool.

### Safety and user control

The vision is readable installed-artifact triage, explicit provenance and remediation guidance, safe read-only operation, and user-controlled external submissions. See [vision.md](vision.md) for the full vision and boundaries.

## Documentation map

### Behavior, sources, commands, and tests

- Package views: `Panel.qml`, `rust/src/packages.rs`, and `rust/src/kernel.rs`; commands `scan-omarchy-packages`, `scan-arch-packages`, `kernel-view-scan`, and `package-status`; tests `scanner_buttons_gherkin` and `package_inventory_gherkin`; issue #38.
- Per-view and global scanning: `rust/src/all_views.rs`, `nanoswarm scan-all-views`, and `all_view_scanning_gherkin`; issue #46.
- Aggregated guard: `rust/src/guard.rs`, `guard-status`, and `guard_icon_gherkin`; issue #39.
- Unified triage dashboard: `Panel.qml`, `rust/src/dashboard.rs`, `nanoswarm dashboard-status`, and `triage_dashboard_gherkin`; issue #21.
- Agent-assisted finding explanation: `rust/src/agent.rs`, `nanoswarm agent-finding-prompt`, `nanoswarm agent-finding`, and `agent_assistance_gherkin`; issue #22.
- Explicit pentest-style analysis for uncovered packages and affected configurations: `agent-pentest-prompt`, `agent-pentest`, `agent-pentest-report`, and `agent_pentest_gherkin`; issue #56.
- Provenance and validated links: `rust/src/provenance.rs` and `provenance_links_gherkin`; issue #23.
- Validation workflow: `hooks/pr-preflight.sh`, `rust/dagger-pipeline/src/main.rs`, and the Make targets below; issue #5.

## Install

The repository is public. Install directly from GitHub:

```sh
omarchy plugin add https://github.com/andyholst/NanoSwarm.git --enable --yes
```

For a local checkout:

```sh
omarchy plugin add /home/asimov/repository/git/NanoSwarm --enable --yes
```

## Rust backend

```sh
cd rust
cargo build --release
```

Install the resulting `nanoswarm` binary on `PATH`, or adjust the fixed command in `BarWidget.qml`.

The CLI accepts `name|severity` lines from a file or stdin. Severity is `critical`, `high`, `medium`, or `low`; output is sorted by severity and then name.

```sh
printf 'CVE-2026-0002|low\nCVE-2026-0001|high\n' | nanoswarm
```

`nanoswarm stardate` prints the current TNG-style stardate from the UTC clock. There is no official universal stardate; this uses the fan mapping `TNG year = Gregorian UTC year + 340`, stardate zero at year 2323, and 1000 units per UTC year:

```text
stardate = (UTC_year + 340 - 2323) * 1000 + elapsed_fraction_of_UTC_year * 1000
```

## Docker image scanning

Runtime actions invoke the installed pinned `nanoswarm` CLI directly; they never invoke Make or Dagger. Reports are written to the user data folder outside the Omarchy plugin watch directory:

```text
~/.local/share/nanoswarm/reports
```

Scan every downloaded local Docker image with:

```sh
nanoswarm scan-local-images ~/.local/share/nanoswarm/reports
```

The command lists and exports images through the pinned `bollard` Docker API and runs the pinned Trivy 0.77.0 CLI from `~/.local/share/nanoswarm/reports/.trivy/trivy` after SHA-256 digest verification. It writes per-image reports under `images/` and combines them into `docker-cve-report.json`. A missing CLI or Docker daemon produces a clear error.

The Docker images section lists those findings in severity order with severity colors; clicking a finding opens a full-screen top-level detail window with readable package, severity, fix, NVD description, and reference text. The Generate CVE reports button runs `nanoswarm scan-local-images` directly and refreshes the list. Escape closes the detail and panel. Live NVD/OSV lookups use pinned Rust `ureq` with HTTPS-only requests, a 30-second timeout, and a 2 MiB read limit. Each row has an Agent button for remediation.

Parse and sort the raw report with the Rust CLI:

```sh
nanoswarm parse-image-report ~/.local/share/nanoswarm/reports/report.json
```

Local Docker findings record image repository, digest, target layer, package, severity, CVE/advisory, fixed version, and source. Provenance is `known` only when a digest reference is available; otherwise `provenance_status` and digest are explicitly `unknown`, and maintainer is `unknown`. Validation images prefer digest-pinned Chainguard Wolfi/Rust images; Alpine is only a local test fallback.

## Package scanning

Package scans also invoke the installed CLI directly. With an Arch Security Tracker JSON at `~/.local/share/nanoswarm/reports/arch-tracker.json`, run:

```sh
nanoswarm scan-arch-packages ~/.local/share/nanoswarm/reports/arch-tracker.json ~/.local/share/nanoswarm/reports/arch-cve-report.json
nanoswarm scan-omarchy-packages ~/.local/share/nanoswarm/reports/arch-tracker.json ~/.local/share/nanoswarm/reports/omarchy-cve-report.json
```

### Package view actions and statuses

The QML dashboard exposes explicit **Scan Omarchy/AUR**, **Scan Arch packages**, and **Scan kernel packages** buttons in their respective views. Each button invokes the installed pinned `nanoswarm` CLI directly, without Docker images or Make/Dagger application runtime. The kernel button runs `nanoswarm kernel-view-scan REPORT_DIR`, which reuses kernel inventory and scanning and writes `kernel-inventory.json`, `kernel-cve.json`, and `kernel-actionable.json` under the report directory.

Run `nanoswarm package-status REPORT_JSON` to read a normalized report without modifying it. Its JSON status is explicitly `vulnerable`, `uncovered`, `unavailable`, or `no-known-vulnerability`; missing, malformed, uncovered, and unavailable evidence is never presented as safe. The dashboard uses the same status command to list findings and uncovered entries in each package view.

Run `nanoswarm dashboard-status REPORT_DIR` to read all normalized reports without modifying them. The unified JSON contains per-layer artifact summaries, severity-sorted entries, fixed versions, sources, remediation, provenance, and explicit unavailable coverage states for issue #21.

To combine local Arch, OSV, and NVD JSON data, run:

```sh
nanoswarm match-package-advisories arch \
  ~/.local/share/nanoswarm/reports/arch-tracker.json \
  ~/.local/share/nanoswarm/reports/osv.json \
  ~/.local/share/nanoswarm/reports/nvd.json \
  ~/.local/share/nanoswarm/reports/arch-advisory-report.json
```

This command reads package metadata and local advisory JSON directly in Rust. Arch and OSV matches use package-manager version semantics; NVD enriches matching CVE identifiers with severity and URLs. NVD package-version matching is explicitly unavailable because NVD records do not provide those ranges. Source failures and uncovered packages are reported rather than treated as safe.

## All-view scanning

Every one of the six views has an explicit read-only scan button: Omarchy/AUR, Arch packages, kernel packages, configuration, Docker images, and open ports. The global **Scan all views** button invokes `nanoswarm scan-all-views REPORT_DIR` directly through the installed pinned CLI, without Make/Dagger application runtime or a second Quickshell process.

```sh
nanoswarm scan-all-views ~/.local/share/nanoswarm/reports
```

The command scans all six views and writes the normalized reports plus `all-views-status.json`. Configuration and ports share `configuration-cve-report.json`; ports is derived without another ports scan. The summary preserves per-view scan and coverage states, including `uncovered`, `unavailable`, and `partial`, so failed or incomplete evidence is not presented as safe. External submissions remain disabled and require explicit per-report confirmation under #9. See `all_view_scanning_gherkin` and `hooks/pr-preflight.sh`.

## Configuration and listening-port checks

Run `nanoswarm scan-hardening ~/.local/share/nanoswarm/reports/configuration-cve-report.json` to read firewall policy, SSH and sudo configuration, sysctl values, plugin manifests, and `/proc/net` listening sockets. The scanner never modifies configuration or executes plugin content. Findings include the exact path, evidence, severity, and remediation. Each check reports `available` or `unavailable`; unreadable sources are explicit rather than safe. Listening-port findings include host, port, protocol, and evidence. Made-up insecure fixtures cover every check and verify that configuration fixtures remain unchanged.

The normalized reports are `docker-cve-report.json`, `arch-cve-report.json`, `omarchy-cve-report.json`, `configuration-cve-report.json`, and `kernel-cve.json`. Package discovery reads Arch `desc` files and Omarchy plugin manifests directly in Rust; the Rust application does not invoke `pacman` or `omarchy plugin list`. Local image scanning invokes the digest-pinned Trivy CLI at `~/.local/share/nanoswarm/reports/.trivy/trivy`. Arch findings use the Arch Security Tracker; packages without a matching advisory are reported as uncovered. Run `nanoswarm inventory` to print a combined inventory with Omarchy packages before Arch packages. Each entry includes package, installed version, source, and an explicit `uncovered` or `unavailable` status. Run `make clean REPORT_DIR=/path/to/reports` manually to remove old raw Trivy files and CVE reports before a new scan.

## Actionable CVE reports

Combine any generated normalized reports into one report under NanoSwarm's plugin storage folder:

```sh
nanoswarm write-actionable-report \
  ~/.local/share/nanoswarm/reports/docker-cve-report.json \
  ~/.local/share/nanoswarm/reports/arch-cve-report.json \
  ~/.local/share/nanoswarm/reports/omarchy-cve-report.json \
  ~/.local/share/nanoswarm/reports/configuration-cve-report.json \
  ~/.local/share/nanoswarm/reports/actionable-cve-report.json
```

The aggregate groups findings by Critical/High/Medium/Low/Unknown and records each finding's affected artifact origin (image repository/digest/layer/configuration or package/version), severity, advisory/upstream links, remediation evidence, fixed version when known, hotfix-rescan verification pending separate tracking, maintainer, contribution channel, and proposal text for a reproducible upstream submission. Missing provenance is explicitly `unknown`; external submissions remain disabled and every proposed filing requires explicit per-report user confirmation. The panel's Agent action uses the same read-only approval boundary instead of applying patches automatically.

## Hotfix rescan verification

Run `nanoswarm verify-hotfix SECTION PACKAGE BEFORE_PACKAGES AFTER_PACKAGES TRACKER_JSON OSV_JSON NVD_JSON HOTFIX_VERSION OUTPUT_DIR`. The before/after package inventories are JSON arrays with `name`, `version`, and `source`, plus optional `repository`, `digest`, `layer`, `maintainer`, and `contribution_channel` provenance. Both snapshots are rescanned with the same current Arch, OSV, and NVD data. The output directory contains `before.json`, `after.json`, `before-actionable.json`, `after-actionable.json`, and `hotfix-rescan.json`. Closure is `verified` only when the exact hotfix version is present, old versions are absent, current Arch/OSV data is available, and the after rescan clears the target findings; otherwise findings remain `open`. The command does not modify packages or images and never submits external reports. Made-up older package fixtures verify that CVEs are found before the hotfix and removed afterward.

## Kernel scanning

Collect live kernel metadata with `nanoswarm kernel-inventory /proc/sys/kernel/osrelease /var/lib/pacman/local OUTPUT_JSON`, then run `nanoswarm kernel-scan INVENTORY_JSON TRACKER_JSON OSV_JSON NVD_JSON OUTPUT_DIR`. The inventory stage reads pacman `desc` files without modifying them, selects kernel packages rather than headers, and records running-kernel version, installed versions, upstream URLs, packagers, and explicit unavailable or uncovered statuses. The scan stage reuses the package advisory matcher and #9 actionable reporter, writing `kernel-cve.json` and `kernel-actionable.json`. Unknown provenance, maintainer, contribution channel, fixed version, and source data remain explicit; unavailable data is not treated as safe. Made-up vulnerable kernel package fixtures verify CVE detection and actionable provenance without changing the host kernel or submitting external reports.

## Scanner quality and safety

The Rust backend keeps package, Docker, configuration, port, kernel, and hotfix-rescan logic reusable and read-only. Package metadata and advisory inputs are parsed without executing untrusted package content; third-party runtime CLIs remain pinned and direct, while Make/Dagger are validation-only. Run `cargo fmt --check --manifest-path rust/Cargo.toml`, `cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm`, and `cargo clippy --locked --manifest-path rust/Cargo.toml --bin nanoswarm -- -D warnings` for local quality checks. `hooks/rust-style-check.sh` enforces module documentation and the 1000-line Rust file limit. `hooks/pr-preflight.sh` runs the complete #5 validation workflow, including tests, lint, plugin validation, packaging, installation, plugin testing, and hook checks. The dedicated `scanner_quality_gherkin` target covers the module and fixture contract.

## Usage

`kernel-inventory` and `kernel-scan` provide read-only running-kernel and installed-kernel-package collection. `open-browser HTTPS_URL` opens only validated HTTPS links through the digest-pinned `/usr/bin/xdg-open`; malformed, non-HTTPS, and credential-bearing URLs are rejected. Vulnerability detail views expose labeled CVE, advisory, maintainer/upstream, and repository actions as plain text. Pacman and plugin manifests provide best-effort maintainer, upstream, repository, contribution, and SBOM provenance; missing metadata remains explicitly `unknown`.

Click the swarm icon in the Omarchy bar to open the full-screen system console. The console provides mouse and keyboard navigation across Omarchy packages, Arch packages, kernel packages, configuration files, Docker images, and open ports. The Rust CLI remains available separately. The widget and panel use `Commons.Translations` and the flat JSON catalog in `i18n/en.json`.

## Guard icon

The bar uses a plain-text Material Design shield glyph. Run `nanoswarm guard-status ~/.local/share/nanoswarm/reports` to aggregate the normalized Docker, Omarchy, Arch, configuration, and kernel reports. The QML icon refreshes when the panel opens and after Docker report generation.

### Status meaning

- Red: unresolved critical findings.
- Yellow: high-severity findings without critical findings.
- Green: complete report coverage with no critical, high, uncovered, or unavailable inputs.
- Neutral blue: unavailable, uncovered, stale, or incomplete evidence; this is not a safe result.

The guard command is read-only and invokes the installed pinned CLI directly. It does not modify packages, images, configurations, repositories, or external targets.

## Agent integration hook

Run `make hook-check` to validate the hook script and `make hook-install` to install it as the `nanoswarm-agent` Omarchy hook. Then run either explicit mode:

```sh
omarchy hook nanoswarm-agent <package-or-config-path>
omarchy hook nanoswarm-agent <report-json> <section>
omarchy hook nanoswarm-agent <report-json> <section> <index>
```

The one-argument mode invokes the installed `nanoswarm agent-prompt` CLI directly. The two-argument mode invokes `nanoswarm agent-pentest REPORT_JSON SECTION`, which launches the interactive Omarchy agent and does not return its report to QML. `nanoswarm agent-pentest-report REPORT_JSON SECTION` invokes Hermes one-shot mode directly, with bounded turns/time, no `--yolo`, full-report instructions, and bounded nonempty stdout; the QML **Pentest analysis** action uses this command and displays the returned report. `nanoswarm agent-pentest-prompt REPORT_JSON SECTION` prints the bounded prompt without invoking the agent; large reports are read from their original path. The finding mode invokes `nanoswarm agent-finding`, which builds an exact read-only prompt from the selected report row for issue #22. `nanoswarm agent-finding-prompt REPORT_JSON SECTION INDEX` prints that prompt without invoking the agent. No mode invokes Make or Dagger, starts an agent automatically, modifies configuration, performs exploitation, or files maintainer issues automatically. External submissions require explicit per-report approval under #9, and hotfix closure requires before/after rescan evidence under #14.

## Dependencies

- Omarchy 4.5/4.6+ with Qt 6.12
- Rust and Cargo for the backend
- The `nanoswarm` binary on `PATH` for bar-button execution

## Continuous documentation maintenance

### Keep documentation synchronized

When behavior or validation changes, update `README.md` and `vision.md` together with the corresponding OpenSpec change under `openspec/changes/`, its `features/` scenario, and its dedicated Rust test target. Register that target in `rust/Cargo.toml` and `rust/dagger-pipeline/src/main.rs`, then run `hooks/pr-preflight.sh`. The `documentation_vision_gherkin` target checks heading hierarchy, cross-references, vision, and the documented validation boundary; it runs as part of the complete preflight suite. GitHub Actions runners and workflows are never run.

## Development

### Validation workflow

All Makefile stages are defined in the Rust Dagger SDK pipeline at `rust/dagger-pipeline` and invoked through `dagger run`:

Rust unit tests cover Trivy JSON parsing, normalized report writing, local image ID deduplication, metadata parsing, and digest formatting. Direct integration tests cover real Arch and Omarchy metadata plus pinned Omarchy and Trivy CLI invocation. Make and Dagger run only tests, linting, CI, packaging, installation, and plugin validation.

Fallback CLI integration is tested directly, outside Make and Dagger:

```sh
cargo test --locked --manifest-path rust/Cargo.toml --test runtime_fallback_cli
```

```sh
make dagger-version-check
make test
make lint
make omarchy-plugin-validation
make package
make install INSTALL_ROOT=/path/to/install/root
make plugin-test
make hook-check
```

Before pushing a PR, run the complete suite and bump the patch version by `0.0.1` in both `rust/Cargo.toml` and `manifest.json`.

`make pr-preflight` fetches the latest `origin/main`, checks Rust pins, style, OpenSpec/Gherkin mapping, and the single patch increment, then runs the complete suite and checks the diff. `make lint` uses `qmllint` when available; otherwise it prints that `qmllint` was not run and uses `omarchy agent look plugin` for preview validation. GitHub Actions runners and workflows are never run.

## Remove

```sh
omarchy plugin remove io.github.andyholst.nanoswarm
```
