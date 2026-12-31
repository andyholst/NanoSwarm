# NanoSwarm

NanoSwarm is an Omarchy 4.5/4.6+ bar widget with a Rust vulnerability-triage backend. The Omarchy shell UI requires QML; Rust provides the backend CLI and tests. The plugin icon is a Federation-style security badge.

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

Run a read-only Trivy scan through the digest-pinned Wolfi Dagger container. The target image is saved as a tarball and is not started or modified:

```sh
make scan-image IMAGE=docker.io/library/archlinux@sha256:823e937464d1528b306a8e1137ef406b9c56e5fee43c7a19e93684d554af74e1
```

This older Arch image is a verification fixture. Reports are written to the user data folder outside the Omarchy plugin watch directory:

```text
~/.local/share/nanoswarm/reports/report.json
```

To scan every downloaded local Docker image through the Dagger development pipeline, run `make scan-local-images`. It writes per-image reports under `images/` and combines them into `docker-cve-report.json`. The runtime button uses `nanoswarm scan-local-images`, which lists and exports images through the pinned `bollard` Docker API and runs the pinned Trivy CLI.

The Docker images section lists those findings in severity order with severity colors; clicking a finding opens a full-screen top-level detail window with readable package, severity, fix, NVD description, and reference text. The Generate CVE reports button runs `nanoswarm scan-local-images` directly and refreshes the list; Make targets are for development and test validation only. Escape closes the detail and panel. Live NVD/OSV lookups use pinned Rust `ureq` with HTTPS-only requests, a 30-second timeout, and a 2 MiB read limit. Each row has an Agent button for remediation.

Parse and sort the raw report with the Rust CLI:

```sh
nanoswarm parse-image-report ~/.local/share/nanoswarm/reports/report.json
```

## Package scanning

Run the package scans individually or chain all three scans:

```sh
make scan-arch-packages
make scan-omarchy-packages
make scan
```

`make scan` runs `scan-image`, `scan-arch-packages`, and `scan-omarchy-packages`, updating the reports in the user NanoSwarm data reports folder without cleaning old files. Run `make clean` manually to remove old raw Trivy files and CVE reports before a new scan. The new normalized reports are `docker-cve-report.json`, `arch-cve-report.json`, and `omarchy-cve-report.json`. Arch findings use the Arch Security Tracker; Omarchy plugins without a matching advisory are reported as uncovered. `make test` also runs `make scan`, so reports are updated during the test suite without cleaning the folder.

## Usage

Click the swarm icon in the Omarchy bar to open the full-screen system console. The console provides mouse and keyboard navigation across Omarchy packages, Arch packages, configuration files, Docker images, and open ports. The Rust CLI remains available separately. The widget and panel use `Commons.Translations` and the flat JSON catalog in `i18n/en.json`.

## Agent integration hook

Run `make hook-check` to validate the hook script and `make hook-install` to install it as the `nanoswarm-agent` Omarchy hook. Then run:

```sh
omarchy hook nanoswarm-agent <package-or-config-path>
```

The hook invokes the Omarchy default agent with a read-only analysis prompt. It never files maintainer issues automatically.

## Dependencies

- Omarchy 4.5/4.6+ with Qt 6.12
- Rust and Cargo for the backend
- The `nanoswarm` binary on `PATH` for bar-button execution

## Development

All Makefile stages are defined in the Rust Dagger SDK pipeline at `rust/dagger-pipeline` and invoked through `dagger run`:

Rust unit tests cover Trivy JSON parsing, normalized report writing, local image ID deduplication, host-command exit handling, and Trivy exec arguments. The pinned Trivy CLI runs in the Wolfi image during `make scan-image` and `make scan-local-images`.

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

## Remove

```sh
omarchy plugin remove io.github.andyholst.nanoswarm
```
