# PR #11 acceptance tasks

- [x] Issue #11 AC1: target images are not started or modified; Trivy runs in a digest-pinned Dagger scanner container — tested by `rust/tests/trivy_gherkin.rs` and `make scan-image`.
- [x] Issue #11 AC2: findings include image, package, CVE, severity, fixed version, and source — tested by `rust/tests/trivy_gherkin.rs` and `rust/src/scanner.rs`.
- [x] Issue #11 AC3: JSON parsing and severity ordering are tested — tested by `rust/tests/trivy_gherkin.rs`, `rust/tests/cli.rs`, and Rust unit tests.
- [x] Issue #11 AC4: missing Trivy or Docker daemon is reported clearly — tested by `make scan-image` failure handling.
- [x] Issue #11 AC5: CVE reports are written outside the Omarchy plugin watch directory to avoid plugin reloads — tested by `make scan-image` and `rust/tests/trivy_gherkin.rs`.
- [x] Issue #11 AC6: target image selection minimizes attack vector; Alpine is only a test fallback — documented in `vision.md` and `README.md`.
- [x] Issue #11 AC7: all Dagger engine stages run in a digest-pinned Wolfi image with pinned CLIs — tested by `hooks/rust-pin-check.sh` and `make test`.
- [x] `make test` runs Rust unit tests for Trivy JSON parsing/report writing, local image ID deduplication, and Dagger pipeline Trivy command construction; `make scan-image local` scans downloaded Docker image IDs — tested by Rust unit tests, `rust/tests/trivy_gherkin.rs`, and `make scan-local-images`.
- [x] Docker images section displays the mounted `docker-cve-report.json` with severity ordering, colors, a clickable full-screen `OverlayWindow`, exact local finding details, Escape dismissal, readable package/severity/fix text, live database detail, and Agent buttons — tested by `rust/tests/trivy_gherkin.rs` and `make omarchy-plugin-validation`.
- [x] Docker Generate CVE reports button invokes `nanoswarm scan-local-images` directly and never invokes Make — tested by `rust/tests/docker_button_gherkin.rs`.
- [x] `make scan` chains `scan-image`, `scan-arch-packages`, and `scan-omarchy-packages` without cleaning old reports — verified by `make test` returning 0.
- [x] `make clean` removes old raw Trivy files, per-image reports, and CVE reports from the user data reports folder — documented in `README.md` and `Makefile`.
- [x] `make test` stores updated `docker-cve-report.json`, `arch-cve-report.json`, and `omarchy-cve-report.json` in the user NanoSwarm data folder without cleaning — verified after `make test` returned 0.
- [x] Local image discovery and export use pinned `bollard` Docker API calls rather than the Docker CLI — tested by `cargo test --locked` and a direct installed scan returning 0.
