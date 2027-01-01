# Docker hardening tasks

- [x] Docker inspection does not start or modify containers — cargo test --locked --manifest-path rust/Cargo.toml --test docker_hardening_gherkin rc=0.
- [x] Docker findings include image repository/digest, package or layer, severity, CVE/advisory, fixed version when known, and source — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm scanner::tests::image_metadata_and_provenance_are_explicit rc=0.
- [x] Docker provenance, maintainer, and advisory links use #23 when known; unknown metadata is explicit — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm scanner::tests::image_metadata_and_provenance_are_explicit rc=0.
- [x] Docker targets prefer minimal headless/distroless/Wolfi images pinned by digest; Alpine is only a test fallback — cargo test --locked --manifest-path rust/Cargo.toml --test docker_hardening_gherkin rc=0.
- [x] Tests include an older slim Arch base image to verify CVE detection — NANOSWARM_ARCH_IMAGE=archlinux/archlinux@sha256:4ab06cff2c6dc7d9d867d95ab6c039c507a656f4cdbaba396f4884763bfb10c3 cargo test --locked --manifest-path rust/Cargo.toml --test runtime_fallback_cli digest_pinned_arch_image_detection_integration rc=0.
